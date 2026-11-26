//go:build linux

package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/bits"
	"sync"
	"sync/atomic"
	"time"

	"pathpulse/internal/aggregate"
	"pathpulse/internal/batch"
	"pathpulse/internal/bpf"
	"pathpulse/internal/enrich"
	"pathpulse/internal/sender"
)

// Shutdown-responsibility boundary (ADR 0005, "Shutdown sequence"):
//
// Engine.Run owns steps 5-9: it watches ctx and calls source.Stop() itself
// (step 5), runs readerG's drain-to-ErrDrained-then-close(eventChan) (steps
// 6-7), and runs pipelineG's drain-then-Flush-then-close-subscribers (steps
// 8-9). Run blocks until pipelineG returns, so the caller knows the pipeline
// has fully drained once Run returns.
//
// The caller (cmd/pathpulse/run_linux.go) owns steps 1-4 (signal, cancel,
// HTTP Shutdown, Unix listener close) and, when batch output is enabled
// (ADR 0006), the sender hand-off: once Run returns (pipelineG done,
// Batches() closed) the caller MUST call Sender.BeginDrain(), wait for the
// sender's Run to return, and only then do step 10 (source.Close(), only
// safe once nothing can read the source). Engine never touches the transports,
// and the caller never touches source.Stop()/Close() directly during
// steady-state operation -- ctx cancellation is the only trigger Run needs.
//
// Steps 3-4 and step 5 are independent reactions to the same ctx
// cancellation, not a barrier where 3-4 must finish before 5 starts: ADR
// 0005 itself describes cancellation as triggering "HTTP shutdown, Unix
// listener close, and source.Stop()" as parallel consequences. The only
// hard ordering the ADR requires is within 5-9 (Stop before drain, drain
// before close, close before flush, flush before closing subscribers),
// which this file preserves; nothing depends on 3-4 completing first.

// EventSource is the subset of *bpf.Source's method set Engine depends on.
// Engine takes this interface rather than the concrete type so tests can
// substitute a mock source without touching the kernel; *bpf.Source satisfies
// it unchanged.
//
// ReadBatch never blocks and returns ErrDrained only with an empty batch.
// WaitReady blocks until data is pending or Wake is called and never consumes.
// Wake must not be called after the source is closed; Engine guarantees that.
type EventSource interface {
	ReadBatch(dst []bpf.Event) ([]bpf.Event, error)
	WaitReady() error
	Wake() error
	MaxRecords() int
	Stop() error
	ReadStats() (map[string]uint64, error)
	DecodeErrors() uint64
}

// recursionMissReader is implemented by sources that can report per-program
// recursion misses. It is optional so mock sources need not provide it.
type recursionMissReader interface {
	ReadRecursionMisses() (map[string]uint64, error)
}

// runStatsReader is implemented by sources that can report per-program run
// time and run count. Optional, like recursionMissReader.
type runStatsReader interface {
	ReadRunStats() (stats map[string]uint64, enabled bool, err error)
}

// censusSource is implemented by sources that can take a validated census of
// the kernel connections map.
type censusSource interface {
	Census(ctx context.Context) (bpf.CensusResult, error)
}

type Engine struct {
	source   EventSource
	enricher enrich.Enricher
	log      *slog.Logger

	aggregator *aggregate.Aggregator
	// history keeps the last completed windows for the "windows" request. It is
	// written only by onWindowComplete (pipelineG) and read by any goroutine.
	history *windowHistory

	eventChan     chan bpf.Event
	topReqChan    chan topRequest
	subscriberOps chan subscriberOp

	// Batch output (ADR 0006). batchChan is nil when disabled (the default).
	// batchSeq is a plain field: only pipelineG touches it, because
	// onComplete runs solely inside pipelineG.
	batchChan      chan batch.Batch
	batchSeq       int64
	agentID        string
	runID          string
	senderCounters SenderCounters
	clock          batch.Clock

	nextSubscriberID atomic.Uint64
	done             chan struct{}

	// Paced drain (see readerG). stopping is closed by Run's ctx goroutine
	// after source.Stop returns; it is the only shutdown signal readerG
	// selects on. poke is a cap-1 channel with non-blocking sends.
	ringInterval time.Duration
	syncCap      time.Duration
	stopping     chan struct{}
	poke         chan struct{}
	rs           readerSync

	startedAt time.Time
	ready     atomic.Bool

	queueOverflow              atomic.Uint64
	liveSubscriberDrops        atomic.Uint64
	edgeCardinalityOverflow    atomic.Uint64
	aggregatorWindowsCompleted atomic.Uint64
	eventsProcessed            atomic.Uint64
	liveSubscriberCount        atomic.Int64
	batchesDropped             atomic.Uint64
	batchConvertErrors         atomic.Uint64
	recursionReadErrors        atomic.Uint64
	ringPolls                  atomic.Uint64
	ringReadErrors             atomic.Uint64
	runStatsReadErrors         atomic.Uint64
	outcomes                   outcomeCounters
}

const (
	eventChanCap     = 4096
	subscriberBufCap = 1024
	topReqChanCap    = 16
	subscriberOpsCap = 16
	// batchChanCap is one minute of five-second windows (ADR 0006).
	batchChanCap = 12

	// DefaultRingPollInterval is the longest readerG sleeps between ring
	// drains when events are flowing.
	DefaultRingPollInterval = 50 * time.Millisecond

	// readBatchCap is the ReadBatch buffer size; drainRing loops until the
	// ring is empty, so this only bounds per-call memory.
	readBatchCap = 1024
	// paceK is the target number of events per drain when the rate is high
	// enough to shorten the sleep below the interval (see nextSleep).
	paceK = 256
	// minErrorSleep is slept after every ring read or wait error, whatever
	// the interval and even once stopping is closed, so a persistent error
	// cannot spin the reader.
	minErrorSleep = 2 * time.Millisecond
	// errLogInterval rate-limits the ring error Warn.
	errLogInterval = time.Second
	// defaultSyncCap bounds how long Sync/Query wait for the reader.
	defaultSyncCap = 2 * time.Second
)

// ErrEngineStopped is returned by Subscribe/Query when pipelineG has already
// exited (the caller-side leak guard described on those methods), distinct
// from ctx.Err() so callers can tell the two apart if they care to.
var ErrEngineStopped = errors.New("agent: engine stopped")

// ErrCensusUnsupported is returned by Census when the event source cannot
// scan the kernel connections map (a test double).
var ErrCensusUnsupported = errors.New("agent: event source does not support census")

// ErrSyncTimeout is returned by Query/Sync when the reader did not complete a
// drain within the sync cap.
var ErrSyncTimeout = errors.New("agent: reader sync timed out")

// topRequest is topReqChan's element type (ADR 0005's channel-boundary
// table). resp is 1-buffered so pipelineG's reply send never blocks even if
// the requester has already given up (see Query).
type topRequest struct {
	windowNS uint64
	limit    int
	resp     chan topResult
	// barrier requests only that pipelineG first processes everything already
	// in eventChan; the reply is empty and Rank is skipped.
	barrier bool
}

type topResult struct {
	window aggregate.Window
	ranked []aggregate.RankedEdge
}

// missCounter is the subset of enrich.CachingEnricher's method set
// HealthSnapshot needs. enrich.Enricher itself has no Misses() method (it
// only declares Resolve), so this optional-interface check lets Engine
// report go_enrichment_misses when the concrete enricher supports it
// without widening the enrich.Enricher contract just for metrics.
type missCounter interface {
	Misses() uint64
}

// SenderCounters is the subset of *sender.Sender the Engine reads to report
// go_batches_sent/failed, go_sender_retries and go_batches_drain_abandoned.
// internal/agent may import internal/sender, never the reverse.
type SenderCounters interface {
	Counters() sender.Counters
}

// Option configures optional Engine behavior. NewEngine with no options is
// exactly the batch-less engine of Weeks 1-3.
type Option func(*Engine)

// WithLogger sets the logger for operational diagnostics (default discards).
// Mirrors internal/collector's and internal/sender's WithLogger. Only
// lifecycle/rare/error events are logged, never per-event traffic (that
// would defeat pipelineG's non-blocking guarantee, ADR 0005). Bearer tokens
// are never logged by this package (it has none to log; see run_linux.go
// for the daemon-level guarantee).
func WithLogger(l *slog.Logger) Option {
	return func(e *Engine) { e.log = l }
}

// WithBatchOutput enables batch production (ADR 0006): every completed
// aggregation window is converted to a batch.Batch inside pipelineG and
// offered non-blockingly to a bounded channel exposed by Batches(). sc may be
// nil (sender counters then read as zero), e.g. in tests without a sender.
func WithBatchOutput(agentID, runID string, sc SenderCounters) Option {
	return func(e *Engine) {
		e.batchChan = make(chan batch.Batch, batchChanCap)
		e.agentID = agentID
		e.runID = runID
		e.senderCounters = sc
	}
}

// WithRingPollInterval sets the longest sleep between ring drains. Zero means
// no pacing: the reader drains continuously while data is pending and blocks in
// WaitReady when the ring is empty. Negative values are treated as zero.
func WithRingPollInterval(d time.Duration) Option {
	return func(e *Engine) { e.ringInterval = max(d, 0) }
}

// NewEngine builds an Engine around an already-open Source. window is the
// aggregator's fixed window duration, set once here; a per-request
// window_ns in the wire protocol (see Query) never changes it.
func NewEngine(source EventSource, enricher enrich.Enricher, window time.Duration, maxEdges int, opts ...Option) *Engine {
	e := &Engine{
		source:        source,
		enricher:      enricher,
		log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		eventChan:     make(chan bpf.Event, eventChanCap),
		topReqChan:    make(chan topRequest, topReqChanCap),
		subscriberOps: make(chan subscriberOp, subscriberOpsCap),
		done:          make(chan struct{}),
		history:       newWindowHistory(HistoryMaxWindows, HistoryMaxEdges),
		clock:         batch.SystemClock,
		ringInterval:  DefaultRingPollInterval,
		syncCap:       defaultSyncCap,
		stopping:      make(chan struct{}),
		poke:          make(chan struct{}, 1),
	}
	for _, opt := range opts {
		opt(e)
	}
	e.aggregator = aggregate.NewAggregatorWithLimit(window, nil, e.onWindowComplete, maxEdges)

	fields := []any{"window", window, "max_edges", maxEdges, "batch_output", e.batchChan != nil, "ring_poll_interval", e.ringInterval}
	if e.batchChan != nil {
		fields = append(fields, "agent_id", e.agentID, "run_id", e.runID)
	}
	e.log.Info("agent: engine configured", fields...)
	return e
}

// Batches returns the receive side of the batch channel for the caller to hand
// to the sender. It is closed by pipelineG after the final Flush() window has
// been offered (ADR 0006 step 8). It returns nil when batch output is not
// enabled: ranging over it would block forever, and sender.Run rejects a nil
// channel, so misuse fails loudly rather than silently.
func (e *Engine) Batches() <-chan batch.Batch {
	if e.batchChan == nil {
		return nil
	}
	return e.batchChan
}

// onWindowComplete is the Aggregator's onComplete callback. It runs inside
// pipelineG only, must never block, and must never panic.
func (e *Engine) onWindowComplete(w aggregate.Window) {
	e.aggregatorWindowsCompleted.Add(1)
	// Bookkeeping only: w is not copied (see windowHistory).
	e.history.add(w, e.aggregator.EdgeCardinalityOverflow())
	if e.batchChan == nil {
		return
	}

	// The sequence is consumed BEFORE conversion and the non-blocking send, so
	// a dropped (or unconvertible) batch leaves a visible gap for the
	// collector (ADR 0006, "Sequence numbering"). Only pipelineG touches
	// batchSeq.
	e.batchSeq++

	// Reading w.Edges here is safe: pipelineG is the aggregator's sole owner
	// and replaces (rotate) or discards (Flush) the current window right after
	// this callback returns, so this Window's Edges map is exclusively ours;
	// WindowToBatch copies every edge by value before returning (ADR 0006
	// constraint 15).
	b, err := e.convert(w)
	if err != nil {
		e.batchConvertErrors.Add(1)
		e.log.Error("agent: batch conversion failed, window dropped", "sequence", e.batchSeq, "err", err)
		return
	}

	select {
	case e.batchChan <- b:
	default:
		e.batchesDropped.Add(1)
		e.log.Warn("agent: batchChan overflow, batch dropped", "sequence", e.batchSeq)
	}
}

// convert wraps WindowToBatch so that even a panic inside it (e.g. the clock
// syscall) is contained: pipelineG must survive a bad batch.
func (e *Engine) convert(w aggregate.Window) (b batch.Batch, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("agent: batch conversion panicked: %v", r)
		}
	}()
	// Cumulative since daemon start, same names as /metrics. HealthSnapshot
	// tolerates a ReadStats failure (bpf_* keys are then simply absent).
	counters := e.HealthSnapshot().CounterMap()
	return batch.WindowToBatch(w, e.agentID, e.runID, e.batchSeq, counters, e.clock)
}

// Run implements the full goroutine topology from ADR 0005's "Goroutine and
// channel topology" section for the pieces Engine owns. It blocks until
// pipelineG has exited, i.e. until the pipeline has fully drained and every
// live-subscriber channel has been closed.
func (e *Engine) Run(ctx context.Context) error {
	e.startedAt = time.Now()
	e.ready.Store(true)
	e.log.Info("agent: engine started")

	// source.Stop() is the trigger that makes readerG's ReadBatch eventually
	// return ErrDrained (step 5). This goroutine's only job is relaying ctx
	// cancellation into that call and then closing stopping, which cuts
	// short any pacing sleep; it is deliberately not readerG or pipelineG, so
	// it never conflicts with the binding constraint that those two must not
	// select on ctx.Done().
	go func() {
		<-ctx.Done()
		e.log.Info("shutdown: context canceled", "step", 2)
		if err := e.source.Stop(); err != nil {
			e.log.Error("shutdown: source.Stop failed", "step", 5, "err", err)
		} else {
			e.log.Info("shutdown: source.Stop called", "step", 5)
		}
		close(e.stopping)
	}()

	go e.readerG()
	e.pipelineG()

	close(e.done)
	e.log.Info("agent: engine stopped")
	return nil
}

// readerSync is the state shared between readerG and Sync callers. mu is
// held only for list/flag updates and, in syncReader, the eventfd write.
type readerSync struct {
	mu      sync.Mutex
	idle    bool // readerG is (about to be) blocked in WaitReady
	exited  bool // readerG has seen ErrDrained; the source may be closed
	waiters []chan struct{}
}

// take removes and returns the registered waiters. Whoever holds the returned
// slice is the only party that may close them (or put them back).
func (r *readerSync) take() []chan struct{} {
	r.mu.Lock()
	ws := r.waiters
	r.waiters = nil
	r.mu.Unlock()
	return ws
}

func (r *readerSync) putBack(ws []chan struct{}) {
	if len(ws) == 0 {
		return
	}
	r.mu.Lock()
	r.waiters = append(ws[:len(ws):len(ws)], r.waiters...)
	r.mu.Unlock()
}

// goIdle reports whether readerG may block in WaitReady. It refuses when a
// waiter arrived during the drain.
func (r *readerSync) goIdle() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.waiters) > 0 {
		return false
	}
	r.idle = true
	return true
}

func (r *readerSync) leaveIdle() {
	r.mu.Lock()
	r.idle = false
	r.mu.Unlock()
}

// exit marks the reader gone and closes every waiter still registered.
func (r *readerSync) exit() {
	r.mu.Lock()
	r.exited = true
	ws := r.waiters
	r.waiters = nil
	r.mu.Unlock()
	release(ws)
}

// release closes each waiter; callers must own ws exclusively (see take).
func release(ws []chan struct{}) {
	for _, w := range ws {
		close(w)
	}
}

// nextSleep is how long readerG sleeps after a drain that consumed n records
// when the previous drain started elapsed ago: min(interval, elapsed*k/n), so
// a high rate shortens the sleep to about k events' worth of time. The product
// is computed in 128 bits so no interval or elapsed value can overflow.
func nextSleep(interval, elapsed time.Duration, n, k int) time.Duration {
	if interval <= 0 {
		return 0
	}
	if n <= 0 {
		return interval
	}
	if elapsed <= 0 || k <= 0 {
		return 0
	}
	hi, lo := bits.Mul64(uint64(elapsed), uint64(k))
	if hi >= uint64(n) {
		return interval
	}
	q, _ := bits.Div64(hi, lo, uint64(n))
	if q >= uint64(interval) {
		return interval
	}
	return time.Duration(q)
}

// pace sleeps for d, returning early on a Sync poke or when stopping closes.
func (e *Engine) pace(d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-e.poke:
	case <-e.stopping:
	}
}

// deliver offers each event to eventChan without blocking: blocking here would
// back up the kernel ring buffer itself, where drops lose all attribution (ADR
// 0005). Drops are counted per event and logged once per batch.
func (e *Engine) deliver(batch []bpf.Event) {
	var dropped uint64
	for i := range batch {
		select {
		case e.eventChan <- batch[i]:
		default:
			dropped++
		}
	}
	if dropped > 0 {
		e.queueOverflow.Add(dropped)
		e.log.Warn("agent: eventChan overflow, event dropped", "count", dropped)
	}
}

// drainRing calls ReadBatch until the ring is empty, maxRec records have been
// consumed, ErrDrained arrives, or another error occurs, delivering after each
// call. Records that fail to decode are not in the batch but still count
// toward maxRec (via the DecodeErrors delta), so the bound holds under a
// decode-error flood. A partial batch returned with an error is delivered.
func (e *Engine) drainRing(buf []bpf.Event, maxRec int) (int, error) {
	consumed := 0
	for consumed < maxRec {
		before := e.source.DecodeErrors()
		batch, err := e.source.ReadBatch(buf)
		bad := int(e.source.DecodeErrors() - before)
		e.deliver(batch)
		consumed += len(batch) + bad
		if err != nil {
			return consumed, err
		}
		if len(batch) == 0 && bad == 0 {
			break
		}
	}
	return consumed, nil
}

// readerG drains the ring in paced bursts instead of waking per event. It
// exits only on ErrDrained (governance constraint, ADR 0005) and selects on
// stopping, never ctx.Done(): only ErrDrained means the drain-then-close chain
// is safe to start. WaitReady and ReadBatch alternate: after every WaitReady
// return the ring is drained to empty (or ErrDrained) before waiting again,
// and WaitReady is never called after ErrDrained.
func (e *Engine) readerG() {
	buf := make([]bpf.Event, 0, readBatchCap)
	maxRec := max(e.source.MaxRecords(), 1)
	var lastStart, lastLog time.Time
	var suppressed uint64

	noteErr := func(what string, err error) {
		e.ringReadErrors.Add(1)
		if now := time.Now(); lastLog.IsZero() || now.Sub(lastLog) >= errLogInterval {
			e.log.Warn("agent: ring "+what+" failed", "err", err, "suppressed", suppressed)
			lastLog = now
			suppressed = 0
		} else {
			suppressed++
		}
	}

	for {
		ws := e.rs.take()
		start := time.Now()
		elapsed := e.ringInterval
		if !lastStart.IsZero() {
			elapsed = start.Sub(lastStart)
		}
		lastStart = start

		n, err := e.drainRing(buf, maxRec)
		e.ringPolls.Add(1)

		if errors.Is(err, bpf.ErrDrained) {
			release(ws)
			e.rs.exit()
			close(e.eventChan)
			e.log.Info("shutdown: readerG drained, eventChan closed", "step", 7)
			return
		}
		if err != nil {
			// The drain did not reach an empty ring, so waiters cannot be
			// told their records are in eventChan yet.
			e.rs.putBack(ws)
			noteErr("read", err)
			time.Sleep(minErrorSleep)
			continue
		}
		release(ws)

		if n > 0 {
			e.pace(nextSleep(e.ringInterval, elapsed, n, paceK))
			continue
		}
		if !e.rs.goIdle() {
			continue
		}
		if werr := e.source.WaitReady(); werr != nil {
			noteErr("wait", werr)
			time.Sleep(minErrorSleep)
		}
		e.rs.leaveIdle()
	}
}

// syncReader returns once readerG has completed a full drain that started after
// the call, so every record committed to the ring before the call is in
// eventChan (or counted as dropped). It returns nil at once if readerG has
// exited. It never touches the source after exit: Close may already have run.
func (e *Engine) syncReader(ctx context.Context) error {
	w := make(chan struct{})

	e.rs.mu.Lock()
	if e.rs.exited {
		e.rs.mu.Unlock()
		return nil
	}
	e.rs.waiters = append(e.rs.waiters, w)
	wasIdle := e.rs.idle
	var wakeErr error
	if wasIdle {
		// Held across the write on purpose: exit() cannot complete, so
		// Close cannot start, until this returns.
		wakeErr = e.source.Wake()
	}
	e.rs.mu.Unlock()

	if wakeErr != nil {
		return fmt.Errorf("agent: wake reader: %w", wakeErr)
	}
	if !wasIdle {
		select {
		case e.poke <- struct{}{}:
		default:
		}
	}

	t := time.NewTimer(e.syncCap)
	defer t.Stop()
	select {
	case <-w:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return ErrSyncTimeout
	}
}

// pipelineG is the Aggregator's sole caller and the live-subscriber map's
// sole owner (ADR 0005's actor pattern). It exits only when eventChan
// closes -- never via a ctx.Done() select case.
func (e *Engine) pipelineG() {
	subscribers := make(map[uint64]chan bpf.Event)

	for {
		select {
		case event, ok := <-e.eventChan:
			if !ok {
				for {
					select {
					case op := <-e.subscriberOps:
						e.applySubscriberOp(op, subscribers)
					case req := <-e.topReqChan:
						if req.barrier {
							req.resp <- topResult{}
							break
						}
						w := e.aggregator.Current()
						req.resp <- topResult{window: w, ranked: aggregate.Rank(w, req.limit)}
					default:
						goto drained
					}
				}
			drained:
				e.aggregator.Flush()
				e.log.Info("shutdown: pipelineG flushed", "step", 8)
				for _, ch := range subscribers {
					close(ch)
				}
				e.log.Info("shutdown: subscribers closed", "step", 9, "count", len(subscribers))
				// ADR 0006 step 8: only after the final Flush() window has
				// been offered. The sender's Run ends when this closes and
				// drains (the caller then calls BeginDrain).
				if e.batchChan != nil {
					close(e.batchChan)
					e.log.Info("shutdown: batchChan closed")
				}
				return
			}
			e.eventsProcessed.Add(1)
			e.observeAndFanOut(event, subscribers)

		case req := <-e.topReqChan:
			// Every request first processes what is already queued, so a
			// Sync'd reply reflects the events the reader just delivered.
			e.processPending(subscribers)
			if req.barrier {
				req.resp <- topResult{}
				continue
			}
			window := e.aggregator.Current()
			// resp is 1-buffered with pipelineG its only writer, so this
			// send always completes immediately, even if the requester has
			// already stopped reading (ADR 0005).
			req.resp <- topResult{
				window: window,
				ranked: aggregate.Rank(window, req.limit),
			}

		case op := <-e.subscriberOps:
			e.applySubscriberOp(op, subscribers)
		}
	}
}

// processPending handles exactly the events queued in eventChan at entry, via
// the normal path.
func (e *Engine) processPending(subscribers map[uint64]chan bpf.Event) {
	e.processN(len(e.eventChan), subscribers)
}

// processN receives exactly n events, stopping early if the channel closes, so
// a closed channel never feeds zero-value events to the aggregator.
func (e *Engine) processN(n int, subscribers map[uint64]chan bpf.Event) {
	for ; n > 0; n-- {
		event, ok := <-e.eventChan
		if !ok {
			return
		}
		e.eventsProcessed.Add(1)
		e.observeAndFanOut(event, subscribers)
	}
}

func (e *Engine) observeAndFanOut(event bpf.Event, subscribers map[uint64]chan bpf.Event) {
	// Resolve is called for its cache/miss-counting side effect (the fast
	// path reads /proc/<tgid>/cgroup, so resolving close to event time
	// matters -- the process may have exited by the time anything else
	// would trigger a lookup). The aggregation key keeps using the raw
	// kernel Command per ADR 0005; enrichment never replaces it.
	_, _ = e.enricher.Resolve(event.CgroupID, event.TGID)

	e.aggregator.Observe(aggregate.Event{
		Kind:            event.Kind,
		Outcome:         event.Outcome,
		TGID:            event.TGID,
		Command:         event.Command,
		DestinationAddr: event.Destination.Addr().String(),
		DestinationPort: event.Destination.Port(),
		AddressFamily:   aggregate.AddressFamilyIPv4,
		CgroupID:        event.CgroupID,
		ObservedAtNS:    event.ObservedAtNS,
		ConnectStartNS:  event.ConnectStartNS,
		RetransmitCount: event.RetransmitCount,
		OldState:        event.OldState,
	})
	if event.Kind == aggregate.KindConnectOutcome {
		e.outcomes.observe(event.Outcome, event.OldState)
	}
	// Only pipelineG ever calls an Aggregator method (ADR 0005); this
	// mirrors that count into an atomic so HealthSnapshot can read it from
	// any goroutine without touching the Aggregator itself.
	e.edgeCardinalityOverflow.Store(e.aggregator.EdgeCardinalityOverflow())

	// A bare send here would block pipelineG on one slow/stuck subscriber,
	// stalling the whole pipeline; drop-newest per subscriber is the cost
	// of keeping this non-blocking (ADR 0005).
	for _, ch := range subscribers {
		select {
		case ch <- event:
		default:
			e.liveSubscriberDrops.Add(1)
		}
	}
}

func (e *Engine) applySubscriberOp(op subscriberOp, subscribers map[uint64]chan bpf.Event) {
	if op.add {
		subscribers[op.id] = op.ch
	} else if ch, ok := subscribers[op.id]; ok {
		delete(subscribers, op.id)
		close(ch)
	}
	e.liveSubscriberCount.Store(int64(len(subscribers)))
}

// Subscribe registers a new live-event channel and returns it along with an
// unsubscribe func. Registration is fire-and-forget: pipelineG picks up the
// op whenever its select loop reaches subscriberOps, and starts fanning out
// to the returned channel from that point on -- there is no ack, since the
// caller only needs to start reading, not confirm receipt of any particular
// event.
func (e *Engine) Subscribe(ctx context.Context) (<-chan bpf.Event, func(), error) {
	// Checked as its own select, separate from the one below: subscriberOps
	// is buffered (subscriberOpsCap), so once pipelineG has exited and
	// stopped draining it, a send can still succeed as long as the buffer
	// has room -- Go's select picks uniformly among all ready cases, so
	// folding this into the send select below would let that buffered send
	// win against an already-closed e.done roughly half the time, silently
	// handing back a channel pipelineG will never fan out to or close (the
	// leak this method's doc comment promises callers like serveLiveUnix,
	// which has no ctx.Done() case of its own, won't happen).
	select {
	case <-e.done:
		return nil, nil, ErrEngineStopped
	default:
	}

	id := e.nextSubscriberID.Add(1)
	ch := make(chan bpf.Event, subscriberBufCap)

	select {
	case e.subscriberOps <- subscriberOp{id: id, add: true, ch: ch}:
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case <-e.done:
		return nil, nil, ErrEngineStopped
	}

	unsubscribe := func() {
		select {
		case e.subscriberOps <- subscriberOp{id: id, add: false}:
		case <-e.done:
		}
	}
	return ch, unsubscribe, nil
}

// Query waits for the reader to deliver everything committed to the ring
// before the call (see syncReader), then sends a topRequest on topReqChan and
// waits for pipelineG's reply. If the sync fails the error is returned rather
// than a possibly stale answer. windowNS documents what window duration the
// caller expects/requested; it does not change the Aggregator's own fixed
// window (set once in NewEngine) -- Current() always reflects the live
// in-progress window regardless. This caller-side wait selects on ctx.Done()
// deliberately: unlike readerG/pipelineG's own exit conditions, a
// client-facing query respecting its caller's timeout is exactly what the
// 1-buffered response channel exists to make safe (ADR 0005).
func (e *Engine) Query(ctx context.Context, windowNS uint64, limit int) (TopResponse, error) {
	if err := e.syncReader(ctx); err != nil {
		return TopResponse{}, err
	}
	result, err := e.request(ctx, topRequest{windowNS: windowNS, limit: limit})
	if err != nil {
		return TopResponse{}, err
	}
	return TopResponse{
		Window: WindowSummary{StartNS: result.window.StartNS, EndNS: result.window.EndNS},
		Ranked: result.ranked,
	}, nil
}

// Sync returns once every record committed to the ring before the call has
// been through the aggregator (or counted as dropped).
func (e *Engine) Sync(ctx context.Context) error {
	if err := e.syncReader(ctx); err != nil {
		return err
	}
	_, err := e.request(ctx, topRequest{barrier: true})
	return err
}

func (e *Engine) request(ctx context.Context, req topRequest) (topResult, error) {
	req.resp = make(chan topResult, 1)

	select {
	case e.topReqChan <- req:
	case <-ctx.Done():
		return topResult{}, ctx.Err()
	case <-e.done:
		return topResult{}, ErrEngineStopped
	}

	select {
	case result := <-req.resp:
		return result, nil
	case <-ctx.Done():
		return topResult{}, ctx.Err()
	case <-e.done:
		return topResult{}, ErrEngineStopped
	}
}

// Ready reports whether Run has started its main loop. It is cheap
// (atomic-only) so /readyz probes don't pay for a BPF stats read on every
// poll.
func (e *Engine) Ready() bool {
	return e.ready.Load()
}

// HealthSnapshot reads atomic counters and Source.ReadStats() directly, no
// channel involved -- per ADR 0005, only /api/v1/top needs the topReqChan
// indirection, since only it touches Aggregator-derived data.
func (e *Engine) HealthSnapshot() HealthSnapshot {
	bpfStats, err := e.source.ReadStats()
	if err != nil {
		bpfStats = map[string]uint64{}
	}
	// A failed read leaves the recursion-miss keys absent, the same as a
	// failed ReadStats, rather than reporting 0.
	if r, ok := e.source.(recursionMissReader); ok {
		if misses, rerr := r.ReadRecursionMisses(); rerr != nil {
			e.recursionReadErrors.Add(1)
		} else {
			for name, value := range misses {
				bpfStats[name] = value
			}
		}
	}

	var runStats map[string]uint64
	var runStatsEnabled bool
	if r, ok := e.source.(runStatsReader); ok {
		var rerr error
		runStats, runStatsEnabled, rerr = r.ReadRunStats()
		if rerr != nil {
			e.runStatsReadErrors.Add(1)
			runStats = nil
		}
	}

	var uptime uint64
	if !e.startedAt.IsZero() {
		uptime = uint64(time.Since(e.startedAt).Seconds())
	}

	var misses uint64
	if mc, ok := e.enricher.(missCounter); ok {
		misses = mc.Misses()
	}

	var sc sender.Counters
	if e.senderCounters != nil {
		sc = e.senderCounters.Counters()
	}

	return HealthSnapshot{
		Ready:                      e.Ready(),
		UptimeSeconds:              uptime,
		LiveSubscribers:            int(e.liveSubscriberCount.Load()),
		QueueOverflow:              e.queueOverflow.Load(),
		LiveSubscriberDrops:        e.liveSubscriberDrops.Load(),
		EnrichmentMisses:           misses,
		EdgeCardinalityOverflow:    e.edgeCardinalityOverflow.Load(),
		AggregatorWindowsCompleted: e.aggregatorWindowsCompleted.Load(),
		EventsProcessed:            e.eventsProcessed.Load(),
		BatchesDropped:             e.batchesDropped.Load(),
		BatchesSent:                sc.BatchesSent,
		BatchesFailed:              sc.BatchesFailed,
		SenderRetries:              sc.SenderRetries,
		BatchesDrainAbandoned:      sc.BatchesDrainAbandoned,
		BatchConvertErrors:         e.batchConvertErrors.Load(),
		RecursionReadErrors:        e.recursionReadErrors.Load(),
		RingPolls:                  e.ringPolls.Load(),
		DecodeErrors:               e.source.DecodeErrors(),
		RingReadErrors:             e.ringReadErrors.Load(),
		RingPollIntervalMS:         uint64(e.ringInterval / time.Millisecond),
		BPFStats:                   bpfStats,
		BPFRunStats:                runStats,
		BPFStatsEnabled:            runStatsEnabled,
		WindowHistoryEdges:         e.history.edgeCount(),
		WindowHistoryDropped:       e.history.droppedCount(),
		OutcomeCounts:              e.outcomes.snapshot(),
		InternalInconsistency:      e.outcomes.inconsistent.Load(),
		RunStatsReadErrors:         e.runStatsReadErrors.Load(),
	}
}

// Windows returns the retained completed aggregation windows that ended after
// sinceNS (see WindowsResponse). It reads the history directly and never goes
// through pipelineG, so it cannot delay event processing.
func (e *Engine) Windows(sinceNS uint64) WindowsResponse {
	return e.history.since(sinceNS)
}

// Census takes a census of the kernel connections map, validated against the
// BPF counters (see bpf.Source.Census). It does not touch the event pipeline.
func (e *Engine) Census(ctx context.Context) (bpf.CensusResult, error) {
	cs, ok := e.source.(censusSource)
	if !ok {
		return bpf.CensusResult{}, ErrCensusUnsupported
	}
	return cs.Census(ctx)
}
