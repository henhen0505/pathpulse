//go:build linux

package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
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

// EventSource is the subset of *bpf.Source's method set Engine depends on
// (Read/Stop/ReadStats). Engine takes this interface rather than the
// concrete type so tests can substitute a mock source without touching the
// kernel; *bpf.Source satisfies it unchanged.
type EventSource interface {
	Read() (bpf.Event, error)
	Stop() error
	ReadStats() (map[string]uint64, error)
}

// recursionMissReader is implemented by sources that can report per-program
// recursion misses. It is optional so mock sources need not provide it.
type recursionMissReader interface {
	ReadRecursionMisses() (map[string]uint64, error)
}

type Engine struct {
	source   EventSource
	enricher enrich.Enricher
	log      *slog.Logger

	aggregator *aggregate.Aggregator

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
}

const (
	eventChanCap     = 4096
	subscriberBufCap = 256
	topReqChanCap    = 16
	subscriberOpsCap = 16
	// batchChanCap is one minute of five-second windows (ADR 0006).
	batchChanCap = 12
)

// ErrEngineStopped is returned by Subscribe/Query when pipelineG has already
// exited (the caller-side leak guard described on those methods), distinct
// from ctx.Err() so callers can tell the two apart if they care to.
var ErrEngineStopped = errors.New("agent: engine stopped")

// topRequest is topReqChan's element type (ADR 0005's channel-boundary
// table). resp is 1-buffered so pipelineG's reply send never blocks even if
// the requester has already given up (see Query).
type topRequest struct {
	windowNS uint64
	limit    int
	resp     chan topResult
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
		clock:         batch.SystemClock,
	}
	for _, opt := range opts {
		opt(e)
	}
	e.aggregator = aggregate.NewAggregatorWithLimit(window, nil, e.onWindowComplete, maxEdges)

	fields := []any{"window", window, "max_edges", maxEdges, "batch_output", e.batchChan != nil}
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

	// source.Stop() is the trigger that makes readerG's blocking Read()
	// eventually return ErrDrained (step 5). This goroutine's only job is
	// relaying ctx cancellation into that call; it is deliberately not
	// readerG or pipelineG, so it never conflicts with the binding
	// constraint that those two must not select on ctx.Done().
	go func() {
		<-ctx.Done()
		e.log.Info("shutdown: context canceled", "step", 2)
		if err := e.source.Stop(); err != nil {
			e.log.Error("shutdown: source.Stop failed", "step", 5, "err", err)
		} else {
			e.log.Info("shutdown: source.Stop called", "step", 5)
		}
	}()

	go e.readerG()
	e.pipelineG()

	close(e.done)
	e.log.Info("agent: engine stopped")
	return nil
}

// readerG exits only on ErrDrained (governance constraint, ADR 0005) --
// any other Read error is logged nowhere yet but must not stop the reader,
// since only ErrDrained means the drain-then-close chain is safe to start.
func (e *Engine) readerG() {
	for {
		event, err := e.source.Read()
		if errors.Is(err, bpf.ErrDrained) {
			close(e.eventChan)
			e.log.Info("shutdown: readerG drained, eventChan closed", "step", 7)
			return
		}
		if err != nil {
			continue
		}

		// Non-blocking: blocking here would back up the kernel ring buffer
		// itself, where drops lose all attribution (ADR 0005).
		select {
		case e.eventChan <- event:
		default:
			e.queueOverflow.Add(1)
			e.log.Warn("agent: eventChan overflow, event dropped")
		}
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
	})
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

// Query sends a topRequest on topReqChan and waits for pipelineG's reply.
// windowNS documents what window duration the caller expects/requested; it
// does not change the Aggregator's own fixed window (set once in NewEngine)
// -- Current() always reflects the live in-progress window regardless. This
// caller-side wait selects on ctx.Done() deliberately: unlike
// readerG/pipelineG's own exit conditions, a client-facing query respecting
// its caller's timeout is exactly what the 1-buffered response channel
// exists to make safe (ADR 0005).
func (e *Engine) Query(ctx context.Context, windowNS uint64, limit int) (TopResponse, error) {
	resp := make(chan topResult, 1)
	req := topRequest{windowNS: windowNS, limit: limit, resp: resp}

	select {
	case e.topReqChan <- req:
	case <-ctx.Done():
		return TopResponse{}, ctx.Err()
	case <-e.done:
		return TopResponse{}, ErrEngineStopped
	}

	select {
	case result := <-resp:
		return TopResponse{
			Window: WindowSummary{StartNS: result.window.StartNS, EndNS: result.window.EndNS},
			Ranked: result.ranked,
		}, nil
	case <-ctx.Done():
		return TopResponse{}, ctx.Err()
	case <-e.done:
		return TopResponse{}, ErrEngineStopped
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
		BPFStats:                   bpfStats,
	}
}
