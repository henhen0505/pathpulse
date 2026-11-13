//go:build linux

package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pathpulse/internal/aggregate"
	"pathpulse/internal/bpf"
	"pathpulse/internal/enrich"
)

func mkEvents(n int) []bpf.Event {
	events := make([]bpf.Event, n)
	for i := range events {
		events[i] = connectOutcomeEvent("10.0.0.1", 443, aggregate.OutcomeEstablished, uint64(i+1))
	}
	return events
}

func runEngine(t *testing.T, e *Engine) (context.CancelFunc, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	t.Cleanup(cancel)
	waitFor(t, time.Second, e.Ready)
	return cancel, done
}

func waitDone(t *testing.T, done <-chan error, d time.Duration) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run() = %v, want nil", err)
		}
	case <-time.After(d):
		t.Fatalf("Run() did not return within %s", d)
	}
}

func isIdle(e *Engine) bool {
	e.rs.mu.Lock()
	defer e.rs.mu.Unlock()
	return e.rs.idle
}

func newPaced(src EventSource, interval time.Duration, opts ...Option) *Engine {
	opts = append([]Option{WithRingPollInterval(interval)}, opts...)
	return NewEngine(src, &mockEnricher{}, time.Hour, aggregate.DefaultMaxEdges, opts...)
}

func TestNextSleep(t *testing.T) {
	t.Parallel()

	const interval = 50 * time.Millisecond
	tests := []struct {
		name     string
		interval time.Duration
		elapsed  time.Duration
		n        int
		want     time.Duration
	}{
		{"no pacing", 0, time.Second, 1000, 0},
		{"no pacing zero n", 0, time.Second, 0, 0},
		{"empty drain sleeps interval", interval, 10 * time.Millisecond, 0, interval},
		{"few events, interval wins", interval, 50 * time.Millisecond, 100, interval},
		{"n equals K, short elapsed", interval, 10 * time.Millisecond, paceK, 10 * time.Millisecond},
		{"n below K, short elapsed scales up", interval, 10 * time.Millisecond, 128, 20 * time.Millisecond},
		{"n above K shortens sleep", interval, 50 * time.Millisecond, 2560, 5 * time.Millisecond},
		{"n far above K", interval, 50 * time.Millisecond, 25600, 500 * time.Microsecond},
		{"long elapsed after idle", interval, time.Hour, 1, interval},
		{"long elapsed, large n still capped", interval, time.Hour, 1_000_000, interval},
		{"long elapsed, huge n", interval, time.Hour, 14563, interval},
		{"zero elapsed", interval, 0, 10, 0},
		{"overflow safe", time.Duration(math.MaxInt64), time.Duration(math.MaxInt64), 1, time.Duration(math.MaxInt64)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := nextSleep(tc.interval, tc.elapsed, tc.n, paceK); got != tc.want {
				t.Errorf("nextSleep(%v, %v, %d, %d) = %v, want %v", tc.interval, tc.elapsed, tc.n, paceK, got, tc.want)
			}
		})
	}
}

func TestShutdownTailNotDelayedByInterval(t *testing.T) {
	t.Parallel()

	const n = 3000
	src := newMockSource(mkEvents(1), true)
	e := newPaced(src, 10*time.Second)
	cancel, done := runEngine(t, e)

	// The first drain consumed one record, so the reader is now (or about to
	// be) in a 10 s pacing sleep; these records land mid-sleep.
	waitFor(t, time.Second, func() bool { return e.eventsProcessed.Load() == 1 })
	src.push(mkEvents(n)...)

	start := time.Now()
	cancel()
	waitDone(t, done, time.Second)
	if d := time.Since(start); d > time.Second {
		t.Errorf("Run took %v after cancel, want < 1s", d)
	}
	snap := e.HealthSnapshot()
	if got := snap.EventsProcessed + snap.QueueOverflow; got != n+1 {
		t.Errorf("processed %d + overflow %d = %d, want %d", snap.EventsProcessed, snap.QueueOverflow, got, n+1)
	}
}

func TestConservation(t *testing.T) {
	t.Parallel()

	for seed := int64(1); seed <= 24; seed++ {
		t.Run(fmt.Sprintf("seed%d", seed), func(t *testing.T) {
			t.Parallel()
			rng := rand.New(rand.NewSource(seed))
			total := rng.Intn(7000)
			src := newMockSource(nil, false)
			emitted := 0
			var bad uint64
			for i := 0; i < total; i++ {
				if rng.Intn(10) == 0 {
					src.recs = append(src.recs, mockRec{bad: true})
					bad++
				} else {
					src.recs = append(src.recs, mockRec{ev: connectOutcomeEvent("10.0.0.1", 443, aggregate.OutcomeEstablished, uint64(i+1))})
				}
				emitted++
			}
			limits := rand.New(rand.NewSource(seed + 1000))
			src.batchLimit = func() int { return 1 + limits.Intn(1500) }
			src.maxRecords = 1 + rng.Intn(20000)

			var delay time.Duration
			if rng.Intn(2) == 0 {
				delay = time.Duration(rng.Intn(30)) * time.Microsecond
			}
			interval := time.Duration(rng.Intn(3)) * time.Millisecond
			e := NewEngine(src, &mockEnricher{delay: delay}, time.Hour, aggregate.DefaultMaxEdges, WithRingPollInterval(interval))
			_, done := runEngine(t, e)
			waitDone(t, done, 20*time.Second)

			snap := e.HealthSnapshot()
			if snap.DecodeErrors != bad {
				t.Errorf("DecodeErrors = %d, want %d", snap.DecodeErrors, bad)
			}
			if got := snap.EventsProcessed + snap.QueueOverflow + snap.DecodeErrors; got != uint64(emitted) {
				t.Errorf("processed %d + overflow %d + decode %d = %d, want %d",
					snap.EventsProcessed, snap.QueueOverflow, snap.DecodeErrors, got, emitted)
			}
		})
	}
}

func TestThroughputNotCapped(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping throughput test in short mode")
	}
	t.Parallel()

	const rate = 50000
	src := newMockSource(nil, true)
	e := newPaced(src, 50*time.Millisecond)
	cancel, done := runEngine(t, e)

	start := time.Now()
	sent := 0
	for time.Since(start) < 1500*time.Millisecond {
		want := int(time.Since(start).Seconds() * rate)
		if want > sent {
			src.push(mkEvents(want - sent)...)
			sent = want
		}
		time.Sleep(time.Millisecond)
	}
	if sent < rate {
		t.Fatalf("producer sent only %d events, want >= %d in 1.5s", sent, rate)
	}
	cancel()
	waitDone(t, done, 5*time.Second)

	snap := e.HealthSnapshot()
	if snap.QueueOverflow != 0 {
		t.Errorf("QueueOverflow = %d at %d events/s with I=50ms, want 0", snap.QueueOverflow, rate)
	}
	if snap.EventsProcessed != uint64(sent) {
		t.Errorf("EventsProcessed = %d, want %d", snap.EventsProcessed, sent)
	}
}

func TestSyncSleepingReader(t *testing.T) {
	t.Parallel()

	src := newMockSource(mkEvents(1), true)
	e := newPaced(src, 10*time.Second)
	_, _ = runEngine(t, e)
	waitFor(t, time.Second, func() bool { return e.eventsProcessed.Load() == 1 })

	src.push(mkEvents(5)...)

	start := time.Now()
	resp, err := e.Query(context.Background(), 0, 10)
	if err != nil {
		t.Fatalf("Query() error = %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("Query took %v with a sleeping reader, want < 1s", d)
	}
	if len(resp.Ranked) != 1 || resp.Ranked[0].Stats.Established != 6 {
		t.Fatalf("Query result %+v, want one edge with 6 established", resp.Ranked)
	}

	src.push(mkEvents(2)...)
	if err := e.Sync(context.Background()); err != nil {
		t.Fatalf("Sync() error = %v", err)
	}
	if got := e.eventsProcessed.Load(); got != 8 {
		t.Errorf("EventsProcessed after Sync = %d, want 8", got)
	}
}

func TestSyncIdleReader(t *testing.T) {
	t.Parallel()

	src := newMockSource(nil, true)
	e := newPaced(src, 10*time.Second)
	_, _ = runEngine(t, e)
	waitFor(t, time.Second, func() bool { return isIdle(e) })

	polls := e.ringPolls.Load()
	start := time.Now()
	if err := e.Sync(context.Background()); err != nil {
		t.Fatalf("Sync() error = %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("Sync took %v on an idle reader, want < 1s", d)
	}
	if src.wakeCalls.Load() == 0 {
		t.Error("Wake was not called for an idle reader")
	}
	if e.ringPolls.Load() <= polls {
		t.Error("Sync did not cause a drain pass")
	}
}

func TestSyncRacingGoIdle(t *testing.T) {
	t.Parallel()

	for _, interval := range []time.Duration{0, time.Millisecond} {
		t.Run(interval.String(), func(t *testing.T) {
			t.Parallel()
			src := newMockSource(nil, true)
			e := newPaced(src, interval)
			cancel, done := runEngine(t, e)

			var pushed atomic.Uint64
			stop := make(chan struct{})
			var prod sync.WaitGroup
			prod.Add(1)
			go func() {
				defer prod.Done()
				rng := rand.New(rand.NewSource(7))
				for {
					select {
					case <-stop:
						return
					default:
					}
					k := 1 + rng.Intn(3)
					src.push(mkEvents(k)...)
					pushed.Add(uint64(k))
					if rng.Intn(4) == 0 {
						time.Sleep(time.Duration(rng.Intn(300)) * time.Microsecond)
					}
				}
			}()

			var wg sync.WaitGroup
			for g := 0; g < 8; g++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := 0; i < 150; i++ {
						before := pushed.Load()
						if err := e.Sync(context.Background()); err != nil {
							t.Errorf("Sync() error = %v", err)
							return
						}
						if got := e.eventsProcessed.Load() + e.queueOverflow.Load(); got < before {
							t.Errorf("after Sync processed+overflow = %d, want >= %d pushed before the call", got, before)
							return
						}
					}
				}()
			}
			wg.Wait()
			close(stop)
			prod.Wait()
			cancel()
			waitDone(t, done, 5*time.Second)
			if v := src.violations.Load(); v != 0 {
				t.Errorf("%d source calls after drain", v)
			}
		})
	}
}

func TestSyncAfterExit(t *testing.T) {
	t.Parallel()

	src := newMockSource(mkEvents(3), false)
	e := newPaced(src, 10*time.Second)
	_, done := runEngine(t, e)
	waitDone(t, done, 5*time.Second)

	wakes, waits, reads := src.wakeCalls.Load(), src.waitCalls.Load(), src.readCalls.Load()
	start := time.Now()
	if err := e.syncReader(context.Background()); err != nil {
		t.Errorf("syncReader() after exit = %v, want nil", err)
	}
	if err := e.Sync(context.Background()); !errors.Is(err, ErrEngineStopped) {
		t.Errorf("Sync() after exit = %v, want ErrEngineStopped", err)
	}
	if _, err := e.Query(context.Background(), 0, 1); !errors.Is(err, ErrEngineStopped) {
		t.Errorf("Query() after exit = %v, want ErrEngineStopped", err)
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Errorf("sync after exit took %v, want immediate", d)
	}
	if src.wakeCalls.Load() != wakes || src.waitCalls.Load() != waits || src.readCalls.Load() != reads {
		t.Error("source touched after the reader exited")
	}
	if v := src.violations.Load(); v != 0 {
		t.Errorf("%d source calls after drain", v)
	}
}

func TestAbandonedWaiter(t *testing.T) {
	t.Parallel()

	src := newMockSource(nil, true)
	boom := errors.New("boom")
	src.setReadErr(boom)
	e := newPaced(src, time.Millisecond)
	e.syncCap = 50 * time.Millisecond
	cancel, done := runEngine(t, e)

	if err := e.Sync(context.Background()); !errors.Is(err, ErrSyncTimeout) {
		t.Fatalf("Sync() with a failing source = %v, want ErrSyncTimeout", err)
	}

	// The abandoned waiter is released by the first clean drain; nobody is
	// listening and nothing may panic or close it twice.
	src.setReadErr(nil)
	src.push(mkEvents(100)...)
	waitFor(t, 2*time.Second, func() bool { return e.eventsProcessed.Load() == 100 })

	waitFor(t, time.Second, func() bool {
		e.rs.mu.Lock()
		defer e.rs.mu.Unlock()
		return len(e.rs.waiters) == 0
	})

	// One more abandoned at exit: exit() must close it exactly once.
	e.syncCap = 20 * time.Millisecond
	src.setReadErr(boom)
	if err := e.Sync(context.Background()); !errors.Is(err, ErrSyncTimeout) {
		t.Fatalf("second Sync() = %v, want ErrSyncTimeout", err)
	}
	src.setReadErr(nil)
	cancel()
	waitDone(t, done, 5*time.Second)
	if got := e.queueOverflow.Load(); got != 0 {
		t.Errorf("QueueOverflow = %d, want 0", got)
	}
}

func TestConcurrentSyncsRacingStop(t *testing.T) {
	t.Parallel()

	for round := 0; round < 20; round++ {
		src := newMockSource(mkEvents(10), true)
		e := newPaced(src, time.Duration(round%3)*5*time.Millisecond)
		cancel, done := runEngine(t, e)

		var wg sync.WaitGroup
		for g := 0; g < 12; g++ {
			wg.Add(1)
			go func(g int) {
				defer wg.Done()
				for {
					var err error
					if g%2 == 0 {
						err = e.Sync(context.Background())
					} else {
						_, err = e.Query(context.Background(), 0, 5)
					}
					if errors.Is(err, ErrEngineStopped) {
						return
					}
					if err != nil {
						t.Errorf("sync during shutdown: %v", err)
						return
					}
				}
			}(g)
		}
		time.Sleep(time.Duration(round%5) * time.Millisecond)
		cancel()
		waitDone(t, done, 5*time.Second)
		wg.Wait()
		if v := src.violations.Load(); v != 0 {
			t.Fatalf("round %d: %d source calls (Wake/WaitReady) after drain", round, v)
		}
	}
}

func TestErrorMidBatch(t *testing.T) {
	t.Parallel()

	src := newMockSource(mkEvents(10), true)
	boom := errors.New("boom")
	src.injectErrAfter(4, boom, 25)
	e := newPaced(src, 10*time.Second)

	// Registered before the reader starts so it is in the first drain's set.
	w := make(chan struct{})
	e.rs.waiters = append(e.rs.waiters, w)
	_, _ = runEngine(t, e)

	waitFor(t, 2*time.Second, func() bool { return e.ringReadErrors.Load() >= 5 })
	waitFor(t, time.Second, func() bool { return e.eventsProcessed.Load() == 4 })
	select {
	case <-w:
		t.Fatal("waiter released after a drain that ended in an error")
	default:
	}

	select {
	case <-w:
	case <-time.After(2 * time.Second):
		t.Fatal("waiter never released after the error cleared")
	}
	waitFor(t, time.Second, func() bool { return e.eventsProcessed.Load() == 10 })
}

func TestErrorPathsDoNotSpin(t *testing.T) {
	t.Parallel()

	const window = 100 * time.Millisecond
	bound := uint64(window/minErrorSleep) + 10
	boom := errors.New("boom")

	measure := func(t *testing.T, e *Engine) uint64 {
		t.Helper()
		before := e.ringReadErrors.Load()
		time.Sleep(window)
		return e.ringReadErrors.Load() - before
	}

	t.Run("ReadBatch I=0", func(t *testing.T) {
		t.Parallel()
		src := newMockSource(nil, true)
		src.setReadErr(boom)
		e := newPaced(src, 0)
		cancel, done := runEngine(t, e)
		if got := measure(t, e); got == 0 || got > bound {
			t.Errorf("errors in %v = %d, want 1..%d", window, got, bound)
		}
		src.setReadErr(nil)
		cancel()
		waitDone(t, done, 5*time.Second)
	})

	t.Run("ReadBatch after stopping", func(t *testing.T) {
		t.Parallel()
		src := newMockSource(nil, true)
		src.setReadErr(boom)
		e := newPaced(src, 10*time.Second)
		cancel, done := runEngine(t, e)
		cancel()
		<-e.stopping
		if got := measure(t, e); got == 0 || got > bound {
			t.Errorf("errors in %v after stopping = %d, want 1..%d", window, got, bound)
		}
		src.setReadErr(nil)
		waitDone(t, done, 5*time.Second)
	})

	t.Run("WaitReady I=0", func(t *testing.T) {
		t.Parallel()
		src := newMockSource(nil, true)
		src.setWaitErr(boom)
		e := newPaced(src, 0)
		cancel, done := runEngine(t, e)
		if got := measure(t, e); got == 0 || got > bound {
			t.Errorf("errors in %v = %d, want 1..%d", window, got, bound)
		}
		src.setWaitErr(nil)
		cancel()
		waitDone(t, done, 5*time.Second)
	})

	t.Run("WaitReady after stopping", func(t *testing.T) {
		t.Parallel()
		src := newMockSource(nil, true)
		src.hold()
		src.setWaitErr(boom)
		e := newPaced(src, 0)
		cancel, done := runEngine(t, e)
		cancel()
		<-e.stopping
		if got := measure(t, e); got == 0 || got > bound {
			t.Errorf("errors in %v after stopping = %d, want 1..%d", window, got, bound)
		}
		src.setWaitErr(nil)
		src.openGate()
		waitDone(t, done, 5*time.Second)
	})
}

func TestBarrierProcessesQueuedEvents(t *testing.T) {
	t.Parallel()

	e := newPaced(newMockSource(nil, true), time.Hour)
	for _, ev := range mkEvents(5) {
		e.eventChan <- ev
	}
	subs := map[uint64]chan bpf.Event{}
	e.processPending(subs)
	if got := e.eventsProcessed.Load(); got != 5 {
		t.Fatalf("EventsProcessed = %d, want 5", got)
	}
	if got := len(e.aggregator.Current().Edges); got != 1 {
		t.Fatalf("aggregator edges = %d, want 1", got)
	}
}

func TestBarrierQueuedEventsAppearInTop(t *testing.T) {
	t.Parallel()

	// Reader parked in a long sleep after its first drain; the events are fed
	// straight into eventChan, so only pipelineG's barrier can account for them.
	src := newMockSource(mkEvents(1), true)
	e := newPaced(src, 10*time.Second)
	_, _ = runEngine(t, e)
	waitFor(t, time.Second, func() bool { return e.eventsProcessed.Load() == 1 })

	for _, ev := range mkEvents(40) {
		e.eventChan <- ev
	}
	resp, err := e.request(context.Background(), topRequest{limit: 5})
	if err != nil {
		t.Fatalf("request() error = %v", err)
	}
	if len(resp.ranked) != 1 || resp.ranked[0].Stats.Established != 41 {
		t.Fatalf("top = %+v, want one edge with 41 established", resp.ranked)
	}
	if res, err := e.request(context.Background(), topRequest{barrier: true}); err != nil || len(res.ranked) != 0 {
		t.Fatalf("barrier reply = %+v, %v, want empty", res, err)
	}
}

func TestBarrierClosedChannelNoZeroEvents(t *testing.T) {
	t.Parallel()

	e := newPaced(newMockSource(nil, true), time.Hour)
	for _, ev := range mkEvents(2) {
		e.eventChan <- ev
	}
	close(e.eventChan)

	// n is larger than what is queued, so the loop must stop on the closed
	// channel instead of feeding zero-value events to the aggregator.
	e.processN(5, map[uint64]chan bpf.Event{})
	if got := e.eventsProcessed.Load(); got != 2 {
		t.Fatalf("EventsProcessed = %d, want 2", got)
	}

	// Closed and empty: nothing to process, nothing fabricated.
	e.processN(5, map[uint64]chan bpf.Event{})
	if got := e.eventsProcessed.Load(); got != 2 {
		t.Fatalf("EventsProcessed after empty closed channel = %d, want 2", got)
	}
	edges := e.aggregator.Current().Edges
	for k := range edges {
		if k.DestinationAddr != "10.0.0.1" {
			t.Errorf("unexpected edge %+v", k)
		}
	}

	// The post-close request loop answers a barrier without Rank.
	resp := make(chan topResult, 1)
	e.topReqChan <- topRequest{barrier: true, resp: resp}
	done := make(chan struct{})
	go func() { e.pipelineG(); close(done) }()
	res := <-resp
	<-done
	if len(res.ranked) != 0 || res.window.Edges != nil {
		t.Fatalf("barrier reply on closed eventChan = %+v, want empty", res)
	}
	if got := e.eventsProcessed.Load(); got != 2 {
		t.Fatalf("EventsProcessed after pipelineG = %d, want 2", got)
	}
}

// spinEnricher burns d of CPU per Resolve. time.Sleep at this scale is rounded
// up to a timer tick (about 1 ms under WSL2), which would make the pipeline
// slower than the test intends.
type spinEnricher struct{ d time.Duration }

func (s spinEnricher) Resolve(uint64, uint32) (enrich.EnrichedInfo, bool) {
	for start := time.Now(); time.Since(start) < s.d; {
	}
	return enrich.EnrichedInfo{}, false
}

func TestSyncUnderOverload(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping overload test in short mode")
	}
	t.Parallel()

	src := newMockSource(nil, true)
	e := NewEngine(src, spinEnricher{20 * time.Microsecond}, time.Hour, aggregate.DefaultMaxEdges,
		WithRingPollInterval(5*time.Millisecond))
	cancel, done := runEngine(t, e)

	stop := make(chan struct{})
	var prod sync.WaitGroup
	prod.Add(1)
	go func() {
		defer prod.Done()
		batch := mkEvents(200)
		for {
			select {
			case <-stop:
				return
			default:
			}
			src.push(batch...)
			time.Sleep(time.Millisecond)
		}
	}()

	for end := time.Now().Add(1500 * time.Millisecond); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		start := time.Now()
		if err := e.Sync(context.Background()); err != nil {
			t.Fatalf("Sync() under overload = %v", err)
		}
		if d := time.Since(start); d >= 2*time.Second {
			t.Fatalf("Sync took %v under overload, want < 2s", d)
		}
	}
	close(stop)
	prod.Wait()
	if e.queueOverflow.Load() == 0 {
		t.Error("test did not overload the pipeline (no overflow)")
	}
	cancel()
	waitDone(t, done, 10*time.Second)
}

// countingHandler records every log record's message and attributes.
type countingHandler struct {
	mu   sync.Mutex
	msgs []string
	cnts []int64
}

func (h *countingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *countingHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.msgs = append(h.msgs, r.Message)
	var cnt int64 = -1
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "count" {
			cnt = int64(a.Value.Uint64())
		}
		return true
	})
	h.cnts = append(h.cnts, cnt)
	return nil
}
func (h *countingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *countingHandler) WithGroup(string) slog.Handler      { return h }

func TestOverflowLoggedOncePerBatch(t *testing.T) {
	t.Parallel()

	h := &countingHandler{}
	e := newPaced(newMockSource(nil, true), time.Hour, WithLogger(slog.New(h)))

	e.deliver(mkEvents(eventChanCap + 100)) // 100 dropped
	e.deliver(mkEvents(7))                  // 7 dropped
	e.deliver(nil)

	var warns []int64
	h.mu.Lock()
	for i, m := range h.msgs {
		if m == "agent: eventChan overflow, event dropped" {
			warns = append(warns, h.cnts[i])
		}
	}
	h.mu.Unlock()
	if len(warns) != 2 || warns[0] != 100 || warns[1] != 7 {
		t.Fatalf("overflow warns = %v, want one per overflowing batch with counts [100 7]", warns)
	}
	if got := e.queueOverflow.Load(); got != 107 {
		t.Errorf("QueueOverflow = %d, want 107", got)
	}
}

func TestDecodeErrorsCounted(t *testing.T) {
	t.Parallel()

	src := newMockSource(nil, false)
	src.pushBad(7)
	src.push(mkEvents(3)...)
	e := newPaced(src, 0)
	_, done := runEngine(t, e)
	waitDone(t, done, 5*time.Second)

	snap := e.HealthSnapshot()
	if snap.DecodeErrors != 7 || snap.EventsProcessed != 3 {
		t.Errorf("DecodeErrors = %d, EventsProcessed = %d, want 7 and 3", snap.DecodeErrors, snap.EventsProcessed)
	}
	if got := snap.CounterMap()["go_decode_errors"]; got != 7 {
		t.Errorf("go_decode_errors = %d, want 7", got)
	}
	if snap.RingPolls == 0 {
		t.Error("RingPolls = 0, want > 0")
	}
}

func TestMaxRecordsBoundHoldsUnderDecodeFlood(t *testing.T) {
	t.Parallel()

	// Each ReadBatch call returns one decodable record (limit 1) and skips the
	// two undecodable ones before the next; with maxRecords 10 a drain must
	// stop after about 10 consumed records, bad ones included.
	src := newMockSource(nil, false)
	src.maxRecords = 10
	src.batchLimit = func() int { return 1 }
	for i := 0; i < 100; i++ {
		src.recs = append(src.recs, mockRec{ev: mkEvents(1)[0]}, mockRec{bad: true}, mockRec{bad: true})
	}
	e := newPaced(src, 0)
	_, done := runEngine(t, e)
	waitDone(t, done, 5*time.Second)

	if polls := e.ringPolls.Load(); polls < 25 {
		t.Errorf("RingPolls = %d, want >= 25 (300 records at <= ~12 per drain)", polls)
	}
	snap := e.HealthSnapshot()
	if snap.EventsProcessed+snap.QueueOverflow+snap.DecodeErrors != 300 {
		t.Errorf("conservation broken: %+v", snap)
	}
}
