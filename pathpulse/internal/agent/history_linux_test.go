//go:build linux

package agent

import (
	"context"
	"sync"
	"testing"
	"time"

	"pathpulse/internal/aggregate"
)

func startHistoryEngine(t *testing.T, window time.Duration) (*Engine, *mockSource) {
	t.Helper()
	src := newMockSource(nil, true)
	engine := NewEngine(src, &mockEnricher{}, window, aggregate.DefaultMaxEdges)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = engine.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	waitFor(t, time.Second, engine.Ready)
	return engine, src
}

func TestWindowsRequestOverUnixSocket(t *testing.T) {
	// A 100 ns window: events 1000 ns apart each start a new one.
	engine, src := startHistoryEngine(t, 100*time.Nanosecond)
	sock := startUnix(t, engine)

	started := connectOutcomeEvent("10.0.0.1", 443, aggregate.OutcomeEstablished, 1000)
	started.Kind = aggregate.KindConnectStarted
	src.push(
		started,
		connectOutcomeEvent("10.0.0.1", 443, aggregate.OutcomeEstablished, 1010),
		connectOutcomeEvent("10.0.0.2", 80, aggregate.OutcomeSetupError, 2000),
		connectOutcomeEvent("10.0.0.3", 80, aggregate.OutcomeEstablished, 3000), // still in progress
	)
	ctx := context.Background()
	if err := engine.Sync(ctx); err != nil {
		t.Fatal(err)
	}

	got, err := QueryWindows(ctx, sock, 0)
	if err != nil {
		t.Fatalf("QueryWindows: %v", err)
	}
	if got.Dropped || len(got.Windows) != 2 {
		t.Fatalf("want 2 completed windows and no drop, got %d dropped=%v", len(got.Windows), got.Dropped)
	}
	w0 := got.Windows[0]
	if w0.StartNS != 1000 || w0.EndNS != 1100 || len(w0.Edges) != 1 {
		t.Fatalf("window 0: %+v", w0)
	}
	e := w0.Edges[0]
	if e.TGID != 4242 || e.Command != "testproc" || e.DestinationAddr != "10.0.0.1" || e.DestinationPort != 443 ||
		e.Attempts != 1 || e.Established != 1 || e.Failed != 0 {
		t.Fatalf("edge: %+v", e)
	}
	if e := got.Windows[1].Edges[0]; e.Failed != 1 || e.Established != 0 {
		t.Fatalf("window 1 edge: %+v", e)
	}

	// since_ns filters on window end.
	got, err = QueryWindows(ctx, sock, 1100)
	if err != nil || len(got.Windows) != 1 || got.Windows[0].StartNS != 2000 {
		t.Fatalf("since 1100: %+v err %v", got, err)
	}
	if snap := engine.HealthSnapshot(); snap.WindowHistoryEdges != 2 || snap.WindowHistoryDropped != 0 {
		t.Fatalf("gauges: edges %d dropped %d, want 2 and 0", snap.WindowHistoryEdges, snap.WindowHistoryDropped)
	}
}

// Rotation (pipelineG) and readers (socket handlers, Windows, HealthSnapshot)
// run together; under -race this is the history's concurrency test.
func TestWindowHistoryConcurrentRotationAndReads(t *testing.T) {
	engine, src := startHistoryEngine(t, 100*time.Nanosecond)
	sock := startUnix(t, engine)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for r := 0; r < 3; r++ {
		wg.Add(1)
		go func(viaSocket bool) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				var n int
				if viaSocket {
					resp, err := QueryWindows(context.Background(), sock, 0)
					if err != nil {
						t.Errorf("QueryWindows: %v", err)
						return
					}
					n = len(resp.Windows)
				} else {
					n = len(engine.Windows(0).Windows)
					_ = engine.HealthSnapshot()
				}
				if n > HistoryMaxWindows {
					t.Errorf("read %d windows, over the cap of %d", n, HistoryMaxWindows)
					return
				}
			}
		}(r == 0)
	}

	const events = 3000
	for i := 0; i < events; i++ {
		src.push(connectOutcomeEvent("10.0.0.1", uint16(1+i%50), aggregate.OutcomeEstablished, uint64(1000+i*1000)))
		if i%500 == 499 {
			waitFor(t, 5*time.Second, func() bool { return engine.eventsProcessed.Load() >= uint64(i+1) })
		}
	}
	waitFor(t, 5*time.Second, func() bool { return engine.eventsProcessed.Load() >= events })
	close(stop)
	wg.Wait()

	// Each event but the last closed a window; every one is either retained or counted.
	snap := engine.HealthSnapshot()
	kept := uint64(len(engine.Windows(0).Windows))
	if snap.AggregatorWindowsCompleted != events-1 {
		t.Fatalf("completed %d windows, want %d", snap.AggregatorWindowsCompleted, events-1)
	}
	if kept != HistoryMaxWindows || snap.WindowHistoryDropped != events-1-kept {
		t.Fatalf("kept %d dropped %d, want %d and %d", kept, snap.WindowHistoryDropped, HistoryMaxWindows, events-1-kept)
	}
}
