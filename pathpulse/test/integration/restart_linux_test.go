//go:build integration && linux

package integration_test

import (
	"context"
	"net"
	"testing"
	"time"

	"pathpulse/internal/agent"
	"pathpulse/internal/aggregate"
	pathbpf "pathpulse/internal/bpf"
	"pathpulse/internal/enrich"
)

// TestRestartBPFReattach proves the daemon can shut down cleanly and, when
// started fresh, correctly track new connections with no leftover corruption
// or resource leak from the previous run. Specifically:
//
//	(a) BPF programs detach and re-attach across two Open()/Close() cycles
//	    without a stale kernel object or pinned map blocking the second load.
//	(b) The second instance's fresh counters reflect only post-restart traffic,
//	    not leftover counts from instance one (which would indicate a
//	    process-level or kernel-level leak).
//	(c) Shutdown of instance one completes within a bounded time (no hang),
//	    matching ADR 0005's shutdown-sequence guarantees.
//
// This does NOT prove "no data lost across the restart." There is no disk
// spool (an explicit V2 candidate per PROJECT_SCOPE.md), so pre-restart
// in-flight data is gone by design — a fresh Engine has a fresh aggregator
// and fresh counters. That is expected V1 behavior, not a bug.
func TestRestartBPFReattach(t *testing.T) {
	const shutdownTimeout = 5 * time.Second

	// --- Instance 1: open, run, observe traffic, shut down cleanly ---

	source1, err := pathbpf.Open()
	if err != nil {
		t.Fatalf("open eBPF source (instance 1, run as root): %v", err)
	}

	ctx1, cancel1 := context.WithCancel(context.Background())
	enricher1 := enrich.NewCachingEnricher(&noopResolver{}, 60*time.Second, 100)
	engine1 := agent.NewEngine(source1, enricher1, 5*time.Second, aggregate.DefaultMaxEdges)

	engineDone1 := make(chan error, 1)
	go func() { engineDone1 <- engine1.Run(ctx1) }()

	// Poll Ready() rather than blind sleep: the atomic load on e.ready
	// synchronizes-with the atomic store in Run() (which follows the
	// non-atomic startedAt write), so HealthSnapshot() below can safely
	// read startedAt without a data race.
	waitReady(t, engine1, 5*time.Second, "instance 1")

	sub1, unsub1, err := engine1.Subscribe(ctx1)
	if err != nil {
		cancel1()
		<-engineDone1
		source1.Close()
		t.Fatalf("subscribe (instance 1): %v", err)
	}

	// Generate loopback connections (refused is fine; BPF sees the attempt).
	for i := 0; i < 5; i++ {
		c, dialErr := net.DialTimeout("tcp", "127.0.0.1:1", 100*time.Millisecond)
		if dialErr == nil {
			c.Close()
		}
	}

	comm := selfCommand()
	observed1 := waitForMatchingEvents(t, sub1, comm, 1, 15*time.Second, "instance 1")
	t.Logf("instance 1: observed %d events from %q", observed1, comm)
	unsub1()

	snap1 := engine1.HealthSnapshot()
	if snap1.EventsProcessed == 0 {
		t.Fatal("instance 1: expected EventsProcessed > 0 before shutdown")
	}
	t.Logf("instance 1 health: EventsProcessed=%d", snap1.EventsProcessed)

	// Cancel context (simulates SIGTERM) and confirm Run returns promptly.
	cancel1()

	select {
	case err := <-engineDone1:
		if err != nil {
			t.Fatalf("instance 1 Run returned error: %v", err)
		}
	case <-time.After(shutdownTimeout):
		t.Fatal("instance 1 shutdown did not complete within timeout (possible hang)")
	}

	// source.Close() only after Run returns (ADR 0005 step 10).
	if err := source1.Close(); err != nil {
		t.Fatalf("close source (instance 1): %v", err)
	}
	t.Log("instance 1: shut down cleanly")

	// --- Instance 2: fresh open proves BPF re-attaches after clean detach ---

	source2, err := pathbpf.Open()
	if err != nil {
		t.Fatalf("open eBPF source (instance 2, re-attach after clean detach): %v", err)
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	enricher2 := enrich.NewCachingEnricher(&noopResolver{}, 60*time.Second, 100)
	engine2 := agent.NewEngine(source2, enricher2, 5*time.Second, aggregate.DefaultMaxEdges)

	engineDone2 := make(chan error, 1)
	go func() { engineDone2 <- engine2.Run(ctx2) }()

	waitReady(t, engine2, 5*time.Second, "instance 2")

	// Fresh engine counters must start at zero — no leak from instance 1.
	snap2pre := engine2.HealthSnapshot()
	if snap2pre.EventsProcessed != 0 {
		t.Fatalf("instance 2: EventsProcessed=%d at startup, want 0 (counter leak)", snap2pre.EventsProcessed)
	}

	sub2, unsub2, err := engine2.Subscribe(ctx2)
	if err != nil {
		cancel2()
		<-engineDone2
		source2.Close()
		t.Fatalf("subscribe (instance 2): %v", err)
	}

	// Generate new loopback connections for the restarted instance.
	for i := 0; i < 5; i++ {
		c, dialErr := net.DialTimeout("tcp", "127.0.0.1:1", 100*time.Millisecond)
		if dialErr == nil {
			c.Close()
		}
	}

	observed2 := waitForMatchingEvents(t, sub2, comm, 1, 15*time.Second, "instance 2")
	t.Logf("instance 2: observed %d events from %q", observed2, comm)
	unsub2()

	snap2post := engine2.HealthSnapshot()
	if snap2post.EventsProcessed == 0 {
		t.Fatal("instance 2: expected EventsProcessed > 0 after generating traffic")
	}
	t.Logf("instance 2 health: EventsProcessed=%d", snap2post.EventsProcessed)

	// --- Shutdown instance 2 ---

	cancel2()

	select {
	case err := <-engineDone2:
		if err != nil {
			t.Fatalf("instance 2 Run returned error: %v", err)
		}
	case <-time.After(shutdownTimeout):
		t.Fatal("instance 2 shutdown did not complete within timeout (possible hang)")
	}

	if err := source2.Close(); err != nil {
		t.Fatalf("close source (instance 2): %v", err)
	}
	t.Log("instance 2: shut down cleanly")
}

// waitReady polls engine.Ready() until it returns true or the timeout expires.
// The atomic load inside Ready() synchronizes-with Run()'s atomic store,
// which follows the non-atomic startedAt write — so after waitReady returns,
// HealthSnapshot() can safely read startedAt without a data race.
func waitReady(t *testing.T, engine *agent.Engine, timeout time.Duration, label string) {
	t.Helper()
	deadline := time.After(timeout)
	for !engine.Ready() {
		select {
		case <-deadline:
			t.Fatalf("%s: engine did not become ready within %v", label, timeout)
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}
}

// waitForMatchingEvents reads from a subscriber channel until at least want
// events with a matching comm string arrive, or the timeout expires.
func waitForMatchingEvents(t *testing.T, ch <-chan pathbpf.Event, comm string, want int, timeout time.Duration, label string) int {
	t.Helper()
	deadline := time.After(timeout)
	var matched int
	for matched < want {
		select {
		case event, ok := <-ch:
			if !ok {
				t.Fatalf("%s: subscriber channel closed after %d/%d matching events", label, matched, want)
			}
			if event.Command == comm {
				matched++
			}
		case <-deadline:
			t.Fatalf("%s: timed out waiting for events (got %d/%d matching %q)", label, matched, want, comm)
		}
	}
	return matched
}
