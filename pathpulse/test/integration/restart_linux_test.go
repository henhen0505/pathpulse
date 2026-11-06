//go:build integration && linux

package integration_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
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
//	(b) The second instance inherits no state from instance one, checked two
//	    ways that hold no matter what else on the host is dialing:
//	    - process level: instance two's go_* counters are all zero before
//	      its Run starts. Nothing can have been processed yet at that point,
//	      so a nonzero value can only be carried over.
//	    - kernel level: instance one dials a marker address that nothing
//	      else uses. Instance two's source is then read directly, before its
//	      engine starts, until instance two's own marker connect arrives.
//	      No instance-one marker event may come first. The ring buffer is
//	      FIFO, so a record left over from instance one would be delivered
//	      ahead of anything instance two produced.
//	    bpf_* counters are not part of this check: they count host-wide
//	    traffic from the moment the programs attach, so they are rarely
//	    zero at startup on a real host.
//	(c) Shutdown of instance one completes within a bounded time (no hang),
//	    matching ADR 0005's shutdown-sequence guarantees.
//
// This does NOT prove "no data lost across the restart." There is no disk
// spool (an explicit V2 candidate per PROJECT_SCOPE.md), so pre-restart
// in-flight data is gone by design — a fresh Engine has a fresh aggregator
// and fresh counters. That is expected V1 behavior, not a bug.
func TestRestartBPFReattach(t *testing.T) {
	const shutdownTimeout = 5 * time.Second

	// Each instance dials its own marker address. Only this test dials them,
	// so an event's destination says which instance generated it.
	marker1, marker2 := reserveTwoLoopbackAddrs(t)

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
	dialN(marker1.String(), 5)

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

	// Kernel-level carry-over check, read straight from the source before
	// the engine owns it (an engine reader would consume leftovers before
	// a subscriber could see them).
	if msg := checkNoCarryOver(source2, comm, marker1, marker2, 10*time.Second); msg != "" {
		source2.Close()
		t.Fatalf("instance 2: %s", msg)
	}
	// readerG treats a deadline error as retryable, so clear it before the
	// engine starts reading.
	source2.SetDeadline(time.Time{})

	ctx2, cancel2 := context.WithCancel(context.Background())
	enricher2 := enrich.NewCachingEnricher(&noopResolver{}, 60*time.Second, 100)
	engine2 := agent.NewEngine(source2, enricher2, 5*time.Second, aggregate.DefaultMaxEdges)

	// Process-level carry-over check. Taken before Run starts: until then no
	// goroutine reads the source, so host traffic cannot move these counters
	// and any nonzero go_* value would be state inherited from instance 1.
	// (No race on startedAt either: Run, its only writer, has not started.)
	for name, value := range engine2.HealthSnapshot().CounterMap() {
		if strings.HasPrefix(name, "go_") && value != 0 {
			source2.Close()
			t.Fatalf("instance 2: %s=%d before Run, want 0 (state carried over from instance 1)", name, value)
		}
	}

	engineDone2 := make(chan error, 1)
	go func() { engineDone2 <- engine2.Run(ctx2) }()

	waitReady(t, engine2, 5*time.Second, "instance 2")

	sub2, unsub2, err := engine2.Subscribe(ctx2)
	if err != nil {
		cancel2()
		<-engineDone2
		source2.Close()
		t.Fatalf("subscribe (instance 2): %v", err)
	}

	// Generate new loopback connections for the restarted instance.
	dialN(marker2.String(), 5)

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

// reserveTwoLoopbackAddrs returns two distinct loopback addresses with
// nothing listening on them. Both listeners are held open together so the
// kernel cannot hand out the same port twice, then closed so a dial is
// refused immediately (BPF still sees the connect attempt).
func reserveTwoLoopbackAddrs(t *testing.T) (netip.AddrPort, netip.AddrPort) {
	t.Helper()
	l1, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	l2, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		l1.Close()
		t.Fatalf("reserve loopback port: %v", err)
	}
	a1, a2 := unmapped(l1.Addr()), unmapped(l2.Addr())
	l1.Close()
	l2.Close()
	return a1, a2
}

// unmapped returns addr in the 4-byte form pathbpf.Event.Destination uses,
// so the two compare equal with ==.
func unmapped(addr net.Addr) netip.AddrPort {
	ap := addr.(*net.TCPAddr).AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func dialN(addr string, n int) {
	for i := 0; i < n; i++ {
		c, err := net.DialTimeout("tcp4", addr, 100*time.Millisecond)
		if err == nil {
			c.Close()
		}
	}
}

// checkNoCarryOver dials newMarker once and reads source until this
// process's connect to newMarker arrives. Any event from this process to
// oldMarker read before then can only be a record left over from a previous
// instance. Returns "" on success, else a failure description. Events from
// other processes are ignored, so background host traffic cannot affect
// the result.
func checkNoCarryOver(source *pathbpf.Source, comm string, oldMarker, newMarker netip.AddrPort, timeout time.Duration) string {
	source.SetDeadline(time.Now().Add(timeout))
	dialN(newMarker.String(), 1)
	for {
		event, err := source.Read()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return fmt.Sprintf("own marker connect to %s not observed within %v", newMarker, timeout)
			}
			return fmt.Sprintf("read event: %v", err)
		}
		if event.Command != comm {
			continue
		}
		switch event.Destination {
		case oldMarker:
			return fmt.Sprintf("received a %s event for instance 1's marker %s before its own marker (state carried over from instance 1)",
				event.Kind, oldMarker)
		case newMarker:
			return ""
		}
	}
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
