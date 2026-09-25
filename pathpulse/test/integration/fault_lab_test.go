//go:build integration && linux

package integration_test

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"pathpulse/internal/aggregate"
	pathbpf "pathpulse/internal/bpf"
)

func toAggregateEvent(e pathbpf.Event) aggregate.Event {
	return aggregate.Event{
		Kind:            e.Kind,
		Outcome:         e.Outcome,
		TGID:            e.TGID,
		Command:         e.Command,
		DestinationAddr: e.Destination.Addr().String(),
		DestinationPort: e.Destination.Port(),
		CgroupID:        e.CgroupID,
		ObservedAtNS:    e.ObservedAtNS,
		ConnectStartNS:  e.ConnectStartNS,
		RetransmitCount: e.RetransmitCount,
	}
}

// TestDelayedEstablishment injects real latency on a veth link with tc
// netem and asserts the observed establishment duration reflects it,
// rather than trusting the injected value blindly.
func TestDelayedEstablishment(t *testing.T) {
	lab := newNetnsLab(t)
	lab.applyNetem(t, "delay", "150ms")

	addr, cleanup := lab.startListener(t, 18080)
	defer cleanup()

	source, err := pathbpf.Open()
	if err != nil {
		t.Fatalf("open eBPF source: %v", err)
	}
	defer func() { _ = source.Close() }()

	source.SetDeadline(time.Now().Add(10 * time.Second))

	go func() {
		conn, dialErr := net.DialTimeout("tcp4", addr, 8*time.Second)
		if dialErr == nil {
			_ = conn.Close()
		}
	}()

	peerAddr, peerPort := splitHostPort(t, addr)
	wantCommand := selfCommand()
	for {
		event, err := source.Read()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("timed out waiting for delayed connection to %s", addr)
			}
			t.Fatalf("read event: %v", err)
		}
		if event.Command != wantCommand ||
			event.Kind != "connect_outcome" ||
			event.Destination.Addr().String() != peerAddr ||
			event.Destination.Port() != peerPort {
			continue
		}
		if event.Outcome != "established" {
			t.Fatalf("outcome = %q, want established", event.Outcome)
		}

		duration := time.Duration(event.ObservedAtNS - event.ConnectStartNS)
		// tc netem delay applies per direction on the host veth, so a
		// three-way handshake crosses it multiple times; 150ms one-way
		// should easily clear a 100ms floor without being so tight the
		// test flakes on scheduler jitter.
		if duration < 100*time.Millisecond {
			t.Fatalf("establishment duration = %s, want >= 100ms given 150ms injected delay", duration)
		}
		// 10s is deliberately generous (a 150ms one-way delay crosses the
		// handshake multiple times, worst case a few hundred ms); this
		// ceiling catches catastrophic regressions, not tight timing.
		if duration > 10*time.Second {
			t.Fatalf("establishment duration = %s, want <= 10s given 150ms injected delay", duration)
		}
		break
	}
}

// TestRetransmitAttribution injects packet loss and asserts retransmit
// events correlate to the correct opener (command, destination), not just
// that retransmits occur. A same-process test cannot prove attribution: the
// retransmit hook (connect.bpf.c's fill_event_from_metadata) reads the
// opener's identity from metadata stored at connect() time, never from the
// current kernel context, and comm is shared by every goroutine in this
// process. Proving cross-opener attribution requires two distinct OS
// processes with distinct comm values dialing two distinct destinations
// concurrently, then checking every observed retransmit event's Command
// against the opener that actually owns its Destination.
func TestRetransmitAttribution(t *testing.T) {
	lab := newNetnsLab(t)
	lab.applyNetem(t, "loss", "50%")

	addrA, cleanupA := lab.startListener(t, 18081)
	defer cleanupA()
	addrB, cleanupB := lab.startListener(t, 18082)
	defer cleanupB()

	tempDir := t.TempDir()
	binA := filepath.Join(tempDir, "pp-dial-a")
	binB := filepath.Join(tempDir, "pp-dial-b")

	buildCmd := exec.Command("go", "build", "-o", binA, "./cmd/dial-helper")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build dial-helper: %v\n%s", err, out)
	}
	// The kernel derives comm from the exec'd filename (d_name), not the
	// inode or argv[0], so one binary hard-linked under two names gives
	// two openers distinct identities without building twice.
	if err := os.Link(binA, binB); err != nil {
		t.Fatalf("hard link dial-helper as %s: %v", binB, err)
	}

	source, err := pathbpf.Open()
	if err != nil {
		t.Fatalf("open eBPF source: %v", err)
	}
	defer func() { _ = source.Close() }()

	source.SetDeadline(time.Now().Add(25 * time.Second))

	peerAddrA, peerPortA := splitHostPort(t, addrA)
	peerAddrB, peerPortB := splitHostPort(t, addrB)
	expectedCommand := map[string]string{
		fmt.Sprintf("%s:%d", peerAddrA, peerPortA): "pp-dial-a",
		fmt.Sprintf("%s:%d", peerAddrB, peerPortB): "pp-dial-b",
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = exec.Command(binA, addrA).Run()
	}()
	go func() {
		defer wg.Done()
		_ = exec.Command(binB, addrB).Run()
	}()

	seenFrom := map[string]bool{"pp-dial-a": false, "pp-dial-b": false}
	for !seenFrom["pp-dial-a"] || !seenFrom["pp-dial-b"] {
		event, err := source.Read()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("timed out waiting for retransmits from both openers under 50%% loss: pp-dial-a=%v pp-dial-b=%v",
					seenFrom["pp-dial-a"], seenFrom["pp-dial-b"])
			}
			t.Fatalf("read event: %v", err)
		}
		if event.Kind != "retransmit" {
			continue
		}
		destKey := event.Destination.String()
		wantCommand, ok := expectedCommand[destKey]
		if !ok {
			continue
		}
		if event.Command != wantCommand {
			t.Fatalf("retransmit to %s attributed to command %q, want %q (cross-opener misattribution)",
				destKey, event.Command, wantCommand)
		}
		if event.RetransmitCount == 0 {
			t.Fatalf("retransmit event to %s (command %q) has RetransmitCount == 0", destKey, event.Command)
		}
		seenFrom[wantCommand] = true
	}

	// Both helpers exit on their own (one dial attempt, 15s internal
	// timeout each) -- wait to confirm neither is left running.
	wg.Wait()
}

// TestBadEdgeRanksFirst is the MVP exit criterion from PROJECT_SCOPE.md:
// with two destinations, one degraded, pathpulse's ranking must put the
// degraded edge first. Per PROJECT_SCOPE.md this must hold across 10
// consecutive trials, not just once; the namespace/veth setup and the
// eBPF source are reused across all trials (BPF map state is empty
// between trials once each trial's connections drain: established
// metadata is deleted on TCP_CLOSE, refused-port metadata is deleted
// immediately in try_emit_outcome), but the ring buffer is explicitly
// drained after each trial so a late event from trial N is never
// misattributed to trial N+1 (command and destinations are identical
// across trials, so nothing else distinguishes them).
func TestBadEdgeRanksFirst(t *testing.T) {
	lab := newNetnsLab(t)

	healthyAddr, healthyCleanup := lab.startListener(t, 18090)
	defer healthyCleanup()

	// A second listener on an address with injected loss would need a
	// second veth; the simplest deterministic "bad" edge in a
	// single-veth lab is a refused port (immediate, no netem needed for
	// determinism) on the same peer namespace.
	badAddr := lab.peerAddr + ":18091" // nothing listens here

	source, err := pathbpf.Open()
	if err != nil {
		t.Fatalf("open eBPF source: %v", err)
	}
	defer func() { _ = source.Close() }()

	wantCommand := selfCommand()

	dial := func(addr string) {
		conn, dialErr := net.DialTimeout("tcp4", addr, 2*time.Second)
		if dialErr == nil {
			_ = conn.Close()
		}
	}

	const trials = 10
	for i := 0; i < trials; i++ {
		source.SetDeadline(time.Now().Add(10 * time.Second))

		var captured aggregate.Window
		agg := aggregate.NewAggregator(time.Hour, nil, func(w aggregate.Window) {
			captured = w
		})

		go func() {
			for j := 0; j < 5; j++ {
				dial(healthyAddr)
				dial(badAddr)
				time.Sleep(50 * time.Millisecond)
			}
		}()

		deadline := time.Now().Add(8 * time.Second)
		seenBadOutcome, seenGoodOutcome := 0, 0
		for time.Now().Before(deadline) && (seenBadOutcome < 3 || seenGoodOutcome < 3) {
			event, err := source.Read()
			if err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) {
					break
				}
				t.Fatalf("trial %d/%d: read event: %v", i+1, trials, err)
			}
			if event.Command != wantCommand {
				continue
			}
			agg.Observe(toAggregateEvent(event))
			if event.Kind != "connect_outcome" {
				continue
			}
			if event.Outcome == "established" {
				seenGoodOutcome++
			} else {
				seenBadOutcome++
			}
		}

		if seenBadOutcome == 0 || seenGoodOutcome == 0 {
			t.Fatalf("trial %d/%d: did not observe both outcomes: good=%d bad=%d",
				i+1, trials, seenGoodOutcome, seenBadOutcome)
		}

		agg.Flush()
		ranked := aggregate.Rank(captured, 0)
		if len(ranked) == 0 {
			t.Fatalf("trial %d/%d: expected at least one ranked edge", i+1, trials)
		}
		if ranked[0].Key.DestinationPort != 18091 {
			t.Fatalf("trial %d/%d: expected the refused edge (port 18091) to rank first, got %+v (score=%v)",
				i+1, trials, ranked[0].Key, ranked[0].Score)
		}
		if ranked[0].Stats.Failed == 0 {
			t.Fatalf("trial %d/%d: top-ranked edge has zero failures: %+v", i+1, trials, ranked[0].Stats)
		}

		// Drain the ring buffer so late events from this trial (e.g. a
		// connect_started for the last dial pair) are not read by the
		// next trial's loop and misattributed, since command and
		// destinations are identical across trials.
		source.SetDeadline(time.Now().Add(500 * time.Millisecond))
		for {
			_, err := source.Read()
			if err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) {
					break
				}
				t.Fatalf("trial %d/%d: drain: %v", i+1, trials, err)
			}
		}
	}
}

func splitHostPort(t *testing.T, addr string) (string, uint16) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split host:port %q: %v", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse port %q: %v", portStr, err)
	}
	return host, uint16(port)
}
