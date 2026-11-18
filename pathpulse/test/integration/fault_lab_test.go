//go:build integration && linux

package integration_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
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
		OldState:        e.OldState,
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

	// The test runs as root, so it must not build the helper itself
	// (docs/DEVELOPMENT.md: never run the Go tool as root); it uses the
	// copy built unprivileged next to the test binary. Copy rather than
	// link it: bin/ need not be on the temp dir's filesystem.
	helper := findDialHelper(t)
	tempDir := t.TempDir()
	binA := filepath.Join(tempDir, "pp-dial-a")
	binB := filepath.Join(tempDir, "pp-dial-b")
	copyExecutable(t, helper, binA)
	// The kernel derives comm from the exec'd filename (d_name), not the
	// inode or argv[0], so one binary hard-linked under two names gives
	// two openers distinct identities.
	if err := os.Link(binA, binB); err != nil {
		t.Fatalf("hard link dial-helper as %s: %v", binB, err)
	}

	source, err := pathbpf.Open()
	if err != nil {
		t.Fatalf("open eBPF source: %v", err)
	}
	defer func() { _ = source.Close() }()

	const observeFor = 25 * time.Second
	source.SetDeadline(time.Now().Add(observeFor))

	peerAddrA, peerPortA := splitHostPort(t, addrA)
	peerAddrB, peerPortB := splitHostPort(t, addrB)
	expectedCommand := map[string]string{
		fmt.Sprintf("%s:%d", peerAddrA, peerPortA): "pp-dial-a",
		fmt.Sprintf("%s:%d", peerAddrB, peerPortB): "pp-dial-b",
	}

	// Loss is applied only to the client's egress, so one connection
	// retransmits only if its SYN or FIN is dropped (~75% per opener at
	// 50% loss, ~56% for both). Each opener therefore dials repeatedly
	// until stopped below; its own duration bound is only a backstop.
	openerA := startOpener(t, binA, addrA, observeFor+5*time.Second)
	openerB := startOpener(t, binB, addrB, observeFor+5*time.Second)

	seenFrom := map[string]bool{"pp-dial-a": false, "pp-dial-b": false}
	checked := 0
	for !seenFrom["pp-dial-a"] || !seenFrom["pp-dial-b"] {
		event, err := source.Read()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("timed out waiting for retransmits from both openers under 50%% loss: pp-dial-a=%v pp-dial-b=%v (%s; %s)",
					seenFrom["pp-dial-a"], seenFrom["pp-dial-b"], openerA.stop(), openerB.stop())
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
		checked++
	}

	// Both openers must still be dialing now. One that exited early
	// (crash, bad arguments) would mean the two were not running
	// concurrently for the whole observation window.
	for _, o := range []*opener{openerA, openerB} {
		if status := o.stop(); !o.killed {
			t.Errorf("opener exited before the test stopped it: %s", status)
		}
	}
	t.Logf("checked %d retransmit events; each was attributed to the opener that owns its destination", checked)
}

// dialHelperName is the file name the dial-helper fixture is built to,
// next to the integration test binary (see docs/DEVELOPMENT.md and the
// Makefile's integration target).
const dialHelperName = "pathpulse-dial-helper"

// dialHelperEnv overrides where the dial-helper binary is found, for runs
// where the test binary does not sit next to it.
const dialHelperEnv = "PATHPULSE_DIAL_HELPER"

// findDialHelper returns the path of the prebuilt dial-helper binary. A
// missing helper is a setup error and fails the test rather than skipping
// it, so the attribution check cannot silently drop out of the suite.
func findDialHelper(t *testing.T) string {
	t.Helper()
	path := os.Getenv(dialHelperEnv)
	if path == "" {
		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("locate the test binary to find %s next to it: %v", dialHelperName, err)
		}
		path = filepath.Join(filepath.Dir(exe), dialHelperName)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("dial-helper binary not found: %v\n"+
			"Build it unprivileged next to the test binary first:\n"+
			"  go build -buildvcs=false -o bin/%s ./test/integration/cmd/dial-helper\n"+
			"(`make integration` does this), or set %s to its path.",
			err, dialHelperName, dialHelperEnv)
	}
	return path
}

func copyExecutable(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatalf("open %s: %v", src, err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		t.Fatalf("create %s: %v", dst, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		t.Fatalf("copy %s to %s: %v", src, dst, err)
	}
	if err := out.Close(); err != nil {
		t.Fatalf("close %s: %v", dst, err)
	}
}

// opener is one running dial-helper process; its comm is its file name.
type opener struct {
	comm    string
	cmd     *exec.Cmd
	stderr  bytes.Buffer
	stopped bool
	killed  bool // still running when stop killed it
	waitErr error
}

func startOpener(t *testing.T, bin, addr string, maxDuration time.Duration) *opener {
	t.Helper()
	o := &opener{comm: filepath.Base(bin)}
	o.cmd = exec.Command(bin, addr, maxDuration.String())
	o.cmd.Stderr = &o.stderr
	if err := o.cmd.Start(); err != nil {
		t.Fatalf("start opener %s: %v", o.comm, err)
	}
	t.Cleanup(func() { o.stop() })
	return o
}

// stop kills and reaps the opener (idempotent) and describes how it ended.
// Killing an opener that already exited does not change its wait status,
// so killed is true only if it was still running.
func (o *opener) stop() string {
	if !o.stopped {
		o.stopped = true
		_ = o.cmd.Process.Kill()
		o.waitErr = o.cmd.Wait()
		var exitErr *exec.ExitError
		if errors.As(o.waitErr, &exitErr) {
			ws, ok := exitErr.Sys().(syscall.WaitStatus)
			o.killed = ok && ws.Signaled() && ws.Signal() == syscall.SIGKILL
		}
	}
	if o.killed {
		return o.comm + ": was still dialing"
	}
	return fmt.Sprintf("%s: exited on its own (%v), stderr: %q", o.comm, o.waitErr, o.stderr.String())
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
