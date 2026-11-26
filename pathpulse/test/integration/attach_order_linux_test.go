//go:build integration && linux

package integration_test

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	pathbpf "pathpulse/internal/bpf"
)

// monotonicNS reads CLOCK_MONOTONIC, the clock behind the kernel's
// bpf_ktime_get_ns and so behind Event.ObservedAtNS.
func monotonicNS(t *testing.T) uint64 {
	t.Helper()
	var ts syscall.Timespec
	const clockMonotonic = 1
	if _, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, clockMonotonic, uintptr(unsafe.Pointer(&ts)), 0); errno != 0 {
		t.Fatalf("clock_gettime(CLOCK_MONOTONIC): %v", errno)
	}
	return uint64(ts.Sec)*uint64(time.Second) + uint64(ts.Nsec)
}

// reserveClosedPorts returns n loopback addresses that nothing listens on, so
// a dial to one is refused at once.
func reserveClosedPorts(t *testing.T, n int) []string {
	t.Helper()
	listeners := make([]net.Listener, 0, n)
	addrs := make([]string, 0, n)
	for i := 0; i < n; i++ {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("reserve port: %v", err)
		}
		listeners = append(listeners, l)
		addrs = append(addrs, l.Addr().String())
	}
	for _, l := range listeners {
		_ = l.Close()
	}
	return addrs
}

// TestAttachOrderPreventsIdentityInheritance checks that a connection opened
// after the agent attached is never reported under the identity of a process
// that was already dead.
//
// Process A dials in a tight loop while the agent attaches, then is killed.
// The kernel reuses freed socket structs quickly, so if the agent created a
// metadata entry for one of A's sockets before the hooks that delete entries
// were live, that entry is never cleaned up. Process B dials after A is gone;
// any event carrying A's command after that point is misattribution.
//
// Since the cookie checks (ADR 0008) a leftover entry no longer fails the
// next insert or lends its identity: a connect on its pointer replaces it
// (stale_replaced), another hook discards it on a cookie mismatch
// (stale_mismatch_*), and the discard records that it never claimed an
// outcome (stale_outcome_lost) or never saw its fexit (fexit_skip_evidence).
// Those counters are how a broken attach order shows now. With fentry
// attached last none of them can move, so each must be 0 from Open on.
// Attaching fentry first still fails this test, through those counters.
func TestAttachOrderPreventsIdentityInheritance(t *testing.T) {
	const (
		trials   = 5
		bDials   = 5000
		aCommand = "ppattach-a"
		bCommand = "ppattach-b"
	)

	helper := findDialHelper(t)
	tempDir := t.TempDir()
	binA := filepath.Join(tempDir, aCommand)
	binB := filepath.Join(tempDir, bCommand)
	copyExecutable(t, helper, binA)
	// comm comes from the exec'd file name, so one binary under two names
	// gives two distinct identities.
	if err := os.Link(binA, binB); err != nil {
		t.Fatalf("hard link dial-helper as %s: %v", binB, err)
	}

	for trial := 1; trial <= trials; trial++ {
		runAttachOrderTrial(t, trial, binA, binB, aCommand, bCommand, bDials)
	}
}

// leftoverEvidence are the counters that move only when a metadata entry
// outlived the connect that created it.
var leftoverEvidence = []string{
	"stale_replaced", "stale_replaced_same_socket",
	"stale_mismatch_fexit", "stale_mismatch_state_change", "stale_mismatch_retransmit",
	"stale_outcome_lost", "fexit_skip_evidence", "fexit_stale_same_socket",
}

// sentinelLimit bounds the wait for the sentinel event. It exceeds B's own
// 30 s limit so a slow B fails on its exit status, not on this timeout.
const sentinelLimit = 35 * time.Second

func runAttachOrderTrial(t *testing.T, trial int, binA, binB, aCommand, bCommand string, bDials int) {
	t.Helper()

	ports := reserveClosedPorts(t, 3)
	addrA, addrB, addrSentinel := ports[0], ports[1], ports[2]

	// A dials back to back (no pause) for up to 30 s; it never reaches the
	// dial limit before it is killed.
	a := exec.Command(binA, addrA, "30s", "1000000000")
	aOut, err := a.StdoutPipe()
	if err != nil {
		t.Fatalf("trial %d: A stdout pipe: %v", trial, err)
	}
	if err := a.Start(); err != nil {
		t.Fatalf("trial %d: start A: %v", trial, err)
	}
	// Until the wait goroutine below starts, a failure path reaps A itself.
	aWait := make(chan error, 1)
	aWaitStarted := false
	aReaped := false
	defer func() {
		if aReaped {
			return
		}
		_ = a.Process.Kill()
		if aWaitStarted {
			<-aWait
		} else {
			_ = a.Wait()
		}
	}()

	// Block until A has completed a dial, so it is certainly mid-loop when
	// the agent attaches.
	readyLine := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(aOut).ReadString('\n')
		readyLine <- strings.TrimSpace(line)
	}()
	select {
	case line := <-readyLine:
		if line != "ready" {
			_ = a.Process.Kill()
			_ = a.Wait()
			aReaped = true
			t.Fatalf("trial %d: A printed %q, want \"ready\"", trial, line)
		}
	case <-time.After(10 * time.Second):
		_ = a.Process.Kill()
		_ = a.Wait()
		aReaped = true
		t.Fatalf("trial %d: A never became ready", trial)
	}
	aWaitStarted = true
	go func() { aWait <- a.Wait() }()

	source, err := pathbpf.Open()
	if err != nil {
		t.Fatalf("trial %d: open eBPF source: %v", trial, err)
	}
	defer func() { _ = source.Close() }()

	// A must have been dialing for the whole attach. If it already exited,
	// the trial did not exercise the attach window.
	select {
	case err := <-aWait:
		aReaped = true
		t.Fatalf("trial %d: A exited before the agent finished attaching: %v", trial, err)
	default:
	}
	_ = a.Process.Kill()
	<-aWait
	aReaped = true

	// Let the exiting process's socket teardown finish so none of its events
	// land after the cutoff.
	time.Sleep(100 * time.Millisecond)
	pre, err := source.ReadStats()
	if err != nil {
		t.Fatalf("trial %d: read pre stats: %v", trial, err)
	}
	cutoff := monotonicNS(t)

	b := exec.Command(binB, addrB, "30s", fmt.Sprint(bDials))
	if err := b.Start(); err != nil {
		t.Fatalf("trial %d: start B: %v", trial, err)
	}

	// After B exits, dial the sentinel until told to stop. The first
	// connect_started to the sentinel is read after every event from B in
	// ring order, so reading up to it sees all of B's events.
	stopSentinel := make(chan struct{})
	var bExit error
	bDone := make(chan struct{}) // closed once bExit is set
	var bounce sync.WaitGroup
	bounce.Add(1)
	go func() {
		defer bounce.Done()
		bExit = b.Wait()
		close(bDone)
		for {
			select {
			case <-stopSentinel:
				return
			case <-time.After(100 * time.Millisecond):
			}
			if c, err := net.DialTimeout("tcp4", addrSentinel, time.Second); err == nil {
				_ = c.Close()
			}
		}
	}()
	defer func() {
		close(stopSentinel)
		bounce.Wait()
	}()

	var aOutcomes, aOther, bStarted, bOutcomes int
	var firstA string
	source.SetDeadline(time.Now().Add(sentinelLimit))
	for done := false; !done; {
		ev, err := source.Read()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				_ = b.Process.Kill()
				t.Fatalf("trial %d: no connect_started to the sentinel within %s (B_started=%d B_outcomes=%d)", trial, sentinelLimit, bStarted, bOutcomes)
			}
			_ = b.Process.Kill()
			t.Fatalf("trial %d: read event: %v", trial, err)
		}
		if ev.ObservedAtNS < cutoff {
			continue
		}
		switch ev.Command {
		case aCommand:
			if ev.Kind == "connect_outcome" {
				aOutcomes++
				if firstA == "" {
					firstA = fmt.Sprintf("outcome=%s dst=%s src=%s connect_start_age=%.0fms", ev.Outcome, ev.Destination, ev.Source,
						float64(ev.ObservedAtNS-ev.ConnectStartNS)/1e6)
				}
			} else {
				aOther++
			}
		case bCommand:
			switch ev.Kind {
			case "connect_started":
				bStarted++
			case "connect_outcome":
				bOutcomes++
			}
		}
		if ev.Kind == "connect_started" && ev.Destination.String() == addrSentinel {
			done = true
		}
	}

	post, err := source.ReadStats()
	if err != nil {
		t.Fatalf("trial %d: read post stats: %v", trial, err)
	}
	delta := func(name string) int64 { return int64(post[name]) - int64(pre[name]) }
	insertFail := delta("metadata_insert_fail")
	ringFailed := delta("ring_reserve_failed")
	outcomeDropped := delta("outcome_dropped")

	t.Logf("trial %d: A_outcomes_after_death=%d A_other_events=%d insert_fail=%d B_started=%d B_outcomes=%d ring_reserve_failed=%d outcome_dropped=%d",
		trial, aOutcomes, aOther, insertFail, bStarted, bOutcomes, ringFailed, outcomeDropped)
	// The source is fresh, so post holds every count since it attached,
	// including leftovers A itself replaced before it was killed.
	var leftovers []string
	for _, name := range leftoverEvidence {
		if post[name] != 0 {
			leftovers = append(leftovers, fmt.Sprintf("%s=%d", name, post[name]))
		}
	}
	if len(leftovers) != 0 {
		t.Errorf("trial %d: entries outlived the attach window: %s since attach, want all 0",
			trial, strings.Join(leftovers, " "))
	}

	if aOutcomes != 0 {
		t.Errorf("trial %d: %d connect_outcome events carry dead process %q's identity after it died; first: %s",
			trial, aOutcomes, aCommand, firstA)
	}
	if aOther != 0 {
		t.Errorf("trial %d: %d non-outcome events carry dead process %q's identity after it died", trial, aOther, aCommand)
	}
	if insertFail != 0 {
		t.Errorf("trial %d: delta(metadata_insert_fail) = %d, want 0", trial, insertFail)
	}
	// The sentinel dial only starts after bExit is set, so this does not block.
	<-bDone
	if bExit != nil {
		t.Errorf("trial %d: B did not exit cleanly: %v", trial, bExit)
	}
	if ringFailed == 0 && outcomeDropped == 0 {
		if bStarted < bDials {
			t.Errorf("trial %d: B_started = %d, want >= %d dials", trial, bStarted, bDials)
		}
		if bStarted != bOutcomes {
			t.Errorf("trial %d: B_started = %d, B_outcomes = %d, want equal", trial, bStarted, bOutcomes)
		}
	} else {
		t.Logf("trial %d: ring pressure (ring_reserve_failed=%d outcome_dropped=%d); skipping B_started == B_outcomes", trial, ringFailed, outcomeDropped)
	}
}
