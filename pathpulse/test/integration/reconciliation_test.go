//go:build integration && linux

package integration_test

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	pathbpf "pathpulse/internal/bpf"
)

// runConnectionReconciliation dials n connections at a controlled rate
// against a healthy listener and a lossy listener (alternating, so both the
// established path and the retransmit-counter path are exercised), then
// checks the eBPF pipeline's internal counters reconcile against what this
// process actually observed. This is PROJECT_SCOPE.md's reconciliation
// guarantee: every connect() this process makes must be accounted for,
// either as a successfully emitted pair of events or as an explained loss.
func runConnectionReconciliation(t *testing.T, n int) {
	t.Helper()

	healthyLab := newNetnsLab(t)
	healthyAddr, healthyCleanup := healthyLab.startListener(t, 18100)
	defer healthyCleanup()

	// Reuse the same lossy-veth pattern the fault-lab tests already use,
	// on a second namespace/veth pair so the healthy path stays clean.
	lossyLab := newNetnsLab(t)
	lossyLab.applyNetem(t, "loss", "30%")
	lossyAddr, lossyCleanup := lossyLab.startListener(t, 18101)
	defer lossyCleanup()

	source, err := pathbpf.Open()
	if err != nil {
		t.Fatalf("open eBPF source: %v", err)
	}
	defer func() { _ = source.Close() }()

	preStats, err := source.ReadStats()
	if err != nil {
		t.Fatalf("read pre-dial stats: %v", err)
	}

	wantCommand := selfCommand()
	peerHealthyAddr, peerHealthyPort := splitHostPort(t, healthyAddr)
	peerLossyAddr, peerLossyPort := splitHostPort(t, lossyAddr)
	wantDestinations := map[string]bool{
		fmt.Sprintf("%s:%d", peerHealthyAddr, peerHealthyPort): true,
		fmt.Sprintf("%s:%d", peerLossyAddr, peerLossyPort):     true,
	}

	const dialInterval = 50 * time.Millisecond // controlled rate: ~20/s
	const perDialTimeout = 3 * time.Second

	// Generous enough to launch all N dials at the controlled rate, let
	// the slowest one finish, and give the eBPF pipeline time to emit and
	// this process time to read both events for it.
	readTimeout := time.Duration(n)*dialInterval + perDialTimeout + 20*time.Second
	source.SetDeadline(time.Now().Add(readTimeout))

	var wg sync.WaitGroup
	wg.Add(n)
	go func() {
		for i := 0; i < n; i++ {
			addr := healthyAddr
			if i%2 == 1 {
				addr = lossyAddr
			}
			go func(a string) {
				defer wg.Done()
				conn, dialErr := net.DialTimeout("tcp4", a, perDialTimeout)
				if dialErr == nil {
					_ = conn.Close()
				}
			}(addr)
			time.Sleep(dialInterval)
		}
	}()

	var goConnectStarted, goConnectOutcome int
	for goConnectStarted < n || goConnectOutcome < n {
		event, err := source.Read()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("timed out waiting for events: go_connect_started=%d/%d go_connect_outcome=%d/%d",
					goConnectStarted, n, goConnectOutcome, n)
			}
			t.Fatalf("read event: %v", err)
		}
		if event.Command != wantCommand || !wantDestinations[event.Destination.String()] {
			continue
		}
		switch event.Kind {
		case "connect_started":
			goConnectStarted++
		case "connect_outcome":
			goConnectOutcome++
		}
	}

	wg.Wait()

	postStats, err := source.ReadStats()
	if err != nil {
		t.Fatalf("read post-dial stats: %v", err)
	}
	delta := func(name string) int64 {
		return int64(postStats[name]) - int64(preStats[name])
	}

	ringReserveFailedDelta := delta("ring_reserve_failed")
	metadataInsertFailDelta := delta("metadata_insert_fail")
	outcomeDroppedDelta := delta("outcome_dropped")

	if ringReserveFailedDelta != 0 {
		t.Errorf("delta(ring_reserve_failed) = %d, want 0", ringReserveFailedDelta)
	}
	if metadataInsertFailDelta != 0 {
		t.Errorf("delta(metadata_insert_fail) = %d, want 0", metadataInsertFailDelta)
	}
	if outcomeDroppedDelta != 0 {
		t.Errorf("delta(outcome_dropped) = %d, want 0", outcomeDroppedDelta)
	}

	if goConnectStarted != n {
		t.Errorf("go_connect_started = %d, want N = %d", goConnectStarted, n)
	}
	if goConnectOutcome != n {
		t.Errorf("go_connect_outcome = %d, want N = %d", goConnectOutcome, n)
	}
	if goConnectStarted != goConnectOutcome {
		gap := int64(goConnectStarted) - int64(goConnectOutcome)
		if gap < 0 {
			gap = -gap
		}
		bound := metadataInsertFailDelta + outcomeDroppedDelta
		if gap > bound {
			t.Errorf("go_connect_started (%d) - go_connect_outcome (%d), gap %d exceeds delta(metadata_insert_fail)+delta(outcome_dropped) = %d; unexplained event loss",
				goConnectStarted, goConnectOutcome, gap, bound)
		} else {
			t.Logf("go_connect_started (%d) != go_connect_outcome (%d), but gap %d is fully explained by delta(metadata_insert_fail)+delta(outcome_dropped) = %d",
				goConnectStarted, goConnectOutcome, gap, bound)
		}
	}

	if d := delta("connect_started_emitted"); d < int64(goConnectStarted) {
		t.Errorf("delta(connect_started_emitted) = %d, want >= go_connect_started (%d)", d, goConnectStarted)
	}
	if d := delta("outcome_emitted"); d < int64(goConnectOutcome) {
		t.Errorf("delta(outcome_emitted) = %d, want >= go_connect_outcome (%d)", d, goConnectOutcome)
	}
	if d := delta("metadata_insert_ok"); d < int64(n) {
		t.Errorf("delta(metadata_insert_ok) = %d, want >= N (%d)", d, n)
	}
}

// TestConnectionReconciliation is the 100-connection reconciliation check
// that runs on every integration pass.
func TestConnectionReconciliation(t *testing.T) {
	runConnectionReconciliation(t, 100)
}
