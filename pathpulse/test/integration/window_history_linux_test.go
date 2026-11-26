//go:build integration && linux

package integration_test

import (
	"context"
	"net"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"pathpulse/internal/agent"
)

func acceptLoopback(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return l.Addr().String()
}

// dialBatches makes batches of n connections from one thread whose comm is
// name, pausing between batches so the dials span several windows.
func dialBatches(t *testing.T, name, addr string, batches, n int, pause time.Duration) {
	t.Helper()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		runtime.LockOSThread() // never unlocked: the renamed thread dies with the goroutine
		if err := os.WriteFile("/proc/thread-self/comm", []byte(name), 0); err != nil {
			t.Errorf("set comm: %v", err)
			return
		}
		for b := 0; b < batches; b++ {
			for i := 0; i < n; i++ {
				c, err := net.Dial("tcp4", addr)
				if err != nil {
					t.Errorf("dial: %v", err)
					return
				}
				_ = c.Close()
			}
			time.Sleep(pause)
		}
	}()
	wg.Wait()
}

// The daemon's window history holds every one of a known number of dials, over
// several windows, exactly. The dialer is identified by its own comm and
// destination, so other host traffic cannot change its sums; an attempt in
// which the host flooded the ring (a counted loss) is repeated.
func TestWindowHistoryHoldsEveryDial(t *testing.T) {
	d := startSyncedDaemonWindow(t, agent.DefaultRingPollInterval, time.Second)
	defer d.stop(t)

	const (
		comm    = "ppwinhist"
		batches = 6
		perB    = 10
		dials   = batches * perB
	)
	for attempt := 0; attempt < 5; attempt++ {
		addr := acceptLoopback(t)
		host, portStr, _ := net.SplitHostPort(addr)
		port, _ := net.LookupPort("tcp", portStr)

		before := d.syncedMetrics(t)
		since := monotonicNS(t)
		dialBatches(t, comm, addr, batches, perB, 600*time.Millisecond)
		end := monotonicNS(t)

		// The aggregator closes a window when the next event arrives, so each
		// poll is a connect to the daemon; the in-progress window must start
		// after the last dial.
		deadline := time.Now().Add(10 * time.Second)
		for d.top(t).Window.StartNS <= end {
			if time.Now().After(deadline) {
				t.Fatal("the window holding the last dial never completed")
			}
			dialN(addr, 1)
			time.Sleep(200 * time.Millisecond)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		resp, err := agent.QueryWindows(ctx, d.socketPath, since)
		cancel()
		if err != nil {
			t.Fatalf("QueryWindows: %v", err)
		}
		after := d.syncedMetrics(t)

		var attempts, established, failed uint64
		var used int
		for _, w := range resp.Windows {
			if w.EndNS <= since || w.StartNS > end {
				continue
			}
			var inWindow bool
			for _, e := range w.Edges {
				if e.Command == comm && e.DestinationAddr == host && int(e.DestinationPort) == port {
					attempts += e.Attempts
					established += e.Established
					failed += e.Failed
					inWindow = true
				}
			}
			if inWindow {
				used++
			}
		}
		t.Logf("attempt %d: %d windows read, %d hold the dialer; attempts %d established %d failed %d of %d dials; dropped=%v",
			attempt, len(resp.Windows), used, attempts, established, failed, dials, resp.Dropped)

		if resp.Dropped {
			t.Fatalf("history reports a dropped window after a few seconds")
		}
		if attempts == dials && established == dials && failed == 0 {
			if used < 2 {
				t.Fatalf("the dials landed in %d window(s); the test must span several", used)
			}
			if after["go_window_history_edges"] == 0 {
				t.Fatal("go_window_history_edges is 0 with windows retained")
			}
			if _, ok := after["go_window_history_dropped"]; !ok {
				t.Fatal("go_window_history_dropped missing from /metrics")
			}
			return
		}
		lost := (after["bpf_ring_reserve_failed"] - before["bpf_ring_reserve_failed"]) +
			(after["go_queue_overflow"] - before["go_queue_overflow"]) +
			(after["go_edge_cardinality_overflow"] - before["go_edge_cardinality_overflow"])
		if lost == 0 {
			t.Fatalf("sums differ from the dials (attempts %d established %d failed %d, want %d %d 0) with no counted loss",
				attempts, established, failed, dials, dials)
		}
		t.Logf("attempt %d: %.0f events lost to host traffic; retrying", attempt, lost)
	}
	t.Fatal("host TCP traffic never quiesced")
}
