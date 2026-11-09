package main

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// returnsWithin runs fn and fails the test if it has not returned within
// limit, so a dialer that ignores its stop condition fails instead of
// hanging the suite.
func returnsWithin(t *testing.T, limit time.Duration, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("%s did not return within %v", what, limit)
	}
}

func TestRateGeneratorNonPositiveRate(t *testing.T) {
	for _, rate := range []int{0, -1} {
		g := newRateGenerator(closedAddr(t))
		returnsWithin(t, 5*time.Second, "Run", func() { g.Run(context.Background(), rate) })
		if attempts, errs := g.Snapshot(); attempts != 0 || errs != 0 {
			t.Errorf("rate %d: Snapshot = (%d, %d), want (0, 0)", rate, attempts, errs)
		}
	}
}

func TestRateGeneratorCanceledBeforeFirstTick(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	g := newRateGenerator(closedAddr(t))
	// rate 1/s: the first tick is a full second away, so only ctx.Done can
	// be ready when Run first selects.
	returnsWithin(t, 5*time.Second, "Run", func() { g.Run(ctx, 1) })
	if attempts, _ := g.Snapshot(); attempts != 0 {
		t.Errorf("attempts = %d, want 0", attempts)
	}
}

// Every counted attempt against a live listener must be a real, successful
// connection, and the ticker can never deliver more attempts than the rate
// allows for the time Run was running.
func TestRateGeneratorCountsMatchAccepts(t *testing.T) {
	const rate = 500
	const minAccepts = 20
	target, accepted := countingListener(t)
	g := newRateGenerator(target)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan time.Duration, 1)
	go func() {
		start := time.Now()
		g.Run(ctx, rate)
		runDone <- time.Since(start)
	}()

	waitAccepts(t, accepted, minAccepts, "rateGenerator")
	cancel()
	var elapsed time.Duration
	select {
	case elapsed = <-runDone:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	g.Wait(10 * time.Second)

	attempts, errs := g.Snapshot()
	if errs != 0 {
		t.Errorf("dial errors = %d against a live loopback listener, want 0", errs)
	}
	if attempts < minAccepts {
		t.Errorf("attempts = %d, want >= %d (already saw that many accepts)", attempts, minAccepts)
	}
	interval := time.Second / rate
	if limit := uint64(elapsed/interval) + 1; attempts > limit {
		t.Errorf("attempts = %d in %v at %d/s, want <= %d", attempts, elapsed, rate, limit)
	}
	// The minAccepts already consumed plus the rest must account for every
	// successful attempt.
	waitAccepts(t, accepted, int(attempts-errs)-minAccepts, "remaining accepts")
}

func TestRateGeneratorCountsDialErrors(t *testing.T) {
	g := newRateGenerator(closedAddr(t))
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	returnsWithin(t, 10*time.Second, "Run", func() { g.Run(ctx, 1000) })
	g.Wait(10 * time.Second)

	attempts, errs := g.Snapshot()
	if attempts == 0 {
		t.Fatal("no attempts in 200ms at 1000/s")
	}
	if errs != attempts {
		t.Errorf("errs = %d, attempts = %d; every dial to a closed port must count as an error", errs, attempts)
	}
	if pre := g.PreconnectErrors(); pre != 0 {
		t.Errorf("PreconnectErrors = %d; a refused connect is not a pre-connect failure", pre)
	}
}

func TestRateGeneratorWaitIsBounded(t *testing.T) {
	g := newRateGenerator(closedAddr(t))
	// Simulate a dial that never finishes.
	g.wg.Add(1)
	defer g.wg.Done()

	start := time.Now()
	returnsWithin(t, 5*time.Second, "Wait", func() { g.Wait(30 * time.Millisecond) })
	if elapsed := time.Since(start); elapsed < 30*time.Millisecond {
		t.Errorf("Wait returned after %v with a dial in flight, want >= 30ms timeout", elapsed)
	}
}

func TestRateGeneratorWaitNothingInFlight(t *testing.T) {
	g := newRateGenerator(closedAddr(t))
	returnsWithin(t, 5*time.Second, "Wait", func() { g.Wait(time.Hour) })
}

func TestCyclicDialerNoWork(t *testing.T) {
	tests := []struct {
		name    string
		targets []string
		rate    int
	}{
		{"nil targets", nil, 100},
		{"empty targets", []string{}, 100},
		{"zero rate", []string{"127.0.0.1:1"}, 0},
		{"negative rate", []string{"127.0.0.1:1"}, -10},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := newCyclicDialer(tt.targets)
			returnsWithin(t, 5*time.Second, "Run", func() { d.Run(context.Background(), tt.rate) })
			if attempts, errs := d.Snapshot(); attempts != 0 || errs != 0 {
				t.Errorf("Snapshot = (%d, %d), want (0, 0)", attempts, errs)
			}
		})
	}
}

// Run stops on its own once the list is exhausted; each entry is dialed
// exactly once.
func TestCyclicDialerDialsEachTargetOnce(t *testing.T) {
	a, acceptedA := countingListener(t)
	b, acceptedB := countingListener(t)
	dead := closedAddr(t)
	targets := []string{a, b, a, dead, b, a}

	d := newCyclicDialer(targets)
	returnsWithin(t, 10*time.Second, "Run", func() { d.Run(context.Background(), 1000) })
	d.Wait(10 * time.Second)

	attempts, errs := d.Snapshot()
	if attempts != uint64(len(targets)) {
		t.Errorf("attempts = %d, want %d", attempts, len(targets))
	}
	if errs != 1 {
		t.Errorf("errs = %d, want 1 (one closed-port target)", errs)
	}
	waitAccepts(t, acceptedA, 3, "target a")
	waitAccepts(t, acceptedB, 2, "target b")
}

func TestCyclicDialerCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	targets := make([]string, 1000)
	for i := range targets {
		targets[i] = "127.0.0.1:1"
	}
	d := newCyclicDialer(targets)
	returnsWithin(t, 5*time.Second, "Run", func() { d.Run(ctx, 1) })
	if attempts, _ := d.Snapshot(); attempts != 0 {
		t.Errorf("attempts = %d after pre-canceled context, want 0", attempts)
	}
}

func TestCyclicDialerWaitIsBounded(t *testing.T) {
	d := newCyclicDialer(nil)
	d.wg.Add(1)
	defer d.wg.Done()

	start := time.Now()
	returnsWithin(t, 5*time.Second, "Wait", func() { d.Wait(30 * time.Millisecond) })
	if elapsed := time.Since(start); elapsed < 30*time.Millisecond {
		t.Errorf("Wait returned after %v with a dial in flight, want >= 30ms timeout", elapsed)
	}
}

func TestStartSelfTarget(t *testing.T) {
	addr, stop, err := startSelfTarget()
	if err != nil {
		t.Fatalf("startSelfTarget: %v", err)
	}
	stopped := false
	defer func() {
		if !stopped {
			_ = stop()
		}
	}()

	host, port := splitTarget(t, addr)
	if host != "127.0.0.1" || port == 0 {
		t.Fatalf("addr = %q, want 127.0.0.1 with a real port", addr)
	}

	// Several sequential connections all succeed and are closed by the
	// target right away.
	for i := 0; i < 3; i++ {
		conn, err := net.DialTimeout("tcp4", addr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial #%d: %v", i+1, err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		_, readErr := conn.Read(make([]byte, 1))
		_ = conn.Close()
		if readErr == nil {
			t.Fatalf("dial #%d: read succeeded, want the target to close the connection", i+1)
		}
		if errors.Is(readErr, os.ErrDeadlineExceeded) {
			t.Fatalf("dial #%d: target never closed the connection", i+1)
		}
	}

	if err := stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	stopped = true
	if conn, err := net.DialTimeout("tcp4", addr, 5*time.Second); err == nil {
		_ = conn.Close()
		t.Fatal("dial after stop succeeded, want connection refused")
	} else if !strings.Contains(err.Error(), "refused") {
		t.Logf("dial after stop failed with %v (expected a refusal)", err)
	}
}

// TestDialerStartStopWaitStress repeats the start / cancel / stop / Wait
// sequence the sweep callers use, with a rate high enough that Run's ticker
// is firing when cancel arrives. Before startDialer, this sequence made
// WaitGroup.Add race WaitGroup.Wait (a panic without -race, a data race
// report with it). PATHPULSE_BENCH_STRESS overrides the default duration.
func TestDialerStartStopWaitStress(t *testing.T) {
	budget := 2 * time.Second
	if v := os.Getenv("PATHPULSE_BENCH_STRESS"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			t.Fatalf("PATHPULSE_BENCH_STRESS=%q: %v", v, err)
		}
		budget = d
	} else if testing.Short() {
		budget = 300 * time.Millisecond
	}
	dead := closedAddr(t)
	targets := make([]string, 5000)
	for i := range targets {
		targets[i] = dead
	}

	deadline := time.Now().Add(budget)
	iterations := 0
	for time.Now().Before(deadline) {
		var run func(context.Context)
		var wait func(time.Duration) bool
		if iterations%2 == 0 {
			g := newRateGenerator(dead)
			run = func(c context.Context) { g.Run(c, 20000) }
			wait = g.Wait
		} else {
			d := newCyclicDialer(targets)
			run = func(c context.Context) { d.Run(c, 20000) }
			wait = d.Wait
		}
		stop := startDialer(context.Background(), run)
		time.Sleep(time.Millisecond)
		stop()
		stop() // idempotent
		if !wait(10 * time.Second) {
			t.Fatalf("iteration %d: dials did not drain within 10s", iterations)
		}
		iterations++
	}
	t.Logf("%d start/stop/wait iterations in %v", iterations, budget)
}

func TestStartDialerStopWaitsForRun(t *testing.T) {
	var returned bool
	stop := startDialer(context.Background(), func(ctx context.Context) {
		<-ctx.Done()
		time.Sleep(50 * time.Millisecond)
		returned = true
	})
	stop()
	if !returned {
		t.Fatal("stop returned before run did")
	}
}

func TestWaitReportsDrained(t *testing.T) {
	g := newRateGenerator("127.0.0.1:1")
	if !g.Wait(time.Second) {
		t.Error("Wait on an idle generator = false, want true")
	}
	g.wg.Add(1)
	if g.Wait(30 * time.Millisecond) {
		t.Error("Wait with a stuck dial = true, want false")
	}
	g.wg.Done()
	d := newCyclicDialer(nil)
	d.wg.Add(1)
	if d.Wait(30 * time.Millisecond) {
		t.Error("cyclicDialer.Wait with a stuck dial = true, want false")
	}
	d.wg.Done()
	if !d.Wait(time.Second) {
		t.Error("cyclicDialer.Wait after drain = false, want true")
	}
}
