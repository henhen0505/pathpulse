//go:build linux

package main

import (
	"context"
	"math"
	"testing"
	"time"
)

// TestPacerLiveFixedRate1000 runs the real generator at 1000/s against a
// loopback listener for a 30 s window. Outside -race the achieved rate must be
// within 0.2% of the target with no dropped dials; under -race, which slows
// every wake, only the 1% protocol bound is asserted.
func TestPacerLiveFixedRate1000(t *testing.T) {
	if testing.Short() {
		t.Skip("30 s live pacer run")
	}
	const (
		rate   = 1000
		warmup = 2 * time.Second
		window = 30 * time.Second
	)
	addr, stopTarget, err := startSelfTarget()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stopTarget() }()

	g := newRateGenerator(addr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopGen := startDialer(ctx, func(c context.Context) { g.Run(c, rate) })
	defer stopGen()

	time.Sleep(warmup)
	a0, _ := g.Snapshot()
	p0 := g.PacerSnapshot()
	t0 := time.Now()
	time.Sleep(window)
	a1, errs1 := g.Snapshot()
	p1 := g.PacerSnapshot()
	elapsed := time.Since(t0)

	stopGen()
	g.Wait(10 * time.Second)

	var ps PacerStats
	ps.window(p0, p1)
	perSec := float64(a1-a0) / elapsed.Seconds()
	dev := perSec/rate - 1
	t.Logf("race=%v window=%.3fs attempts/s=%.3f deviation=%+.4f%% window_pacer_dropped=%d max_dispatch=%d wakes(1,2,3-5,6+)=%d,%d,%d,%d dial_errors=%d",
		raceDetector, elapsed.Seconds(), perSec, dev*100, ps.WindowDropped, ps.MaxDispatch,
		ps.Wakes1, ps.Wakes2, ps.Wakes3to5, ps.Wakes6Plus, errs1)

	if raceDetector {
		if math.Abs(dev) > 0.01 {
			t.Errorf("attempts/s = %.3f, deviation %+.3f%% exceeds 1%%", perSec, dev*100)
		}
		return
	}
	if math.Abs(dev) > 0.002 {
		t.Errorf("attempts/s = %.3f, deviation %+.3f%% exceeds 0.2%%", perSec, dev*100)
	}
	if ps.WindowDropped != 0 {
		t.Errorf("window pacer_dropped = %d, want 0", ps.WindowDropped)
	}
}
