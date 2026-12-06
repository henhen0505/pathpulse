//go:build linux

package main

import (
	"context"
	"math"
	"sync/atomic"
	"testing"
	"time"
)

// TestPacerLiveFixedRate1000 runs the real generator at 1000/s against a
// loopback listener for a 30 s window. Outside -race the scheduled rate (dials
// made plus dials dropped) must be within 0.2% of the target, and every dropped
// dial must come from a wake that was more than pacerMaxLag late. A loaded host
// delays wakes, so the achieved rate is logged, not asserted. Under -race, which
// slows every wake, only the 1% protocol bound on the scheduled rate is asserted.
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
	// Run reads g.now once before its first wake and once per wake, so the gap
	// between two reads is the gap between wakes the pacer saw. A wake after a
	// gap of d has at most pacerDue(d)+1 dials due, so it drops only when d
	// exceeds pacerMaxLag, and then at most pacerDue(d)+1 minus the cap. A
	// loaded host can delay a wake that long; the pacer must drop nothing else.
	perWake := newPacer(rate).max
	var last time.Time
	var lateWakes, allowedDrops atomic.Uint64
	var maxGap atomic.Int64
	g.now = func() time.Time {
		now := time.Now()
		if !last.IsZero() {
			gap := now.Sub(last)
			if int64(gap) > maxGap.Load() {
				maxGap.Store(int64(gap))
			}
			if gap > pacerMaxLag {
				lateWakes.Add(1)
				allowedDrops.Add(pacerDue(gap, rate) + 1 - perWake)
			}
		}
		last = now
		return now
	}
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
	// Read after p1: a drop p1 counts was added after its wake was recorded.
	late, allowed := lateWakes.Load(), allowedDrops.Load()
	elapsed := time.Since(t0)

	stopGen()
	g.Wait(10 * time.Second)

	var ps PacerStats
	ps.window(p0, p1)
	perSec := float64(a1-a0) / elapsed.Seconds()
	scheduled := float64(a1-a0+ps.WindowDropped) / elapsed.Seconds()
	dev := scheduled/rate - 1
	t.Logf("race=%v window=%.3fs attempts/s=%.3f scheduled/s=%.3f deviation=%+.4f%% window_pacer_dropped=%d max_dispatch=%d wakes(1,2,3-5,6+)=%d,%d,%d,%d dial_errors=%d late_wakes=%d max_wake_gap=%v",
		raceDetector, elapsed.Seconds(), perSec, scheduled, dev*100, ps.WindowDropped, ps.MaxDispatch,
		ps.Wakes1, ps.Wakes2, ps.Wakes3to5, ps.Wakes6Plus, errs1, late, time.Duration(maxGap.Load()))

	if raceDetector {
		if math.Abs(dev) > 0.01 {
			t.Errorf("scheduled/s = %.3f, deviation %+.3f%% exceeds 1%%", scheduled, dev*100)
		}
		return
	}
	if math.Abs(dev) > 0.002 {
		t.Errorf("scheduled/s = %.3f, deviation %+.3f%% exceeds 0.2%%", scheduled, dev*100)
	}
	if p1.Dropped > allowed {
		t.Errorf("pacer dropped %d dials (%d in the window), but its %d wakes later than %v allow at most %d", p1.Dropped, ps.WindowDropped, late, pacerMaxLag, allowed)
	}
}
