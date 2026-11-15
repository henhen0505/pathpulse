package main

import (
	"context"
	"math"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakePacerClock drives rateGenerator.Run: it owns the clock and the wake
// channel, and replaces the dial with a pipe so no socket is opened.
type fakePacerClock struct {
	mu     sync.Mutex
	base   time.Time
	at     time.Duration // offset from base
	wake   chan time.Time
	period atomic.Int64
	onNow  func(calls int) // runs on each now() call, under no lock
	calls  int
	// started is closed when Run has read the start time and asked for its
	// wake source, so t0 is fixed before any test tick moves the clock.
	started chan struct{}
}

func newFakePacerClock() *fakePacerClock {
	return &fakePacerClock{base: time.Now(), wake: make(chan time.Time), started: make(chan struct{})}
}

func (c *fakePacerClock) now() time.Time {
	c.mu.Lock()
	c.calls++
	n, at := c.calls, c.at
	hook := c.onNow
	c.mu.Unlock()
	if hook != nil {
		hook(n)
	}
	return c.base.Add(at)
}

func (c *fakePacerClock) install(g *rateGenerator) {
	g.now = c.now
	g.newWake = func(p time.Duration) (<-chan time.Time, func()) {
		c.period.Store(int64(p))
		close(c.started)
		return c.wake, func() {}
	}
	g.dial = func(string, time.Duration) (net.Conn, error) {
		a, b := net.Pipe()
		_ = b.Close()
		return a, nil
	}
}

// tick moves the clock to at, delivers one wake and waits until Run has
// finished it. The wake channel is unbuffered, so the second wake (at the same
// instant, so it dispatches nothing) is taken only after the first is done.
func (c *fakePacerClock) tick(t *testing.T, at time.Duration) {
	t.Helper()
	c.mu.Lock()
	c.at = at
	c.mu.Unlock()
	c.send(t)
	c.barrier(t)
}

func (c *fakePacerClock) barrier(t *testing.T) {
	t.Helper()
	c.send(t)
}

func (c *fakePacerClock) send(t *testing.T) {
	t.Helper()
	select {
	case c.wake <- time.Time{}:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not take the wake")
	}
}

// startFakeRun runs g.Run(rate) on a fake clock; stop cancels and joins it.
func startFakeRun(t *testing.T, rate int) (g *rateGenerator, c *fakePacerClock, stop func()) {
	t.Helper()
	g = newRateGenerator("unused")
	c = newFakePacerClock()
	c.install(g)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.Run(ctx, rate)
	}()
	select {
	case <-c.started:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not start")
	}
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("Run did not return after cancel")
			}
			g.Wait(5 * time.Second)
		})
	}
	t.Cleanup(stop)
	return g, c, stop
}

func attemptsOf(g *rateGenerator) uint64 { a, _ := g.Snapshot(); return a }

func TestPacerOnTimeWakesDispatchOneEach(t *testing.T) {
	g, c, stop := startFakeRun(t, 1000)
	for k := 1; k <= 100; k++ {
		c.tick(t, time.Duration(k)*time.Millisecond)
		c.barrier(t)
		if got := attemptsOf(g); got != uint64(k) {
			t.Fatalf("after wake %d: attempts = %d, want %d", k, got, k)
		}
	}
	stop()
	s := g.PacerSnapshot()
	if s.Dropped != 0 {
		t.Errorf("dropped = %d, want 0", s.Dropped)
	}
	if len(s.Hist) != 1 || s.Hist[1] != 100 {
		t.Errorf("hist = %v, want {1: 100}", s.Hist)
	}
	if p := time.Duration(c.period.Load()); p != time.Millisecond {
		t.Errorf("wake period = %v, want 1ms", p)
	}
}

func TestPacerWakePeriod(t *testing.T) {
	for _, tc := range []struct {
		rate int
		want time.Duration
	}{{1000, time.Millisecond}, {20000, time.Millisecond}, {10, 100 * time.Millisecond}, {1, time.Second}} {
		_, c, stop := startFakeRun(t, tc.rate)
		c.tick(t, 0)
		c.barrier(t)
		stop()
		if p := time.Duration(c.period.Load()); p != tc.want {
			t.Errorf("rate %d: wake period = %v, want %v", tc.rate, p, tc.want)
		}
	}
}

func TestPacerLateWakesCumulativeEqualsDue(t *testing.T) {
	g, c, _ := startFakeRun(t, 1000)
	for _, tc := range []struct {
		at   time.Duration
		want uint64
	}{
		{1400 * time.Microsecond, 1},
		{2700 * time.Microsecond, 2},
		{3000 * time.Microsecond, 3},
		{3100 * time.Microsecond, 3},
		{4999 * time.Microsecond, 4},
		{5000 * time.Microsecond, 5},
	} {
		c.tick(t, tc.at)
		c.barrier(t)
		if got := attemptsOf(g); got != tc.want {
			t.Fatalf("wake at %v: attempts = %d, want %d", tc.at, got, tc.want)
		}
	}
	if d := g.PacerSnapshot().Dropped; d != 0 {
		t.Errorf("dropped = %d, want 0", d)
	}
}

func TestPacerStallDropsExcessWithoutSecondBurst(t *testing.T) {
	for _, tc := range []struct {
		name   string
		before int // on-time wakes before the stall
	}{{"from start", 0}, {"after on-time wakes", 5}} {
		t.Run(tc.name, func(t *testing.T) {
			g, c, _ := startFakeRun(t, 1000)
			for k := 1; k <= tc.before; k++ {
				c.tick(t, time.Duration(k)*time.Millisecond)
			}
			c.barrier(t)
			b := uint64(tc.before)
			if got := attemptsOf(g); got != b {
				t.Fatalf("before stall: attempts = %d, want %d", got, b)
			}
			stall := time.Duration(tc.before+25) * time.Millisecond
			c.tick(t, stall)
			c.barrier(t)
			if got := attemptsOf(g); got != b+10 {
				t.Errorf("after 25 ms stall: attempts = %d, want %d (cap 10)", got, b+10)
			}
			if d := g.PacerSnapshot().Dropped; d != 15 {
				t.Errorf("dropped = %d, want 15", d)
			}
			c.tick(t, stall+time.Millisecond)
			c.barrier(t)
			if got := attemptsOf(g); got != b+11 {
				t.Errorf("next on-time wake: attempts = %d, want %d (one dial, no second burst)", got, b+11)
			}
			if d := g.PacerSnapshot().Dropped; d != 15 {
				t.Errorf("dropped after recovery = %d, want 15", d)
			}
		})
	}
}

func TestPacerNeverDispatchesAheadOfSchedule(t *testing.T) {
	for _, rate := range []int{1, 7, 1000, 3333, 20000, 100000} {
		p := newPacer(rate)
		for k := uint64(1); k <= 50; k++ {
			// The instant dial k is due: ceil(k*1e9/rate) ns.
			due := time.Duration((k*1_000_000_000 + uint64(rate) - 1) / uint64(rate))
			d0, _ := p.step(due - 1)
			if p.issued+p.dropped > k-1 {
				t.Fatalf("rate %d: dial %d dispatched at %v, 1ns before it is due", rate, k, due-1)
			}
			d1, dr := p.step(due)
			if p.issued+p.dropped != k {
				t.Fatalf("rate %d: at dial %d's due time cumulative = %d, want %d", rate, k, p.issued+p.dropped, k)
			}
			if d0+d1+dr != 1 {
				t.Fatalf("rate %d: dial %d: moved %d+%d+%d dials, want exactly 1", rate, k, d0, d1, dr)
			}
		}
	}
}

func TestPacerCancelMidBacklogReturnsPromptly(t *testing.T) {
	// Run reads the clock once at start (t0 = base) and once per wake. The
	// clock moves to 10 ms only after Run has started, so the wake computes a
	// 10-dial backlog. With cancelOnWake the context is canceled on the wake's
	// clock read, after the backlog is computed and before any dial is sent.
	for _, tc := range []struct {
		name         string
		cancelOnWake bool
		want         uint64
	}{
		{"control: backlog is dispatched", false, 10},
		{"canceled: backlog is abandoned", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newRateGenerator("unused")
			c := newFakePacerClock()
			c.install(g)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancelOnWake {
				c.onNow = func(n int) {
					if n == 2 {
						cancel()
					}
				}
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				g.Run(ctx, 1000)
			}()
			select {
			case <-c.started:
			case <-time.After(5 * time.Second):
				t.Fatal("Run did not start")
			}
			c.mu.Lock()
			c.at = 10 * time.Millisecond
			c.mu.Unlock()
			c.send(t)
			if !tc.cancelOnWake {
				c.barrier(t)
				cancel()
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Run did not return after cancel")
			}
			if got := attemptsOf(g); got != tc.want {
				t.Errorf("attempts = %d, want %d", got, tc.want)
			}
			if tc.cancelOnWake && len(g.PacerSnapshot().Hist) != 0 {
				t.Errorf("hist = %v, want empty", g.PacerSnapshot().Hist)
			}
		})
	}
}

func TestPacerHighRateDispatchesPerWake(t *testing.T) {
	g, c, stop := startFakeRun(t, 20000)
	for k := 1; k <= 50; k++ {
		c.tick(t, time.Duration(k)*time.Millisecond)
	}
	c.barrier(t)
	stop()
	if got := attemptsOf(g); got != 50*20 {
		t.Errorf("attempts = %d, want %d", got, 50*20)
	}
	s := g.PacerSnapshot()
	if s.Dropped != 0 || len(s.Hist) != 1 || s.Hist[20] != 50 {
		t.Errorf("dropped = %d, hist = %v; want 0 and {20: 50}", s.Dropped, s.Hist)
	}
}

func TestPacerCap(t *testing.T) {
	for _, tc := range []struct {
		rate int
		want uint64
	}{{1, 1}, {100, 1}, {101, 2}, {150, 2}, {1000, 10}, {20000, 200}, {100000, 1000}} {
		if got := newPacer(tc.rate).max; got != tc.want {
			t.Errorf("rate %d: cap = %d, want %d", tc.rate, got, tc.want)
		}
	}
}

// The catch-up window must end well inside one agent ring drain, so a burst
// never straddles two drains. The agent's default poll interval lives in a
// Linux-only package, so the shipped value is repeated here.
func TestPacerMaxLagUnderRingPoll(t *testing.T) {
	const shippedRingPollMS = 50
	if pacerMaxLag >= shippedRingPollMS*time.Millisecond {
		t.Errorf("pacerMaxLag = %v, want < %d ms", pacerMaxLag, shippedRingPollMS)
	}
}

func bigDue(elapsed time.Duration, rate uint64) *big.Int {
	n := new(big.Int).Mul(big.NewInt(int64(elapsed)), new(big.Int).SetUint64(rate))
	return n.Div(n, big.NewInt(1_000_000_000))
}

func TestPacerDueDoesNotOverflow(t *testing.T) {
	day := 24 * time.Hour
	if got, want := pacerDue(day, 100000), uint64(8_640_000_000); got != want {
		t.Errorf("24h at 1e5/s: due = %d, want %d", got, want)
	}
	// 24 h at 1e5/s, in nanoseconds, times the rate is 8.64e18: close to the
	// int64 limit. Larger products must still be exact.
	for _, tc := range []struct {
		elapsed time.Duration
		rate    uint64
	}{
		{day, 100000},
		{7 * day, 100000},
		{time.Duration(math.MaxInt64), 1},
		{time.Duration(math.MaxInt64), 1_000_000_000},
		{time.Duration(math.MaxInt64), 100000},
		{999, 1_000_000_000},
		{1, 1},
	} {
		want := bigDue(tc.elapsed, tc.rate)
		if got := pacerDue(tc.elapsed, tc.rate); want.IsUint64() && got != want.Uint64() {
			t.Errorf("due(%v, %d) = %d, want %s", tc.elapsed, tc.rate, got, want)
		}
	}
	if got := pacerDue(-time.Second, 1000); got != 0 {
		t.Errorf("negative elapsed: due = %d, want 0", got)
	}
	// A pacer that has been running for 24 h behind: capped, rest dropped.
	p := newPacer(100000)
	n, dropped := p.step(day)
	if n != 1000 || n+dropped != 8_640_000_000 {
		t.Errorf("24h stall: dispatch %d, dropped %d, want 1000 and a total of 8.64e9", n, dropped)
	}
}

func TestPacerStatsWindowHistogram(t *testing.T) {
	g := newRateGenerator("unused")
	record := func(sizes ...int) {
		for _, n := range sizes {
			g.hist[n]++
		}
	}
	record(1, 3, 40) // before the window
	g.pacerDropped.Store(7)
	s0 := g.PacerSnapshot()
	record(1, 1, 2, 4, 5, 6, 12, 12, 3)
	g.pacerDropped.Store(19)
	s1 := g.PacerSnapshot()

	var got PacerStats
	got.window(s0, s1)
	want := PacerStats{WindowDropped: 12, MaxDispatch: 12, Wakes1: 2, Wakes2: 1, Wakes3to5: 3, Wakes6Plus: 3}
	if got != want {
		t.Errorf("window = %+v, want %+v", got, want)
	}
	// A window with no wakes reports a zero max and zero counts.
	got.window(s1, s1)
	if got != (PacerStats{}) {
		t.Errorf("empty window = %+v, want zero", got)
	}
	// Nil snapshots (a load without a pacer) leave the stats alone.
	keep := PacerStats{WindowDropped: 5}
	keep.window(nil, s1)
	if keep.WindowDropped != 5 {
		t.Errorf("nil start snapshot changed the stats: %+v", keep)
	}
}

func TestFixedLoadSnapshotCarriesPacer(t *testing.T) {
	l, err := loadSpec{Kind: loadFixed, Rate: 50}.New("127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	if l.Snapshot().Pacer == nil {
		t.Error("fixed load snapshot has no pacer accounting")
	}
	c, err := loadSpec{Kind: loadClosed, Workers: 1}.New("127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	if c.Snapshot().Pacer != nil {
		t.Error("closed load snapshot has pacer accounting")
	}
}
