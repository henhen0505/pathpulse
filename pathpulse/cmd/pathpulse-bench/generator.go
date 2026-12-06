package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// rateGenerator dials a fixed target at a controlled rate until its context
// is canceled. attempts/errors are monotonic counters the caller diffs
// across phase boundaries (warmup/steady/cooldown) -- the generator itself
// has no notion of those phases.
type rateGenerator struct {
	target   string
	attempts atomic.Uint64
	errors   atomic.Uint64
	// preconnect counts the subset of errors that failed before the connect
	// hook could have run; see isPreConnectError.
	preconnect atomic.Uint64
	// connectCalls counts the dialer's Control calls: the connect(2) calls the
	// kernel hook is about to see from this generator, a redial included.
	connectCalls atomic.Uint64
	// pacerDropped counts scheduled dials that were skipped because a wake
	// came more than pacerMaxLag late; see pacer.
	pacerDropped atomic.Uint64
	wg           sync.WaitGroup

	// histMu guards hist, the number of wakes that dispatched n dials, by n.
	// Wakes that dispatch nothing are not counted.
	histMu sync.Mutex
	hist   map[int]uint64

	// now, newWake and dial are the clock, the wake source and the dial
	// function. newRateGenerator sets the real ones; tests replace them.
	now     func() time.Time
	newWake func(period time.Duration) (wake <-chan time.Time, stop func())
	dial    func(addr string, timeout time.Duration) (net.Conn, error)

	// log, when set, records every successful dial (see dialLog). dialStamp is
	// the dial it uses: it also returns the raw monotonic reading taken before
	// connect(2). With no log the generator dials exactly as before.
	log       *dialLog
	dialStamp func(addr string, timeout time.Duration) (net.Conn, uint64, error)
}

// isPreConnectError reports whether a dial error came from socket(2), i.e.
// before any connect(2) ran, so the kernel hook on connect never saw the
// attempt (EMFILE and ENOBUFS at socket() are the usual cases). The Go net
// package wraps these as *net.OpError -> *os.SyscallError{Syscall: "socket"}.
// A connect failure, a timeout, or any unrecognized error is not pre-connect:
// the hook may have run, so it must not be subtracted from the attempts the
// daemon is expected to have seen.
func isPreConnectError(err error) bool {
	var se *os.SyscallError
	return errors.As(err, &se) && se.Syscall == "socket"
}

func newRateGenerator(target string) *rateGenerator {
	g := &rateGenerator{
		target: target,
		hist:   make(map[int]uint64),
		now:    time.Now,
		newWake: func(period time.Duration) (<-chan time.Time, func()) {
			t := time.NewTicker(period)
			return t.C, t.Stop
		},
	}
	g.dial = func(addr string, timeout time.Duration) (net.Conn, error) {
		return dialCounted(addr, timeout, &g.connectCalls)
	}
	g.dialStamp = func(addr string, timeout time.Duration) (net.Conn, uint64, error) {
		return dialStamped(addr, timeout, &g.connectCalls, g.log)
	}
	return g
}

const (
	// pacerMaxLag bounds how far behind schedule the pacer will catch up.
	// Dials more than this late are dropped, not made up, so a stall never
	// turns into a long burst. It must stay well under the agent's ring-poll
	// interval so a catch-up burst lands inside one drain.
	pacerMaxLag = 10 * time.Millisecond
	// pacerMinWake is the shortest wake period. Go timers wake at about 1 ms
	// granularity, so a shorter period only produces late wakes.
	pacerMinWake = time.Millisecond
)

// pacer is the dial schedule: dial k (counting from 1) is due k/rate after
// the start. It is pure arithmetic on elapsed time; the caller owns the clock.
type pacer struct {
	rate    uint64
	max     uint64 // most dials one wake may dispatch
	issued  uint64
	dropped uint64
}

func newPacer(ratePerSec int) *pacer {
	rate := uint64(ratePerSec)
	// ceil(rate * pacerMaxLag / 1s). The product is formed in 128 bits and its
	// high word is far below the divisor, so Div64 cannot panic.
	hi, lo := bits.Mul64(rate, uint64(pacerMaxLag))
	q, r := bits.Div64(hi, lo, uint64(time.Second))
	if r != 0 {
		q++
	}
	if q < 1 {
		q = 1
	}
	return &pacer{rate: rate, max: q}
}

// pacerDue is floor(elapsed * rate / 1s), the number of dials due by elapsed.
// The product is formed in 128 bits, so it cannot overflow. The quotient
// exceeds 64 bits only if elapsed*rate >= 2^64 * 1e9, which an int64 elapsed
// reaches only at rates above about 2e9/s; it then saturates.
func pacerDue(elapsed time.Duration, rate uint64) uint64 {
	if elapsed <= 0 {
		return 0
	}
	hi, lo := bits.Mul64(uint64(elapsed), rate)
	if hi >= uint64(time.Second) {
		return math.MaxUint64
	}
	q, _ := bits.Div64(hi, lo, uint64(time.Second))
	return q
}

// step is one wake at the given elapsed time. It returns how many dials to
// dispatch now and how many to drop. Dropped dials count as scheduled, so
// they are never made up later.
func (p *pacer) step(elapsed time.Duration) (dispatch, dropped uint64) {
	due := pacerDue(elapsed, p.rate)
	done := p.issued + p.dropped
	if due <= done {
		return 0, 0
	}
	backlog := due - done
	if backlog > p.max {
		dropped = backlog - p.max
		backlog = p.max
	}
	p.dropped += dropped
	p.issued += backlog
	return backlog, dropped
}

// Run dials at ratePerSec until ctx is canceled. The schedule starts when Run
// is called: dial k is due at k/ratePerSec, and each wake dispatches the dials
// that have come due (see pacer), never one early. Each dial runs in its own
// goroutine so a slow or hanging dial never throttles the requested rate;
// Run returns as soon as ctx is canceled, but dials already in flight keep
// running until they finish or Wait's timeout elapses.
func (g *rateGenerator) Run(ctx context.Context, ratePerSec int) {
	if ratePerSec <= 0 {
		return
	}
	period := time.Second / time.Duration(ratePerSec)
	if period < pacerMinWake {
		period = pacerMinWake
	}
	p := newPacer(ratePerSec)
	// t0 is taken before the wake source starts, so no wake can fire at an
	// elapsed time shorter than its period.
	t0 := g.now()
	wake, stopWake := g.newWake(period)
	defer stopWake()
	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-wake:
		}
		dispatch, dropped := p.step(g.now().Sub(t0))
		if dropped > 0 {
			g.pacerDropped.Add(dropped)
		}
		sent := 0
		for uint64(sent) < dispatch && ctx.Err() == nil {
			g.attempts.Add(1)
			g.wg.Add(1)
			go g.dialOnce()
			sent++
		}
		if sent > 0 {
			g.histMu.Lock()
			g.hist[sent]++
			g.histMu.Unlock()
		}
	}
}

func (g *rateGenerator) dialOnce() {
	defer g.wg.Done()
	var conn net.Conn
	var err error
	var start, end uint64
	if g.log != nil {
		conn, start, err = g.dialStamp(g.target, 2*time.Second)
		end = monoNowNS()
	} else {
		conn, err = g.dial(g.target, 2*time.Second)
	}
	if err != nil {
		g.log.noteError(start, end, 0)
		g.errors.Add(1)
		if isPreConnectError(err) {
			g.preconnect.Add(1)
		}
		return
	}
	if g.log != nil {
		g.log.addSuccess(conn, start, end, 0)
	}
	_ = conn.Close()
}

// pacerSnapshot is the pacer's cumulative accounting at one instant.
type pacerSnapshot struct {
	Dropped uint64
	// Hist maps a dial count n to the wakes that dispatched exactly n dials.
	Hist map[int]uint64
}

// PacerSnapshot returns the pacer's cumulative drops and dispatch histogram.
// It is safe while Run is active.
func (g *rateGenerator) PacerSnapshot() *pacerSnapshot {
	s := &pacerSnapshot{Dropped: g.pacerDropped.Load()}
	g.histMu.Lock()
	s.Hist = make(map[int]uint64, len(g.hist))
	for k, v := range g.hist {
		s.Hist[k] = v
	}
	g.histMu.Unlock()
	return s
}

// PacerStats is the pacer accounting for one window of a fixed-rate load,
// plus the generator's whole-life drops. It is embedded in the arm and
// repeat records, so these names are flat JSON fields.
type PacerStats struct {
	// WindowDropped is the dials skipped inside the window.
	WindowDropped uint64 `json:"window_pacer_dropped"`
	// TotalDropped is the dials skipped over the generator's whole life.
	TotalDropped uint64 `json:"arm_total_pacer_dropped"`
	// MaxDispatch is the most dials one wake dispatched in the window.
	MaxDispatch uint64 `json:"pacer_max_dispatch"`
	// Wakes1 .. Wakes6Plus count the window's wakes by how many dials each
	// dispatched. Wakes that dispatched none are not counted.
	Wakes1     uint64 `json:"pacer_wakes_1"`
	Wakes2     uint64 `json:"pacer_wakes_2"`
	Wakes3to5  uint64 `json:"pacer_wakes_3_5"`
	Wakes6Plus uint64 `json:"pacer_wakes_6_plus"`
}

// window fills the window fields from two snapshots, start then end. A nil
// snapshot (a load with no pacer) leaves them untouched.
func (s *PacerStats) window(c0, c1 *pacerSnapshot) {
	if c0 == nil || c1 == nil {
		return
	}
	s.WindowDropped = c1.Dropped - c0.Dropped
	s.MaxDispatch, s.Wakes1, s.Wakes2, s.Wakes3to5, s.Wakes6Plus = 0, 0, 0, 0, 0
	for n, v := range c1.Hist {
		d := v - c0.Hist[n]
		if d == 0 {
			continue
		}
		if uint64(n) > s.MaxDispatch {
			s.MaxDispatch = uint64(n)
		}
		switch {
		case n == 1:
			s.Wakes1 += d
		case n == 2:
			s.Wakes2 += d
		case n <= 5:
			s.Wakes3to5 += d
		default:
			s.Wakes6Plus += d
		}
	}
}

// Wait blocks until every dial goroutine started before cancellation has
// returned, or timeout elapses first -- whichever comes first, so shutdown
// is always bounded even if a handful of dials are stuck against a dead
// target. It reports whether every dial finished (true) or the timeout hit
// first (false). It must only be called after Run has returned: Run adds
// to the WaitGroup, and an Add racing a Wait is a misuse that can panic.
func (g *rateGenerator) Wait(timeout time.Duration) (drained bool) {
	return waitGroupTimeout(&g.wg, timeout)
}

func waitGroupTimeout(wg *sync.WaitGroup, timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// startDialer runs run(ctx) in a goroutine and returns an idempotent stop
// that cancels ctx and blocks until run has returned. Callers must stop
// before calling Wait on the generator so that Run's WaitGroup Adds have all
// happened before Wait starts.
func startDialer(ctx context.Context, run func(ctx context.Context)) (stop func()) {
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		run(runCtx)
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
}

// Snapshot returns the cumulative dial attempt/error counts so far.
func (g *rateGenerator) Snapshot() (attempts, errs uint64) {
	return g.attempts.Load(), g.errors.Load()
}

// ConnectCalls returns the cumulative count of connect(2) calls the generator's
// dials have made.
func (g *rateGenerator) ConnectCalls() uint64 { return g.connectCalls.Load() }

// PreconnectErrors returns the cumulative count of dials that failed at
// socket(2), before the connect hook could run.
func (g *rateGenerator) PreconnectErrors() uint64 {
	return g.preconnect.Load()
}

// startSelfTarget starts a minimal local TCP listener that accepts and
// immediately closes every connection, so rate-sweep mode has a reachable
// destination out of the box without requiring the operator to stand up a
// separate listener. It returns the listener's own "ip:port" address.
func startSelfTarget() (addr string, stop func() error, err error) {
	return startSelfTargetIPs(1)
}

// startSelfTargetIPs is startSelfTarget with one listener on each of
// 127.0.0.1..127.0.0.n, all on the same port (chosen by the first). Loopback
// only, so nothing is reachable from the network. The returned address is the
// 127.0.0.1 one.
func startSelfTargetIPs(n int) (addr string, stop func() error, err error) {
	if n < 1 || n > maxIPs {
		return "", nil, fmt.Errorf("--num-ips %d is outside 1..%d", n, maxIPs)
	}
	var lastErr error
	for try := 0; try < 5; try++ {
		lns, err := listenLoopbackIPs(n)
		if err != nil {
			lastErr = err
			continue
		}
		for _, ln := range lns {
			go func() {
				for {
					conn, acceptErr := ln.Accept()
					if acceptErr != nil {
						return
					}
					_ = conn.Close()
				}
			}()
		}
		return lns[0].Addr().String(), func() error {
			var first error
			for _, ln := range lns {
				if err := ln.Close(); err != nil && first == nil {
					first = err
				}
			}
			return first
		}, nil
	}
	return "", nil, fmt.Errorf("self-target listeners on %d loopback addresses: %w", n, lastErr)
}

// listenLoopbackIPs listens on 127.0.0.1:0, then on 127.0.0.2..n at the same
// port, closing everything if any bind fails.
func listenLoopbackIPs(n int) ([]net.Listener, error) {
	first, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	lns := []net.Listener{first}
	port := first.Addr().(*net.TCPAddr).Port
	for i := 2; i <= n; i++ {
		ln, err := net.Listen("tcp4", net.JoinHostPort(fmt.Sprintf("127.0.0.%d", i), strconv.Itoa(port)))
		if err != nil {
			for _, l := range lns {
				_ = l.Close()
			}
			return nil, err
		}
		lns = append(lns, ln)
	}
	return lns, nil
}

// cyclicDialer dials through a fixed, ordered list of "ip:port" targets at
// a controlled rate, advancing through the list without repeating (used by
// cardinality-sweep mode, where each destination must be genuinely novel to
// the aggregator). It stops once ctx is canceled or the list is exhausted.
type cyclicDialer struct {
	targets    []string
	attempts   atomic.Uint64
	errors     atomic.Uint64
	preconnect atomic.Uint64
	// tally holds per-destination counts when the dialer was built with
	// newTrackedDialer; the map itself is never written after construction.
	tally map[string]*dialTally
	wg    sync.WaitGroup
}

// dialTally is one destination's dial outcomes.
type dialTally struct {
	dialed, ok, errs, preconnect atomic.Uint64
}

func newCyclicDialer(targets []string) *cyclicDialer {
	return &cyclicDialer{targets: targets}
}

// newTrackedDialer is newCyclicDialer plus per-destination outcome counts,
// read back with Tally.
func newTrackedDialer(targets []string) *cyclicDialer {
	d := &cyclicDialer{targets: targets, tally: make(map[string]*dialTally)}
	for _, t := range targets {
		if d.tally[t] == nil {
			d.tally[t] = &dialTally{}
		}
	}
	return d
}

// Tally returns the per-destination dial counts of a tracked dialer, or nil
// for an untracked one.
func (d *cyclicDialer) Tally() map[string]destDial {
	if d.tally == nil {
		return nil
	}
	out := make(map[string]destDial, len(d.tally))
	for k, t := range d.tally {
		out[k] = destDial{Dialed: t.dialed.Load(), Succeeded: t.ok.Load(), Errored: t.errs.Load(), Preconnect: t.preconnect.Load()}
	}
	return out
}

// PreconnectErrors returns the count of dials that failed at socket(2).
func (d *cyclicDialer) PreconnectErrors() uint64 { return d.preconnect.Load() }

func (d *cyclicDialer) Run(ctx context.Context, ratePerSec int) {
	if ratePerSec <= 0 || len(d.targets) == 0 {
		return
	}
	interval := time.Duration(float64(time.Second) / float64(ratePerSec))
	if interval <= 0 {
		interval = time.Nanosecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for i := 0; i < len(d.targets); i++ {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			target := d.targets[i]
			var tally *dialTally
			if d.tally != nil {
				tally = d.tally[target]
				tally.dialed.Add(1)
			}
			d.attempts.Add(1)
			d.wg.Add(1)
			go func() {
				defer d.wg.Done()
				conn, err := net.DialTimeout("tcp4", target, 2*time.Second)
				if err != nil {
					d.errors.Add(1)
					pre := isPreConnectError(err)
					if pre {
						d.preconnect.Add(1)
					}
					if tally != nil {
						tally.errs.Add(1)
						if pre {
							tally.preconnect.Add(1)
						}
					}
					return
				}
				if tally != nil {
					tally.ok.Add(1)
				}
				_ = conn.Close()
			}()
		}
	}
}

// Wait has the same contract as rateGenerator.Wait: it reports whether every
// dial finished before timeout, and must only be called after Run has
// returned.
func (d *cyclicDialer) Wait(timeout time.Duration) (drained bool) {
	return waitGroupTimeout(&d.wg, timeout)
}

func (d *cyclicDialer) Snapshot() (attempts, errs uint64) {
	return d.attempts.Load(), d.errors.Load()
}
