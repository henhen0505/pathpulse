package main

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Load kinds.
const (
	loadFixed  = "fixed"
	loadClosed = "closed"
)

const (
	// maxWorkers bounds --load closed:W so a typo cannot start millions of
	// goroutines.
	maxWorkers = 65536
	maxIPs     = 255
)

// loadCounts is a load generator's cumulative dial counts.
type loadCounts struct {
	Attempts   uint64
	Errors     uint64
	Preconnect uint64
	// ConnectCalls is C: the connect(2) calls the load's dialer made, counted in
	// its Control hook. A redial inside one attempt counts again.
	ConnectCalls uint64
	// Pacer is the fixed-rate pacer's accounting; nil for a load without one.
	Pacer *pacerSnapshot
}

// loadGen is the load an overhead arm runs. Start begins generating and
// returns an idempotent stop that blocks until generation has ended; Wait
// then bounds the wait for dials still in flight; Snapshot reads the
// cumulative counts and is safe while the load runs.
type loadGen interface {
	Start(ctx context.Context) (stop func())
	Wait(timeout time.Duration) (drained bool)
	Snapshot() loadCounts
}

// loadSpec is a parsed --load value.
type loadSpec struct {
	Kind    string
	Rate    int // fixed: dials per second
	Workers int // closed: worker goroutines
	NumIPs  int // closed: loopback addresses dialed (0 or 1 is one address)
}

func (l loadSpec) String() string {
	if l.Kind == loadClosed {
		return fmt.Sprintf("%s:%d", l.Kind, l.Workers)
	}
	return fmt.Sprintf("%s:%d", l.Kind, l.Rate)
}

// parseWorkerCount parses one closed-loop worker count.
func parseWorkerCount(s, arg string) (int, error) {
	w, err := strconv.Atoi(arg)
	if err != nil || w < 1 || w > maxWorkers {
		return 0, fmt.Errorf("--load %q: workers must be an integer in 1..%d", s, maxWorkers)
	}
	return w, nil
}

// parseWorkerList parses "closed:W1,W2,..." for calibration.
func parseWorkerList(s string) ([]int, error) {
	kind, arg, ok := strings.Cut(s, ":")
	if !ok || kind != loadClosed {
		return nil, fmt.Errorf("--load %q: --mode calibrate wants closed:W1,W2,...", s)
	}
	var out []int
	seen := map[int]bool{}
	for _, f := range strings.Split(arg, ",") {
		w, err := parseWorkerCount(s, strings.TrimSpace(f))
		if err != nil {
			return nil, err
		}
		if seen[w] {
			return nil, fmt.Errorf("--load %q: worker count %d listed twice", s, w)
		}
		seen[w] = true
		out = append(out, w)
	}
	return out, nil
}

// parseLoadSpec parses "fixed:R" or "closed:W".
func parseLoadSpec(s string) (loadSpec, error) {
	kind, arg, ok := strings.Cut(s, ":")
	if !ok {
		return loadSpec{}, fmt.Errorf("--load %q: want fixed:RATE or closed:W", s)
	}
	switch kind {
	case loadFixed:
		rate, err := strconv.Atoi(arg)
		if err != nil || rate < 1 {
			return loadSpec{}, fmt.Errorf("--load %q: rate must be an integer of at least 1", s)
		}
		return loadSpec{Kind: kind, Rate: rate}, nil
	case loadClosed:
		if strings.Contains(arg, ",") {
			return loadSpec{}, fmt.Errorf("--load %q: one worker count here; a list is for --mode calibrate", s)
		}
		w, err := parseWorkerCount(s, arg)
		if err != nil {
			return loadSpec{}, err
		}
		return loadSpec{Kind: kind, Workers: w}, nil
	default:
		return loadSpec{}, fmt.Errorf("--load %q: unknown kind %q, want fixed:RATE or closed:W", s, kind)
	}
}

// New builds the load against target, an "ip:port". A closed load with
// NumIPs above 1 dials 127.0.0.1..127.0.0.N on target's port.
func (l loadSpec) New(target string) (loadGen, error) {
	if l.Kind == loadClosed {
		targets, err := closedTargets(target, l.NumIPs)
		if err != nil {
			return nil, err
		}
		return newClosedLoopDialer(targets, l.Workers), nil
	}
	return &fixedLoad{gen: newRateGenerator(target), rate: l.Rate}, nil
}

// closedTargets returns the dial targets: target itself for n of 0 or 1,
// otherwise 127.0.0.1..127.0.0.n on target's port, which needs a 127.0.0.1
// target.
func closedTargets(target string, n int) ([]string, error) {
	if n < 0 || n > maxIPs {
		return nil, fmt.Errorf("--num-ips %d is outside 1..%d", n, maxIPs)
	}
	if n <= 1 {
		return []string{target}, nil
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("target %q: %w", target, err)
	}
	if host != "127.0.0.1" {
		return nil, fmt.Errorf("target %q: spreading needs a 127.0.0.1 target", target)
	}
	out := make([]string, n)
	for i := range out {
		out[i] = net.JoinHostPort(fmt.Sprintf("127.0.0.%d", i+1), port)
	}
	return out, nil
}

// fixedLoad is the fixed-rate load: rateGenerator on its dial schedule.
type fixedLoad struct {
	gen  *rateGenerator
	rate int
}

func (f *fixedLoad) Start(ctx context.Context) func() {
	return startDialer(ctx, func(c context.Context) { f.gen.Run(c, f.rate) })
}

func (f *fixedLoad) Wait(timeout time.Duration) bool { return f.gen.Wait(timeout) }

func (f *fixedLoad) Snapshot() loadCounts {
	a, e := f.gen.Snapshot()
	return loadCounts{Attempts: a, Errors: e, Preconnect: f.gen.PreconnectErrors(), ConnectCalls: f.gen.ConnectCalls(), Pacer: f.gen.PacerSnapshot()}
}

// closedLoopDialer is the closed-loop load: workers goroutines, each dialing
// (dial, close, repeat) with no pacing until stopped. A dial in progress when
// stop is called finishes, so no attempt is abandoned half-counted. Worker w
// starts at target w and advances one target per dial, so the targets are
// used evenly.
type closedLoopDialer struct {
	targets    []string
	workers    int
	attempts   atomic.Uint64
	errors     atomic.Uint64
	preconnect atomic.Uint64
	// connectCalls counts the dialer's Control calls.
	connectCalls atomic.Uint64
	wg           sync.WaitGroup
	// log, when set, records every successful dial. Overhead arms never set it.
	log *dialLog
}

func newClosedLoopDialer(targets []string, workers int) *closedLoopDialer {
	return &closedLoopDialer{targets: targets, workers: workers}
}

// Start launches the workers and returns an idempotent stop that cancels them
// and blocks until each has finished its current dial. The WaitGroup is
// filled before any worker runs.
func (c *closedLoopDialer) Start(ctx context.Context) func() {
	runCtx, cancel := context.WithCancel(ctx)
	c.wg.Add(c.workers)
	for w := 0; w < c.workers; w++ {
		go c.worker(runCtx, w)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			c.wg.Wait()
		})
	}
}

func (c *closedLoopDialer) worker(ctx context.Context, w int) {
	defer c.wg.Done()
	for i := w; ; i++ {
		if ctx.Err() != nil {
			return
		}
		c.attempts.Add(1)
		var conn net.Conn
		var err error
		var start, end uint64
		if c.log != nil {
			conn, start, err = dialStamped(c.targets[i%len(c.targets)], 2*time.Second, &c.connectCalls, c.log)
			end = monoNowNS()
		} else {
			conn, err = dialCounted(c.targets[i%len(c.targets)], 2*time.Second, &c.connectCalls)
		}
		if err != nil {
			c.log.noteError(start, end, uint16(i%len(c.targets)))
			c.errors.Add(1)
			if isPreConnectError(err) {
				c.preconnect.Add(1)
			}
			continue
		}
		if c.log != nil {
			c.log.addSuccess(conn, start, end, uint16(i%len(c.targets)))
		}
		_ = conn.Close()
	}
}

// Wait bounds the wait for workers still finishing a dial; after stop it
// returns true at once.
func (c *closedLoopDialer) Wait(timeout time.Duration) bool { return waitGroupTimeout(&c.wg, timeout) }

func (c *closedLoopDialer) Snapshot() loadCounts {
	return loadCounts{Attempts: c.attempts.Load(), Errors: c.errors.Load(), Preconnect: c.preconnect.Load(), ConnectCalls: c.connectCalls.Load()}
}
