package main

import (
	"context"
	"errors"
	"fmt"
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
	wg         sync.WaitGroup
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
	return &rateGenerator{target: target}
}

// Run dials at ratePerSec until ctx is canceled. Each dial runs in its own
// goroutine so a slow or hanging dial never throttles the requested rate;
// Run returns as soon as ctx is canceled, but dials already in flight keep
// running until they finish or Wait's timeout elapses.
func (g *rateGenerator) Run(ctx context.Context, ratePerSec int) {
	if ratePerSec <= 0 {
		return
	}
	interval := time.Duration(float64(time.Second) / float64(ratePerSec))
	if interval <= 0 {
		interval = time.Nanosecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			g.attempts.Add(1)
			g.wg.Add(1)
			go func() {
				defer g.wg.Done()
				conn, err := net.DialTimeout("tcp4", g.target, 2*time.Second)
				if err != nil {
					g.errors.Add(1)
					if isPreConnectError(err) {
						g.preconnect.Add(1)
					}
					return
				}
				_ = conn.Close()
			}()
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
