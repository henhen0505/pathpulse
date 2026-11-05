package main

import (
	"context"
	"net"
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
	wg       sync.WaitGroup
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
// target.
func (g *rateGenerator) Wait(timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		g.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
	}
}

// Snapshot returns the cumulative dial attempt/error counts so far.
func (g *rateGenerator) Snapshot() (attempts, errs uint64) {
	return g.attempts.Load(), g.errors.Load()
}

// startSelfTarget starts a minimal local TCP listener that accepts and
// immediately closes every connection, so rate-sweep mode has a reachable
// destination out of the box without requiring the operator to stand up a
// separate listener. It returns the listener's own "ip:port" address.
func startSelfTarget() (addr string, stop func() error, err error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	return ln.Addr().String(), ln.Close, nil
}

// cyclicDialer dials through a fixed, ordered list of "ip:port" targets at
// a controlled rate, advancing through the list without repeating (used by
// cardinality-sweep mode, where each destination must be genuinely novel to
// the aggregator). It stops once ctx is canceled or the list is exhausted.
type cyclicDialer struct {
	targets  []string
	attempts atomic.Uint64
	errors   atomic.Uint64
	wg       sync.WaitGroup
}

func newCyclicDialer(targets []string) *cyclicDialer {
	return &cyclicDialer{targets: targets}
}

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
			d.attempts.Add(1)
			d.wg.Add(1)
			go func() {
				defer d.wg.Done()
				conn, err := net.DialTimeout("tcp4", target, 2*time.Second)
				if err != nil {
					d.errors.Add(1)
					return
				}
				_ = conn.Close()
			}()
		}
	}
}

func (d *cyclicDialer) Wait(timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		d.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
	}
}

func (d *cyclicDialer) Snapshot() (attempts, errs uint64) {
	return d.attempts.Load(), d.errors.Load()
}
