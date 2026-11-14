package main

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// loadCounts is a load generator's cumulative dial counts.
type loadCounts struct {
	Attempts   uint64
	Errors     uint64
	Preconnect uint64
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
	Kind string
	Rate int
}

func (l loadSpec) String() string { return fmt.Sprintf("%s:%d", l.Kind, l.Rate) }

// parseLoadSpec parses "fixed:R". The closed-loop form is recognized so its
// error says so, but is not available yet.
func parseLoadSpec(s string) (loadSpec, error) {
	kind, arg, ok := strings.Cut(s, ":")
	if !ok {
		return loadSpec{}, fmt.Errorf("--load %q: want fixed:RATE", s)
	}
	switch kind {
	case "fixed":
		rate, err := strconv.Atoi(arg)
		if err != nil || rate < 1 {
			return loadSpec{}, fmt.Errorf("--load %q: rate must be an integer of at least 1", s)
		}
		return loadSpec{Kind: kind, Rate: rate}, nil
	case "closed":
		return loadSpec{}, fmt.Errorf("--load %q: closed-loop load is not implemented yet", s)
	default:
		return loadSpec{}, fmt.Errorf("--load %q: unknown kind %q, want fixed:RATE", s, kind)
	}
}

// New builds the load against target.
func (l loadSpec) New(target string) loadGen {
	return &fixedLoad{gen: newRateGenerator(target), rate: l.Rate}
}

// fixedLoad is the fixed-rate load: rateGenerator at a ticker rate.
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
	return loadCounts{Attempts: a, Errors: e, Preconnect: f.gen.PreconnectErrors()}
}
