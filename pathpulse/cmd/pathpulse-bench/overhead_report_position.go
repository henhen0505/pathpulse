package main

// overhead-report position diagnostic. The two arms of a block run one after
// the other, so whichever runs second may see a different host (warm caches,
// TIME_WAIT left by the first arm, drift). Block orders are balanced, so a
// position effect widens the interval instead of biasing the mean; this
// diagnostic shows its size. It is never a gate.
//
// Everything is over the valid, re-gated blocks. "test" is the first arm label
// (on, or a) and "ref" the second (off, or b), as in the pair rows.

import (
	"fmt"
	"math"
)

// positionGroup is the mean paired difference (test minus ref) of the blocks
// that ran in one position. Mean is nil with no blocks.
type positionGroup struct {
	N    int      `json:"n"`
	Mean *float64 `json:"mean_busy_pct_delta"`
}

// armSpread is a mean and sample SD; the fields are nil when undefined (no
// blocks, or SD with fewer than two).
type armSpread struct {
	N    int      `json:"n"`
	Mean *float64 `json:"mean"`
	SD   *float64 `json:"sd"`
}

// positionDiagnostic describes position effects in one report.
type positionDiagnostic struct {
	TestFirst  positionGroup `json:"test_first_blocks"`
	TestSecond positionGroup `json:"test_second_blocks"`
	// TestFirstMinusTestSecond is the difference of the two group means: nil unless
	// both groups have blocks.
	TestFirstMinusTestSecond *float64 `json:"test_first_minus_test_second"`
	// FirstArmMinusSecondArm is busy of the arm that ran first minus busy of the
	// arm that ran second, per block, in % of one CPU. In an A/A report it is a
	// pure position effect.
	FirstArmMinusSecondArm armSpread `json:"first_arm_minus_second_arm_busy_pct"`
	// Lag1Autocorrelation is that of the paired differences in block order; nil
	// with fewer than two blocks or no variance.
	Lag1Autocorrelation *float64 `json:"lag1_autocorrelation_of_deltas"`
	// StealExclusionsByArm counts blocks excluded for steal by the arm that
	// triggered it; "unrecorded" is a block that names none.
	StealExclusionsByArm map[string]int `json:"steal_exclusions_by_triggering_arm"`
}

func meanOf(xs []float64) *float64 {
	if len(xs) == 0 {
		return nil
	}
	var s float64
	for _, x := range xs {
		s += x
	}
	m := s / float64(len(xs))
	return &m
}

func spreadOf(xs []float64) armSpread {
	out := armSpread{N: len(xs), Mean: meanOf(xs)}
	if len(xs) >= 2 {
		var ss float64
		for _, x := range xs {
			ss += (x - *out.Mean) * (x - *out.Mean)
		}
		sd := math.Sqrt(ss / float64(len(xs)-1))
		out.SD = &sd
	}
	return out
}

// lag1Autocorrelation is sum((x[t]-m)(x[t-1]-m)) / sum((x[t]-m)^2), nil when
// undefined.
func lag1Autocorrelation(xs []float64) *float64 {
	if len(xs) < 2 {
		return nil
	}
	m := *meanOf(xs)
	var num, den float64
	for i, x := range xs {
		den += (x - m) * (x - m)
		if i > 0 {
			num += (x - m) * (xs[i-1] - m)
		}
	}
	if den == 0 || math.IsNaN(den) || math.IsInf(den, 0) {
		return nil
	}
	r := num / den
	return &r
}

// positionFor computes the diagnostic from the valid blocks' pair rows (in
// block order) and all of the report's re-gated blocks, for the steal counts.
func positionFor(pairs []pairRow, testLabel string, blocks []overheadBlock) (*positionDiagnostic, error) {
	var first, second, firstMinusSecond, deltas []float64
	for _, p := range pairs {
		switch {
		case len(p.Order) != 2 || (p.Order[0] != testLabel && p.Order[1] != testLabel):
			return nil, fmt.Errorf("block %d order %v is not two arms including %q", p.Block, p.Order, testLabel)
		case p.Order[0] == testLabel:
			first = append(first, p.BusyPctDelta)
			firstMinusSecond = append(firstMinusSecond, p.TestBusyPct-p.RefBusyPct)
		default:
			second = append(second, p.BusyPctDelta)
			firstMinusSecond = append(firstMinusSecond, p.RefBusyPct-p.TestBusyPct)
		}
		deltas = append(deltas, p.BusyPctDelta)
	}
	d := &positionDiagnostic{
		TestFirst:              positionGroup{N: len(first), Mean: meanOf(first)},
		TestSecond:             positionGroup{N: len(second), Mean: meanOf(second)},
		FirstArmMinusSecondArm: spreadOf(firstMinusSecond),
		Lag1Autocorrelation:    lag1Autocorrelation(deltas),
		StealExclusionsByArm:   map[string]int{},
	}
	if d.TestFirst.Mean != nil && d.TestSecond.Mean != nil {
		diff := *d.TestFirst.Mean - *d.TestSecond.Mean
		d.TestFirstMinusTestSecond = &diff
	}
	for _, b := range blocks {
		if b.Status != blockExcludedSteal {
			continue
		}
		if len(b.StealTriggeredBy) == 0 {
			d.StealExclusionsByArm["unrecorded"]++
		}
		for _, arm := range b.StealTriggeredBy {
			d.StealExclusionsByArm[arm]++
		}
	}
	return d, nil
}

func fmtPtr(p *float64) string {
	if p == nil {
		return "n/a"
	}
	return fmt.Sprintf("%+.4f", *p)
}
