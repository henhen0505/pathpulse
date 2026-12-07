package main

// Period-adjusted crossover check on the fixed on-off CPU headline. The blocks
// are a 2x2 crossover: in some the on arm runs first, in the others second. The
// simple mean of the differences is unbiased for the agent's effect only when
// the two groups are the same size, which exclusions can break. With
//
//	d = tau + pi*g + e,   g = +1 for test-first blocks, -1 for test-second,
//
// tau-hat = (mean1 + mean2)/2 is unbiased whatever the position effect pi is.
// Its variance is (sigma^2/4)(1/n1 + 1/n2), estimated with the pooled variance
// of the two groups on n-2 degrees of freedom. The model assumes no carryover
// from one arm into the next; the absent-agent check before each arm and the
// settle wait are what control that.
//
// A favorable t verdict must also hold here. Like the sign-flip check, the
// gate applies only to favorable verdicts.

import (
	"encoding/json"
	"fmt"
	"math"
)

const (
	codeCrossoverDisagrees   = "crossover_disagrees"
	codeCrossoverUnavailable = "crossover_unavailable"
)

// minCrossoverGroup is the fewest blocks each order group needs for a pooled
// variance.
const minCrossoverGroup = 2

// crossoverCI is the check recorded on the CPU headline. Group 1 is the
// test-first blocks (the on arm ran first), group 2 the test-second blocks.
// RateAdjustmentPct is the period-weighted mean on-arm rate shortfall's CPU
// bias, (mean shortfall in group 1 + mean shortfall in group 2) / 2: the bias
// bound for the crossover's own weights. AdjustedHigh is High plus it, the
// bound the gate compares with the budget.
type crossoverCI struct {
	NTestFirst     int     `json:"n_test_first"`
	NTestSecond    int     `json:"n_test_second"`
	MeanTestFirst  float64 `json:"mean_test_first"`
	MeanTestSecond float64 `json:"mean_test_second"`
	Estimate       float64 `json:"estimate"`
	PositionEffect float64 `json:"position_effect"`
	ImbalanceShift float64 `json:"imbalance_shift"`
	PooledSD       float64 `json:"pooled_sd"`
	SE             float64 `json:"se"`
	DF             int     `json:"df"`
	TCrit          float64 `json:"t_crit"`
	Low            float64 `json:"low"`
	High           float64 `json:"high"`
	RateAdjustment float64 `json:"rate_adjustment_pct"`
	// SkippedWorkPct is the skipped-work bound with the same period weights as
	// RateAdjustment. It is a separate term: AdjustedHigh = High +
	// RateAdjustment + SkippedWorkPct.
	SkippedWorkPct float64 `json:"skipped_work_bound_pct"`
	AdjustedHigh   float64 `json:"adjusted_high"`
	GateApplied    bool    `json:"gate_applied"`
	Error          string  `json:"error,omitempty"`
	Note           string  `json:"note,omitempty"`
}

// MarshalJSON leaves the estimates out when the interval could not be computed:
// a written 0 next to the error would read as a bound.
func (c crossoverCI) MarshalJSON() ([]byte, error) {
	type plain crossoverCI
	if c.Error == "" {
		return json.Marshal(plain(c))
	}
	return json.Marshal(struct {
		NTestFirst  int    `json:"n_test_first"`
		NTestSecond int    `json:"n_test_second"`
		GateApplied bool   `json:"gate_applied"`
		Error       string `json:"error"`
		Note        string `json:"note,omitempty"`
	}{c.NTestFirst, c.NTestSecond, c.GateApplied, c.Error, c.Note})
}

// orderTestFirst reports whether a block's order has the on arm first. ok is
// false unless the order is exactly the two arms on and off.
func orderTestFirst(order []string) (first, ok bool) {
	if len(order) != 2 {
		return false, false
	}
	switch {
	case order[0] == "on" && order[1] == "off":
		return true, true
	case order[0] == "off" && order[1] == "on":
		return false, true
	}
	return false, false
}

// crossoverFor computes the crossover interval from the valid blocks' rows. An
// error is internal: an order that is not on/off, or group counts that differ
// from the rate adjustment's (both iterate over the valid blocks, so they must
// agree). A group too small for a variance is not an error but is recorded in
// the result's Error.
func crossoverFor(pairs []pairRow, rate rateAdjustment) (crossoverCI, error) {
	var d1, d2 []float64
	for _, p := range pairs {
		first, ok := orderTestFirst(p.Order)
		if !ok {
			return crossoverCI{}, fmt.Errorf("internal error: crossover: block %d has the order %v, want the arms on and off", p.Block, p.Order)
		}
		if first {
			d1 = append(d1, p.BusyPctDelta)
		} else {
			d2 = append(d2, p.BusyPctDelta)
		}
	}
	n1, n2 := len(d1), len(d2)
	if n1 != rate.NTestFirst || n2 != rate.NTestSecond || rate.BadOrders != 0 {
		return crossoverCI{}, fmt.Errorf("internal error: crossover has %d test-first and %d test-second blocks, the rate adjustment %d and %d", n1, n2, rate.NTestFirst, rate.NTestSecond)
	}
	c := crossoverCI{NTestFirst: n1, NTestSecond: n2}
	if n1 < minCrossoverGroup || n2 < minCrossoverGroup {
		c.Error = fmt.Sprintf("need at least %d blocks in each order group, have %d test-first and %d test-second", minCrossoverGroup, n1, n2)
		return c, nil
	}
	mean := func(d []float64) float64 {
		s := 0.0
		for _, v := range d {
			s += v
		}
		return s / float64(len(d))
	}
	ss := func(d []float64, m float64) float64 {
		s := 0.0
		for _, v := range d {
			s += (v - m) * (v - m)
		}
		return s
	}
	n := n1 + n2
	c.MeanTestFirst, c.MeanTestSecond = mean(d1), mean(d2)
	c.Estimate = (c.MeanTestFirst + c.MeanTestSecond) / 2
	c.PositionEffect = (c.MeanTestFirst - c.MeanTestSecond) / 2
	simple := (c.MeanTestFirst*float64(n1) + c.MeanTestSecond*float64(n2)) / float64(n)
	c.ImbalanceShift = simple - c.Estimate
	c.DF = n - 2
	c.PooledSD = math.Sqrt((ss(d1, c.MeanTestFirst) + ss(d2, c.MeanTestSecond)) / float64(c.DF))
	c.SE = c.PooledSD / 2 * math.Sqrt(1/float64(n1)+1/float64(n2))
	t, err := tCrit975(c.DF)
	if err != nil {
		return crossoverCI{}, fmt.Errorf("internal error: crossover: %w", err)
	}
	c.TCrit = t
	c.Low, c.High = c.Estimate-t*c.SE, c.Estimate+t*c.SE
	c.RateAdjustment = (rate.ShortfallSumTestFirst/float64(n1) + rate.ShortfallSumTestSecond/float64(n2)) / 2
	c.AdjustedHigh = c.High + c.RateAdjustment
	for _, v := range []float64{c.MeanTestFirst, c.MeanTestSecond, c.Estimate, c.PositionEffect, c.ImbalanceShift, c.PooledSD, c.SE, c.Low, c.High, c.RateAdjustment, c.AdjustedHigh} {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return crossoverCI{NTestFirst: n1, NTestSecond: n2, Error: "a crossover value is not finite"}, nil
		}
	}
	return c, nil
}

// addSkippedWork adds the skipped-work bound to the crossover's adjusted upper
// bound: the two order groups' mean bounds weighted equally, as the rate
// adjustment is. A crossover that could not be computed carries nothing.
func (c *crossoverCI) addSkippedWork(w skippedWorkResult) error {
	if c.Error != "" || w.Status != skippedWorkStatusComputed {
		return nil
	}
	if w.NTestFirst != c.NTestFirst || w.NTestSecond != c.NTestSecond {
		return fmt.Errorf("internal error: crossover has %d test-first and %d test-second blocks, the skipped-work bound %d and %d", c.NTestFirst, c.NTestSecond, w.NTestFirst, w.NTestSecond)
	}
	c.SkippedWorkPct = (w.SumTestFirst/float64(c.NTestFirst) + w.SumTestSecond/float64(c.NTestSecond)) / 2
	c.AdjustedHigh = c.High + c.RateAdjustment + c.SkippedWorkPct
	if math.IsNaN(c.SkippedWorkPct) || math.IsInf(c.SkippedWorkPct, 0) || math.IsNaN(c.AdjustedHigh) || math.IsInf(c.AdjustedHigh, 0) {
		return fmt.Errorf("internal error: crossover skipped-work bound %v", c.SkippedWorkPct)
	}
	return nil
}

// applyGate sets GateApplied and Note for the t verdict t (code, adjusted upper
// bound tAdjHigh) and returns the unpublishable reason, if any. A favorable
// verdict needs the crossover adjusted upper bound strictly below the budget,
// and a crossover that could not be computed fails closed. For any other verdict
// a disagreement about the budget is a note, and an unavailable interval only
// stays recorded as the error.
func (c *crossoverCI) applyGate(code string, t pairedStats, tAdjHigh, budget float64) string {
	favorable := favorableCPU(code, tAdjHigh, budget)
	c.GateApplied = favorable
	if c.Error != "" {
		if favorable {
			return fmt.Sprintf("%s: the crossover cross-check could not be computed: %s", codeCrossoverUnavailable, c.Error)
		}
		return ""
	}
	if favorable {
		if !(c.AdjustedHigh < budget) {
			return fmt.Sprintf("%s: t says within budget (adjusted bound %.4f), crossover adjusted upper bound %.4f", codeCrossoverDisagrees, tAdjHigh, c.AdjustedHigh)
		}
		return ""
	}
	tWithin, xoWithin := tAdjHigh < budget, c.AdjustedHigh < budget
	tExceeds, xoExceeds := t.CILow > budget, c.Low > budget
	if tWithin != xoWithin || tExceeds != xoExceeds {
		c.Note = fmt.Sprintf("the t and crossover intervals disagree about the budget of %g%%: t %+.4f to %+.4f (adjusted upper bound %.4f), crossover %+.4f to %+.4f (adjusted upper bound %.4f)",
			budget, t.CILow, t.CIHigh, tAdjHigh, c.Low, c.High, c.AdjustedHigh)
	}
	return ""
}

// quotedAdjustedHigh is the upper bound the verdict quotes: the larger of the t
// and the crossover adjusted bounds, so an unbalanced design never reports the
// smaller, biased one. The decision still uses the t bound (the crossover only
// gates it).
func quotedAdjustedHigh(tAdjHigh float64, c *crossoverCI) float64 {
	if c == nil || c.Error != "" {
		return tAdjHigh
	}
	return math.Max(tAdjHigh, c.AdjustedHigh)
}
