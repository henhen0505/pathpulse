package main

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"strings"
	"testing"
)

// xoPairs builds valid-block rows: d1 are the test-first blocks' differences, d2
// the test-second blocks'.
func xoPairs(d1, d2 []float64) []pairRow {
	var out []pairRow
	for _, d := range d1 {
		out = append(out, pairRow{Block: len(out), Order: []string{"on", "off"}, BusyPctDelta: d})
	}
	for _, d := range d2 {
		out = append(out, pairRow{Block: len(out), Order: []string{"off", "on"}, BusyPctDelta: d})
	}
	return out
}

// xoRate is a rate adjustment with no shortfall and the groups' counts.
func xoRate(n1, n2 int) rateAdjustment {
	return rateAdjustment{NTestFirst: n1, NTestSecond: n2}
}

func xoMust(t *testing.T, pairs []pairRow, rate rateAdjustment) crossoverCI {
	t.Helper()
	c, err := crossoverFor(pairs, rate)
	if err != nil {
		t.Fatal(err)
	}
	if c.Error != "" {
		t.Fatalf("crossover unavailable: %s", c.Error)
	}
	return c
}

func TestCrossoverBalancedHandWorked(t *testing.T) {
	// Group 1 {1,2,3} (mean 2, SS 2), group 2 {5,6,7} (mean 6, SS 2).
	// tau = 4, pi = -2, pooled variance (2+2)/4 = 1, SE = 0.5*sqrt(1/3+1/3),
	// df = 4, t = 2.7764. Balanced, so the simple mean is tau and the shift is 0.
	c := xoMust(t, xoPairs([]float64{1, 2, 3}, []float64{5, 6, 7}), xoRate(3, 3))
	wantSE := 0.5 * math.Sqrt(2.0/3)
	if !near(c.Estimate, 4, 1e-12) || !near(c.PositionEffect, -2, 1e-12) || !near(c.ImbalanceShift, 0, 1e-12) ||
		!near(c.PooledSD, 1, 1e-12) || !near(c.SE, wantSE, 1e-12) || c.DF != 4 || c.TCrit != 2.7764 {
		t.Fatalf("%+v", c)
	}
	if !near(c.Low, 4-2.7764*wantSE, 1e-9) || !near(c.High, 4+2.7764*wantSE, 1e-9) || c.MeanTestFirst != 2 || c.MeanTestSecond != 6 {
		t.Errorf("%+v", c)
	}
	if c.NTestFirst != 3 || c.NTestSecond != 3 || c.RateAdjustment != 0 || c.AdjustedHigh != c.High {
		t.Errorf("%+v", c)
	}
}

func TestCrossoverUnbalancedPurePositionEffect(t *testing.T) {
	// 5 test-first and 3 test-second blocks, d = tau + pi*g + noise, with noise
	// that has mean 0 in each group: the estimate recovers tau exactly and the
	// simple mean is off by pi*(n1-n2)/n = pi/4.
	const tau, pi = 2.0, 0.8
	e1 := []float64{0.1, -0.1, 0.2, -0.2, 0}
	e2 := []float64{0.1, -0.1, 0}
	var d1, d2 []float64
	for _, e := range e1 {
		d1 = append(d1, tau+pi+e)
	}
	for _, e := range e2 {
		d2 = append(d2, tau-pi+e)
	}
	c := xoMust(t, xoPairs(d1, d2), xoRate(5, 3))
	if !near(c.Estimate, tau, 1e-12) || !near(c.PositionEffect, pi, 1e-12) || !near(c.ImbalanceShift, pi/4, 1e-12) {
		t.Errorf("%+v", c)
	}
	simple := (5*(tau+pi) + 3*(tau-pi)) / 8
	if !near(simple-c.Estimate, c.ImbalanceShift, 1e-12) || !near(simple-c.Estimate, pi/4, 1e-12) {
		t.Errorf("simple mean %v, estimate %v, shift %v", simple, c.Estimate, c.ImbalanceShift)
	}
	if c.DF != 6 {
		t.Errorf("df %d, want n-2 = 6", c.DF)
	}
}

// olsOracle fits d = b0 + b1*g by the normal equations and returns b0 and its
// standard error, with no reference to the crossover's own formulas.
func olsOracle(d []float64, g []float64) (b0, se0 float64) {
	var sx, sxx, sy, sxy float64
	n := float64(len(d))
	for i := range d {
		sx += g[i]
		sxx += g[i] * g[i]
		sy += d[i]
		sxy += g[i] * d[i]
	}
	det := n*sxx - sx*sx
	// (X'X)^-1 = 1/det * [[sxx, -sx], [-sx, n]]
	b0 = (sxx*sy - sx*sxy) / det
	b1 := (-sx*sy + n*sxy) / det
	var rss float64
	for i := range d {
		r := d[i] - b0 - b1*g[i]
		rss += r * r
	}
	sigma2 := rss / (n - 2)
	return b0, math.Sqrt(sigma2 * sxx / det)
}

func TestCrossoverMatchesOLSOracle(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	for _, split := range [][2]int{{4, 4}, {5, 3}, {6, 4}, {7, 3}, {9, 2}} {
		var d1, d2, d, g []float64
		for i := 0; i < split[0]; i++ {
			v := 1.0 + 0.7 + 0.3*r.NormFloat64()
			d1, d, g = append(d1, v), append(d, v), append(g, 1)
		}
		for i := 0; i < split[1]; i++ {
			v := 1.0 - 0.7 + 0.3*r.NormFloat64()
			d2, d, g = append(d2, v), append(d, v), append(g, -1)
		}
		c := xoMust(t, xoPairs(d1, d2), xoRate(split[0], split[1]))
		b0, se0 := olsOracle(d, g)
		if !near(c.Estimate, b0, 1e-9) || !near(c.SE, se0, 1e-9) {
			t.Errorf("%v: estimate %v SE %v, OLS %v %v", split, c.Estimate, c.SE, b0, se0)
		}
	}
}

func TestCrossoverRateAdjustmentIsPeriodWeighted(t *testing.T) {
	// A shortfall only in the smaller group: the simple mean of the shortfalls
	// understates what the crossover's equal group weights carry.
	rate := rateAdjustment{ShortfallSumTestFirst: 0, NTestFirst: 5, ShortfallSumTestSecond: 3 * 0.9, NTestSecond: 3}
	d1 := []float64{1, 1.1, 0.9, 1.05, 0.95}
	d2 := []float64{1.2, 1.1, 1.3}
	c := xoMust(t, xoPairs(d1, d2), rate)
	simple := (rate.ShortfallSumTestFirst + rate.ShortfallSumTestSecond) / 8
	if !near(c.RateAdjustment, 0.45, 1e-12) || !near(simple, 0.3375, 1e-12) || near(c.RateAdjustment, simple, 1e-6) {
		t.Errorf("adjustment %v, simple mean %v", c.RateAdjustment, simple)
	}
	if !near(c.AdjustedHigh, c.High+0.45, 1e-12) {
		t.Errorf("%+v", c)
	}
	// Balanced groups: the weighted and the simple adjustment agree.
	rate = rateAdjustment{ShortfallSumTestFirst: 0.2 * 4, NTestFirst: 4, ShortfallSumTestSecond: 0.6 * 4, NTestSecond: 4}
	c = xoMust(t, xoPairs([]float64{1, 1.1, 0.9, 1}, []float64{1, 1.1, 0.9, 1}), rate)
	if !near(c.RateAdjustment, (0.8+2.4)/8, 1e-12) {
		t.Errorf("balanced adjustment %v", c.RateAdjustment)
	}
}

func TestCrossoverGate(t *testing.T) {
	stats := pairedStats{N: 8, Mean: 1, CILow: 0.5, CIHigh: 1.5}
	at := func(adjHigh float64) *crossoverCI {
		return &crossoverCI{Low: 0.4, High: adjHigh, AdjustedHigh: adjHigh}
	}
	// Favorable: strictly below the budget passes; the budget itself and above fail.
	for _, c := range []struct {
		xoHigh float64
		fail   bool
	}{{2.99, false}, {3, true}, {3.2, true}} {
		x := at(c.xoHigh)
		reason := x.applyGate(verdictWithin, stats, 2.5, 3)
		if !x.GateApplied || (reason != "") != c.fail || (c.fail && !strings.HasPrefix(reason, codeCrossoverDisagrees+": t says within budget (adjusted bound 2.5000)")) {
			t.Errorf("crossover high %v: applied %v reason %q", c.xoHigh, x.GateApplied, reason)
		}
	}
	// The no-difference verdict is favorable when its adjusted bound is below the budget.
	if x := at(3.1); x.applyGate(verdictNoDiff, stats, 2.9, 3) == "" || !x.GateApplied {
		t.Error("favorable no-difference verdict is not gated")
	}
	// Not favorable: a disagreement is a note, never a reason.
	x := at(3.1)
	if reason := x.applyGate(verdictInconclusive, pairedStats{CILow: 1, CIHigh: 2.9}, 2.9, 3); reason != "" || x.GateApplied || x.Note == "" {
		t.Errorf("inconclusive: reason %q applied %v note %q", reason, x.GateApplied, x.Note)
	}
	x = &crossoverCI{Low: 3.2, High: 4.5, AdjustedHigh: 4.6}
	if reason := x.applyGate(verdictExceeds, pairedStats{CILow: 3.5, CIHigh: 5}, 5, 3); reason != "" || x.Note != "" {
		t.Errorf("exceeds, both intervals above the budget: %q %q", reason, x.Note)
	}
	// Agreement leaves no note.
	x = at(2.0)
	if reason := x.applyGate(verdictInconclusive, pairedStats{CILow: 1, CIHigh: 1.8}, 1.8, 3); reason != "" || x.Note != "" {
		t.Errorf("agreement: %q %q", reason, x.Note)
	}
}

func TestCrossoverUnavailable(t *testing.T) {
	// One test-second block: no pooled variance.
	c, err := crossoverFor(xoPairs([]float64{1, 1.1, 0.9, 1}, []float64{1.2}), xoRate(4, 1))
	if err != nil || c.Error == "" || c.NTestFirst != 4 || c.NTestSecond != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	stats := pairedStats{CILow: 0.5, CIHigh: 1.5}
	if r := c.applyGate(verdictWithin, stats, 1.5, 3); !strings.HasPrefix(r, codeCrossoverUnavailable+":") || !c.GateApplied {
		t.Errorf("favorable: %q", r)
	}
	if r := c.applyGate(verdictInconclusive, stats, 3.5, 3); r != "" || c.GateApplied || c.Error == "" {
		t.Errorf("unfavorable: %q applied %v error %q", r, c.GateApplied, c.Error)
	}
	// The unavailable interval writes no bounds.
	data, err := json.Marshal(c)
	if err != nil || strings.Contains(string(data), `"low"`) || strings.Contains(string(data), `"estimate"`) || !strings.Contains(string(data), `"error"`) {
		t.Errorf("%s %v", data, err)
	}
	// An empty group.
	if c, err = crossoverFor(xoPairs([]float64{1, 2, 3}, nil), xoRate(3, 0)); err != nil || c.Error == "" {
		t.Errorf("no test-second blocks: %+v %v", c, err)
	}
	// A value that is not finite.
	c, err = crossoverFor(xoPairs([]float64{1, 2, math.Inf(1)}, []float64{1, 2, 3}), xoRate(3, 3))
	if err != nil || c.Error == "" || !strings.Contains(c.Error, "finite") {
		t.Errorf("non-finite: %+v %v", c, err)
	}
	if r := c.applyGate(verdictWithin, stats, 1.5, 3); !strings.HasPrefix(r, codeCrossoverUnavailable+":") {
		t.Errorf("non-finite favorable: %q", r)
	}
}

func TestCrossoverInternalAssertions(t *testing.T) {
	good := xoPairs([]float64{1, 1.1, 0.9}, []float64{1.2, 1.1, 1.3})
	if _, err := crossoverFor(good, xoRate(3, 3)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		pairs []pairRow
		rate  rateAdjustment
	}{
		{"test-first count differs", good, xoRate(4, 2)},
		{"test-second count differs", good, xoRate(3, 2)},
		{"bad orders in the rate adjustment", good, rateAdjustment{NTestFirst: 3, NTestSecond: 3, BadOrders: 1}},
		{"order of one arm", append(xoPairs(nil, nil), pairRow{Order: []string{"on"}}), xoRate(0, 0)},
		{"order of three arms", append(append([]pairRow{}, good...), pairRow{Order: []string{"on", "off", "on"}}), xoRate(3, 3)},
		{"order on, on", append(append([]pairRow{}, good...), pairRow{Order: []string{"on", "on"}}), xoRate(3, 3)},
		{"order a, b", append(append([]pairRow{}, good...), pairRow{Order: []string{"a", "b"}}), xoRate(3, 3)},
		{"no order", append(append([]pairRow{}, good...), pairRow{}), xoRate(3, 3)},
	} {
		if _, err := crossoverFor(c.pairs, c.rate); err == nil || !strings.Contains(err.Error(), "internal error") {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestRateAdjustmentGroupsAreKeyedByOrder(t *testing.T) {
	rep := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
	for i := range rep.Blocks {
		// Shortfall 0.5% in every block, scaled by a block-specific busy.
		ohrArmByLabel(&rep, i, "on").AttemptsPerSec = 995
	}
	in := ohrWrite(t, rep, nil)
	adj, refusals := rateAdjustmentFor(regateInput(in, roleFixedOnOff).Input)
	if len(refusals) != 0 {
		t.Fatal(refusals)
	}
	var first, second int
	var sum1, sum2 float64
	for _, b := range rep.Blocks {
		off := ohrArmByLabel(&rep, b.Index, "off").System.BusyPct
		short := 0.005 * off
		if b.Order[0] == "on" {
			first++
			sum1 += short
		} else {
			second++
			sum2 += short
		}
	}
	if adj.NTestFirst != first || adj.NTestSecond != second || adj.BadOrders != 0 || first+second != 10 {
		t.Fatalf("groups %d/%d (bad %d), want %d/%d", adj.NTestFirst, adj.NTestSecond, adj.BadOrders, first, second)
	}
	if !near(adj.ShortfallSumTestFirst, sum1, 1e-9) || !near(adj.ShortfallSumTestSecond, sum2, 1e-9) {
		t.Errorf("sums %v %v, want %v %v", adj.ShortfallSumTestFirst, adj.ShortfallSumTestSecond, sum1, sum2)
	}
	if !near(adj.ShortfallPct, (sum1+sum2)/10, 1e-9) {
		t.Errorf("simple adjustment %v", adj.ShortfallPct)
	}
}

// xoUnbalanced is a 12-block on-off report with two test-second blocks
// excluded, so the groups are 6 and 4, a busy level high enough for a 0.9%
// rate shortfall to matter, and that shortfall on every remaining test-second
// block's on arm. The deltas are flat, so the t bound and the crossover bound
// agree before the rate adjustment, which weights the groups differently: the
// t bound adds the mean over the 10 blocks, the crossover the mean of the two
// group means.
func xoUnbalanced(rep *overheadReport) {
	d := make([]float64, 12)
	for i := range d {
		d[i] = 1.75 + 0.05*float64(1-2*(i%2))
	}
	*rep = ohrReport(overheadOnOff, "fixed:1000", d, nil)
	for i := range rep.Blocks {
		for j := range rep.Blocks[i].Arms {
			rep.Blocks[i].Arms[j].System.BusyPct += 300
		}
	}
	var second []int
	for i, b := range rep.Blocks {
		if b.Order[0] == "off" {
			second = append(second, i)
		}
	}
	ohrExcludeEnv(rep, second[0], second[1])
	for _, i := range second[2:] {
		ohrArmByLabel(rep, i, "on").AttemptsPerSec = 991
	}
}

func TestCrossoverInVerdictWithExcludedTestSecondBlocks(t *testing.T) {
	var rep overheadReport
	xoUnbalanced(&rep)
	on := ohrWrite(t, rep, nil)
	aa := ohrWrite(t, ohrAAReport(12), nil)
	v, err := ohrBuild(t, on, aa, nil, nil, nil, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	h := v.CPUDelta
	xo := h.CrossoverCI
	if xo == nil || xo.Error != "" || xo.NTestFirst != 6 || xo.NTestSecond != 4 || h.OnOff.Valid != 10 {
		t.Fatalf("crossover %+v valid %d", xo, h.OnOff.Valid)
	}
	// Recompute the weights independently from the report.
	var sum1, sum2 float64
	for _, b := range rep.Blocks {
		if b.Status != blockValid {
			continue
		}
		short := 0.0
		if a := ohrArmByLabel(&rep, b.Index, "on").AttemptsPerSec; a < 1000 {
			short = (1000 - a) / 1000 * ohrArmByLabel(&rep, b.Index, "off").System.BusyPct
		}
		if b.Order[0] == "on" {
			sum1 += short
		} else {
			sum2 += short
		}
	}
	weighted, simple := (sum1/6+sum2/4)/2, (sum1+sum2)/10
	if !near(xo.RateAdjustment, weighted, 1e-9) || !near(*h.RateShortfallAdjustmentPct, simple, 1e-9) || near(weighted, simple, 0.05) {
		t.Fatalf("crossover adjustment %v (want %v), t adjustment %v (want %v)", xo.RateAdjustment, weighted, *h.RateShortfallAdjustmentPct, simple)
	}
	// The t verdict is favorable and below the budget, the crossover bound is not.
	if h.VerdictCode != verdictWithin || !(*h.AdjustedCIHigh < 3) || !(xo.AdjustedHigh >= 3) || !xo.GateApplied {
		t.Fatalf("t %s adjusted %v, crossover adjusted %v applied %v", h.VerdictCode, *h.AdjustedCIHigh, xo.AdjustedHigh, xo.GateApplied)
	}
	if len(h.Unpublishable) != 1 || !strings.HasPrefix(h.Unpublishable[0], codeCrossoverDisagrees+":") || v.Publishable {
		t.Errorf("reasons %v publishable %v", h.Unpublishable, v.Publishable)
	}
	// The quoted bound is the larger one, the decision field the t bound.
	if h.QuotedAdjustedHigh == nil || *h.QuotedAdjustedHigh != xo.AdjustedHigh || !(*h.QuotedAdjustedHigh > *h.AdjustedCIHigh) {
		t.Errorf("quoted %v, t %v, crossover %v", h.QuotedAdjustedHigh, *h.AdjustedCIHigh, xo.AdjustedHigh)
	}
	if !strings.Contains(h.VerdictText, "rate-adjusted upper bound "+fmt.Sprintf("%+.3f", xo.AdjustedHigh)) || !strings.Contains(h.VerdictText, "the crossover bound, larger than the t bound") {
		t.Errorf("text does not quote the crossover bound: %s", h.VerdictText)
	}
	if !*h.WithinBudget {
		t.Error("the decision field is the t bound's")
	}
	// The summary and the JSON carry it.
	if s := v.summary(); !strings.Contains(s, "crossover 95% CI (period-adjusted 2x2, 6 test-first and 4 test-second blocks)") ||
		!strings.Contains(s, "quoted upper bound: ") {
		t.Errorf("summary lacks the crossover lines:\n%s", s)
	}
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	cpu, _ := m["cpu_delta_at_fixed_load"].(map[string]any)
	x, ok := cpu["crossover_ci"].(map[string]any)
	if !ok || x["n_test_first"] != float64(6) || x["n_test_second"] != float64(4) || cpu["quoted_adjusted_high"] == nil {
		t.Errorf("json: %v", cpu["crossover_ci"])
	}
	for _, k := range []string{"n_test_first", "n_test_second", "mean_test_first", "mean_test_second", "estimate", "position_effect", "imbalance_shift",
		"pooled_sd", "se", "df", "t_crit", "low", "high", "rate_adjustment_pct", "adjusted_high", "gate_applied"} {
		if _, ok := x[k]; !ok {
			t.Errorf("crossover_ci lacks %q", k)
		}
	}
}

func TestQuotedBoundIsTheLargerOfTheTwo(t *testing.T) {
	for _, c := range []struct {
		name string
		t    float64
		xo   *crossoverCI
		want float64
	}{
		{"crossover larger", 2.5, &crossoverCI{AdjustedHigh: 3.4}, 3.4},
		{"t larger", 2.5, &crossoverCI{AdjustedHigh: 2.1}, 2.5},
		{"crossover unavailable", 2.5, &crossoverCI{AdjustedHigh: 9, Error: "n"}, 2.5},
		{"no crossover", 2.5, nil, 2.5},
	} {
		if got := quotedAdjustedHigh(c.t, c.xo); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	// The decision stays the t bound's: the text names the larger bound without
	// changing the code.
	s := pairedStats{N: 10, Mean: 1, CILow: 0.5, CIHigh: 1.5}
	code, text := cpuVerdictQuoted(s, 0.5, 3, 3.4)
	if code != verdictWithin || !strings.Contains(text, "rate-adjusted upper bound +3.400") || !strings.Contains(text, "larger than the t bound +2.000") {
		t.Errorf("%s: %s", code, text)
	}
	if code2, text2 := cpuVerdict(s, 0.5, 3); code2 != code || strings.Contains(text2, "crossover") {
		t.Errorf("unquoted: %s: %s", code2, text2)
	}
}
