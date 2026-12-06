package main

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestScopeConstantsMatchProjectScope(t *testing.T) {
	data, err := os.ReadFile("../../docs/PROJECT_SCOPE.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	for _, want := range []string{"1,000 new connections/second", "3% of one", "75 MiB"} {
		if !strings.Contains(doc, want) {
			t.Errorf("PROJECT_SCOPE.md lacks %q", want)
		}
	}
	rate := regexp.MustCompile(`([0-9][0-9,]*) new connections/second`).FindStringSubmatch(doc)
	if rate == nil {
		t.Fatal("no connection rate in PROJECT_SCOPE.md")
	}
	n, err := strconv.Atoi(strings.ReplaceAll(rate[1], ",", ""))
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("fixed:%d", n); got != scopeFixedLoad {
		t.Errorf("scopeFixedLoad is %q, PROJECT_SCOPE.md says %q", scopeFixedLoad, got)
	}
	mem := regexp.MustCompile(`less than ([0-9]+) MiB RSS`).FindStringSubmatch(doc)
	if mem == nil {
		t.Fatal("no memory budget in PROJECT_SCOPE.md")
	}
	if m, err := strconv.Atoi(mem[1]); err != nil || m != scopeMemoryMiB {
		t.Errorf("scopeMemoryMiB is %d, PROJECT_SCOPE.md says %q (%v)", scopeMemoryMiB, mem[1], err)
	}
	budget := regexp.MustCompile(`([0-9]+(?:\.[0-9]+)?)% of one`).FindStringSubmatch(doc)
	if budget == nil {
		t.Fatal("no CPU budget in PROJECT_SCOPE.md")
	}
	b, err := strconv.ParseFloat(budget[1], 64)
	if err != nil {
		t.Fatal(err)
	}
	if b != scopeBudgetPct {
		t.Errorf("scopeBudgetPct is %v, PROJECT_SCOPE.md says %v", scopeBudgetPct, b)
	}
}

func setRate(label string, rate func(block int) float64) func(*overheadReport) {
	return func(r *overheadReport) {
		for i := range r.Blocks {
			ohrArmByLabel(r, i, label).AttemptsPerSec = rate(i)
		}
	}
}

func TestHeadlineLabelAndScope(t *testing.T) {
	v, err := ohrVerdict(t, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if v.CPUDelta.Name != "CPU delta at fixed:1000 (fixed load)" || !v.Publishable {
		t.Errorf("name %q publishable %v %v", v.CPUDelta.Name, v.Publishable, v.Unpublishable)
	}

	// A fixed:200 pair with every arm on rate: a verdict, labelled with its
	// load, and not publishable.
	all200 := func(r *overheadReport) {
		r.Load = "fixed:200"
		for i := range r.Blocks {
			for j := range r.Blocks[i].Arms {
				r.Blocks[i].Arms[j].AttemptsPerSec = 200
			}
		}
	}
	on200, aa200 := ohrFixedPair(t, all200, all200)
	cost200 := ohrCostWith(t, func(r *rateSweepReport) { r.Points[0].TargetRatePerSec = 200 })
	v, err = ohrBuildLossCost(t, on200, aa200, nil, nil, nil, ohrLossDefault(t), cost200, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	if v.CPUDelta.Name != "CPU delta at fixed:200 (fixed load)" {
		t.Errorf("name %q", v.CPUDelta.Name)
	}
	if v.Publishable || !hasReason(v.Unpublishable, codeLoadNotScope+": ") || hasReason(v.Unpublishable, codeBudgetNotScope) {
		t.Errorf("fixed:200: publishable %v %v", v.Publishable, v.Unpublishable)
	}

	on, aa := ohrFixedPair(t, nil, nil)
	v, err = ohrBuild(t, on, aa, nil, nil, nil, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	if v.Publishable || !hasReason(v.Unpublishable, codeBudgetNotScope+": ") || hasReason(v.Unpublishable, codeLoadNotScope) {
		t.Errorf("budget 2: publishable %v %v", v.Publishable, v.Unpublishable)
	}
}

func component(t *testing.T, a reportAnalysis, prefix string) namedStats {
	t.Helper()
	for _, c := range a.Components {
		if strings.HasPrefix(c.Name, prefix) {
			return c
		}
	}
	t.Fatalf("no component %q in %+v", prefix, a.Components)
	return namedStats{}
}

func TestRateParityComponents(t *testing.T) {
	// On arm 990..999 attempts/s against 1000 off: deltas -10..-1, mean -5.5.
	v, err := ohrVerdict(t, setRate("on", func(i int) float64 { return 990 + float64(i) }), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	a := v.CPUDelta.OnOff
	c := component(t, a, "attempts/s, on minus off (rate parity)")
	if !near(c.Stats.Mean, -5.5, 1e-9) || c.Stats.N != 10 || !(c.Stats.CILow < -5.5 && c.Stats.CIHigh > -5.5) || c.Kind != "difference" {
		t.Errorf("attempts component %+v", c)
	}
	s := component(t, a, "rate parity: successes/s on vs off")
	if !strings.Contains(s.Name, "≈0 by construction at fixed load; not a throughput result") {
		t.Errorf("successes component name %q", s.Name)
	}
	for _, c := range a.Components {
		if strings.HasPrefix(c.Name, "successes per second") {
			t.Errorf("unrelabelled successes component %q", c.Name)
		}
	}
}

func TestRateAdjustedBound(t *testing.T) {
	base, err := ohrVerdict(t, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	raw := base.CPUDelta.OnOff.Headline.Stats.CIHigh
	if base.CPUDelta.RateShortfallAdjustmentPct == nil || *base.CPUDelta.RateShortfallAdjustmentPct != 0 ||
		*base.CPUDelta.CIHigh != raw || *base.CPUDelta.AdjustedCIHigh != raw {
		t.Errorf("equal rates: %+v", base.CPUDelta)
	}
	// A budget just above the raw bound: within budget on the raw bound alone.
	budget := raw + 0.05
	on, aa := ohrFixedPair(t, nil, nil)
	v, err := ohrBuild(t, on, aa, nil, nil, nil, budget, false)
	if err != nil || v.CPUDelta.VerdictCode != verdictWithin {
		t.Fatalf("raw bound under budget: %v %s", err, v.CPUDelta.VerdictCode)
	}

	// The on arm 1% slower in every block: the adjustment is the mean of
	// 1% x the off arm's busy (10 + 0.01 i), and flips the decision.
	on, aa = ohrFixedPair(t, setRate("on", func(int) float64 { return 990 }), nil)
	v, err = ohrBuild(t, on, aa, nil, nil, nil, budget, false)
	if err != nil {
		t.Fatal(err)
	}
	c := v.CPUDelta
	want := 0.01 * (10 + 0.01*4.5)
	if !near(*c.RateShortfallAdjustmentPct, want, 1e-9) || !near(*c.CIHigh, raw, 1e-9) || !near(*c.AdjustedCIHigh, raw+want, 1e-9) {
		t.Errorf("ci_high %v adjustment %v adjusted %v, want adjustment %v on raw %v", *c.CIHigh, *c.RateShortfallAdjustmentPct, *c.AdjustedCIHigh, want, raw)
	}
	if c.VerdictCode != verdictInconclusive || *c.WithinBudget {
		t.Errorf("adjusted bound %v over budget %v: code %s within %v", *c.AdjustedCIHigh, budget, c.VerdictCode, *c.WithinBudget)
	}
	if !strings.Contains(v.summary(), "adjusted") {
		t.Error("summary does not show the adjusted bound")
	}

	// A faster on arm gives no adjustment.
	on, aa = ohrFixedPair(t, setRate("on", func(int) float64 { return 1010 }), nil)
	v, err = ohrBuild(t, on, aa, nil, nil, nil, budget, false)
	if err != nil {
		t.Fatal(err)
	}
	if *v.CPUDelta.RateShortfallAdjustmentPct != 0 || v.CPUDelta.VerdictCode != verdictWithin {
		t.Errorf("faster on arm: adjustment %v code %s", *v.CPUDelta.RateShortfallAdjustmentPct, v.CPUDelta.VerdictCode)
	}
}

func TestTamperedRateShortfallRefuses(t *testing.T) {
	aa := ohrWrite(t, ohrReport(overheadAA, "fixed:1000", ohrAADeltas, nil), nil)
	for name, mut := range map[string]func(map[string]any){
		"tampered": func(m map[string]any) { m["blocks"].([]any)[3].(map[string]any)["on_rate_shortfall_pct"] = 5.0 },
		"missing":  func(m map[string]any) { delete(m["blocks"].([]any)[3].(map[string]any), "on_rate_shortfall_pct") },
	} {
		on := ohrWrite(t, ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil), mut)
		_, err := ohrBuild(t, on, aa, nil, nil, nil, 3, false)
		if err == nil || !strings.Contains(err.Error(), "on_rate_shortfall_pct") {
			t.Errorf("%s: err %v", name, err)
		}
	}
	// Within 1e-9 of the recomputation is not drift.
	on := ohrWrite(t, ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil), func(m map[string]any) {
		b := m["blocks"].([]any)[3].(map[string]any)
		b["on_rate_shortfall_pct"] = b["on_rate_shortfall_pct"].(float64) + 1e-12
	})
	if _, err := ohrBuild(t, on, aa, nil, nil, nil, 3, false); err != nil {
		t.Errorf("1e-12 difference refused: %v", err)
	}
}

func TestPacerHistogramAggregation(t *testing.T) {
	set := func(r *overheadReport) {
		for i := range r.Blocks {
			ohrArmByLabel(r, i, "on").PacerStats = &PacerStats{Wakes1: 10, Wakes2: 2, Wakes3to5: 1, MaxDispatch: uint64(2 + i%4), WindowDropped: 1}
			ohrArmByLabel(r, i, "off").PacerStats = &PacerStats{Wakes1: 20, Wakes2: 3, Wakes6Plus: 4, MaxDispatch: 7, WindowDropped: 0}
		}
		// A block that is not valid does not count.
		r.Blocks[9].Status = blockInvalid
		r.Blocks[9].Arms[0].InvalidReasons = []invalidReason{{Code: codeDaemonStart, Arm: r.Blocks[9].Arms[0].Label, AgentPresent: r.Blocks[9].Arms[0].AgentPresent, Cause: causeAgent}}
	}
	v, err := ohrVerdict(t, set, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	d := v.CPUDelta.PacerDiagnostic
	if d == nil {
		t.Fatal("no pacer diagnostic")
	}
	wantOn := pacerSide{Arms: 9, Wakes1: 90, Wakes2: 18, Wakes3to5: 9, MaxDispatch: 5, WindowDropped: 9}
	wantOff := pacerSide{Arms: 9, Wakes1: 180, Wakes2: 27, Wakes6Plus: 36, MaxDispatch: 7}
	if d.On != wantOn || d.Off != wantOff {
		t.Errorf("on %+v want %+v; off %+v want %+v", d.On, wantOn, d.Off, wantOff)
	}
	if !strings.Contains(v.summary(), "pacer wakes") {
		t.Error("summary lacks the pacer histogram")
	}
	// Arms with no pacer record are counted as such.
	v, err = ohrVerdict(t, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if d := v.CPUDelta.PacerDiagnostic; d.On.ArmsNoRecord != 10 || d.Off.ArmsNoRecord != 10 {
		t.Errorf("no-record counts %+v", d)
	}
}
