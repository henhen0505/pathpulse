package main

import (
	"math"
	"strings"
	"testing"
)

// ohrSetSeed gives rep a seed and the block orders that seed generates.
func ohrSetSeed(rep *overheadReport, seed uint64) {
	labels := armLabels(rep.OverheadMode)
	orders, err := blockOrders(rep.OverheadMode, len(rep.Blocks), seed)
	if err != nil {
		panic(err)
	}
	rep.Seed, rep.BlockOrder = seed, orders
	for i := range rep.Blocks {
		b := &rep.Blocks[i]
		b.Order = []string{orders[i][0], orders[i][1]}
		if (b.Arms[0].Label == labels[0]) != (orders[i][0] == labels[0]) {
			b.Arms[0], b.Arms[1] = b.Arms[1], b.Arms[0]
			b.Arms[0].Position, b.Arms[1].Position = 0, 1
		}
	}
}

func TestSeedDerivedIsPublishable(t *testing.T) {
	v, err := ohrVerdict(t, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Publishable {
		t.Errorf("the fixtures' derived seeds were not publishable: %v", v.Unpublishable)
	}
}

func TestSeedUnpublishableReasons(t *testing.T) {
	for _, c := range []struct {
		name string
		mut  func(*overheadReport)
		code string
		// not is a code that must not appear with it.
		not string
	}{
		{"explicit seed", func(r *overheadReport) { ohrSetSeed(r, 7); r.SeedSource = seedExplicit }, codeSeedExplicit, codeSeedNotDerived},
		{"explicit seed that happens to be the derived one", func(r *overheadReport) { r.SeedSource = seedExplicit }, codeSeedExplicit, codeSeedNotDerived},
		{"method mismatch", func(r *overheadReport) { r.SeedMethod = "pathpulse-bench/overhead/v0" }, codeSeedMethodMismatch, codeSeedExplicit},
		{"no method", func(r *overheadReport) { r.SeedMethod = "" }, codeSeedMethodMismatch, codeSeedExplicit},
		{"seed not derived", func(r *overheadReport) { ohrSetSeed(r, 7) }, codeSeedNotDerived, codeSeedExplicit},
		{"derived seed of another boot", func(r *overheadReport) {
			ohrSetSeed(r, deriveSeed(ohrOtherBoot, r.OverheadMode, r.Load))
		}, codeSeedNotDerived, codeSeedExplicit},
		{"derived seed of another mode", func(r *overheadReport) {
			ohrSetSeed(r, deriveSeed(ohrBootID, "calibrate", r.Load))
		}, codeSeedNotDerived, codeSeedExplicit},
		{"unknown source", func(r *overheadReport) { r.SeedSource = "dice" }, codeSeedNotDerived, codeSeedExplicit},
	} {
		v, err := ohrVerdict(t, c.mut, nil, false)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if v.Publishable || !hasReason(v.Unpublishable, c.code+":") || hasReason(v.Unpublishable, c.not+":") {
			t.Errorf("%s: publishable %v reasons %v, want %s and not %s", c.name, v.Publishable, v.Unpublishable, c.code, c.not)
		}
	}
}

func TestSeedAppliesToEveryOverheadInput(t *testing.T) {
	explicit := func(r *overheadReport) { r.SeedSource = seedExplicit }
	// The A/A report of the fixed pair.
	v, err := ohrVerdict(t, nil, explicit, false)
	if err != nil || !hasReason(v.Unpublishable, codeSeedExplicit+":") {
		t.Errorf("fixed aa: %v %v", err, v.Unpublishable)
	}
	// Both closed reports.
	cv, err := ohrCalVerdict(t, "closed:64", ohrCal(t, 64), explicit)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range cv.Unpublishable {
		if strings.HasPrefix(r, codeSeedExplicit+":") {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d seed_explicit reasons for the closed pair, want 2: %v", n, cv.Unpublishable)
	}
}

func TestTamperedBlockOrderIsRefused(t *testing.T) {
	flip := func(o [2]string) [2]string { return [2]string{o[1], o[0]} }
	for _, c := range []struct {
		name string
		mut  func(*overheadReport)
		want string
	}{
		{"recorded block_order edited", func(r *overheadReport) { r.BlockOrder[0] = flip(r.BlockOrder[0]) }, "block_order[0]"},
		{"a block's order edited", func(r *overheadReport) {
			b := &r.Blocks[3]
			b.Order = []string{b.Order[1], b.Order[0]}
		}, "block 3 ran in order"},
		{"block_order truncated", func(r *overheadReport) { r.BlockOrder = r.BlockOrder[:9] }, "block_order has 9 entries"},
		{"no block_order", func(r *overheadReport) { r.BlockOrder = nil }, "block_order has 0 entries"},
		{"blocks requested not even", func(r *overheadReport) { r.Requested = 9 }, "odd"},
	} {
		_, err := ohrVerdict(t, c.mut, nil, false)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error = %v, want %q", c.name, err, c.want)
		}
	}
}

func TestSeedChecksDirect(t *testing.T) {
	rep := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
	in := overheadInput{Path: "x.json", Rep: rep}
	if r, u := seedChecks(in); len(r)+len(u) != 0 {
		t.Errorf("fixture: %v %v", r, u)
	}
	// A load that does not parse is regateInput's refusal, not a second one here.
	in.Rep.Load = "bogus"
	if r, u := seedChecks(in); len(r)+len(u) != 0 {
		t.Errorf("bad load: %v %v", r, u)
	}
	// The canonical load is hashed, so a recorded "fixed:01000" parses to the
	// same load as "fixed:1000".
	in.Rep.Load = "fixed:01000"
	if _, u := seedChecks(in); len(u) != 0 {
		t.Errorf("non-canonical load spelling: %v", u)
	}
}

func TestPositionDiagnosticArithmetic(t *testing.T) {
	// Four valid blocks, test arm "on". delta = test busy - ref busy.
	//   block 0 on first:  10.5 vs 10.0, delta +0.5, first minus second +0.5
	//   block 1 off first: 10.2 vs 10.0, delta +0.2, first minus second -0.2
	//   block 2 on first:  11.0 vs 10.0, delta +1.0, first minus second +1.0
	//   block 3 off first: 10.0 vs 10.4, delta -0.4, first minus second +0.4
	row := func(block int, order []string, test, ref float64) pairRow {
		return pairRow{Block: block, Order: order, TestBusyPct: test, RefBusyPct: ref, BusyPctDelta: test - ref}
	}
	pairs := []pairRow{
		row(0, []string{"on", "off"}, 10.5, 10.0),
		row(1, []string{"off", "on"}, 10.2, 10.0),
		row(2, []string{"on", "off"}, 11.0, 10.0),
		row(3, []string{"off", "on"}, 10.0, 10.4),
	}
	blocks := []overheadBlock{
		{Index: 4, Status: blockExcludedSteal, StealTriggeredBy: []string{"on"}},
		{Index: 5, Status: blockExcludedSteal, StealTriggeredBy: []string{"off"}},
		{Index: 6, Status: blockExcludedSteal, StealTriggeredBy: []string{"on", "off"}},
		{Index: 7, Status: blockExcludedSteal},
		{Index: 8, Status: blockExcludedEnvironment, StealTriggeredBy: []string{"on"}},
	}
	d, err := positionFor(pairs, "on", blocks)
	if err != nil {
		t.Fatal(err)
	}
	near := func(name string, got *float64, want float64) {
		t.Helper()
		if got == nil || math.Abs(*got-want) > 1e-12 {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	// Test-first deltas {0.5, 1.0}: mean 0.75. Test-second {0.2, -0.4}: mean -0.1.
	if d.TestFirst.N != 2 || d.TestSecond.N != 2 {
		t.Errorf("groups %d and %d, want 2 and 2", d.TestFirst.N, d.TestSecond.N)
	}
	near("test-first mean", d.TestFirst.Mean, 0.75)
	near("test-second mean", d.TestSecond.Mean, -0.1)
	near("test-first minus test-second", d.TestFirstMinusTestSecond, 0.85)
	// First minus second {0.5, -0.2, 1.0, 0.4}: mean 0.425, sum of squares 0.7275.
	if d.FirstArmMinusSecondArm.N != 4 {
		t.Errorf("first-minus-second n = %d", d.FirstArmMinusSecondArm.N)
	}
	near("first-minus-second mean", d.FirstArmMinusSecondArm.Mean, 0.425)
	near("first-minus-second sd", d.FirstArmMinusSecondArm.SD, math.Sqrt(0.7275/3))
	// Deltas in block order {0.5, 0.2, 1.0, -0.4}: mean 0.325, sum of squares
	// 1.0275, lag-1 cross products -0.595625.
	near("lag-1 autocorrelation", d.Lag1Autocorrelation, -0.595625/1.0275)
	want := map[string]int{"on": 2, "off": 2, "unrecorded": 1}
	if len(d.StealExclusionsByArm) != len(want) {
		t.Errorf("steal exclusions %v, want %v", d.StealExclusionsByArm, want)
	}
	for k, n := range want {
		if d.StealExclusionsByArm[k] != n {
			t.Errorf("steal exclusions by %s = %d, want %d (%v)", k, d.StealExclusionsByArm[k], n, d.StealExclusionsByArm)
		}
	}
}

func TestPositionDiagnosticUndefinedCases(t *testing.T) {
	row := func(order []string, delta float64) pairRow {
		return pairRow{Order: order, TestBusyPct: 10 + delta, RefBusyPct: 10, BusyPctDelta: delta}
	}
	d, err := positionFor(nil, "on", nil)
	if err != nil || d.TestFirst.Mean != nil || d.TestFirstMinusTestSecond != nil || d.FirstArmMinusSecondArm.Mean != nil || d.Lag1Autocorrelation != nil || len(d.StealExclusionsByArm) != 0 {
		t.Errorf("no blocks: %v %+v", err, d)
	}
	d, err = positionFor([]pairRow{row([]string{"on", "off"}, 0.5)}, "on", nil)
	if err != nil || d.TestFirst.Mean == nil || d.TestSecond.Mean != nil || d.TestFirstMinusTestSecond != nil || d.FirstArmMinusSecondArm.SD != nil || d.Lag1Autocorrelation != nil {
		t.Errorf("one block: %v %+v", err, d)
	}
	// Constant deltas have no variance, so no autocorrelation (and no NaN).
	d, err = positionFor([]pairRow{row([]string{"on", "off"}, 0.5), row([]string{"off", "on"}, 0.5), row([]string{"on", "off"}, 0.5)}, "on", nil)
	if err != nil || d.Lag1Autocorrelation != nil {
		t.Errorf("constant deltas: %v %+v", err, d)
	}
	if _, err := positionFor([]pairRow{row([]string{"x", "y"}, 0.5)}, "on", nil); err == nil {
		t.Error("an order without the test arm was accepted")
	}
}

func TestPositionDiagnosticInVerdict(t *testing.T) {
	v, err := ohrVerdict(t, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	for name, a := range map[string]reportAnalysis{"on-off": v.CPUDelta.OnOff, "aa": v.CPUDelta.AA} {
		p := a.Position
		if p == nil || p.TestFirst.N != 5 || p.TestSecond.N != 5 || p.FirstArmMinusSecondArm.N != 10 || p.Lag1Autocorrelation == nil || p.TestFirstMinusTestSecond == nil {
			t.Errorf("%s: %+v", name, p)
		}
	}
	s := v.summary()
	if !strings.Contains(s, "position diagnostic (not gated)") || !strings.Contains(s, "lag-1 autocorrelation") {
		t.Error("the summary does not show the position diagnostic")
	}
}
