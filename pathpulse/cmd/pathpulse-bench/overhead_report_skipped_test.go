package main

import (
	"math"
	"slices"
	"strings"
	"testing"
)

func near2(a, b, tol float64) bool { return math.Abs(a-b) <= tol }

// --- the calibration --------------------------------------------------------

func TestBPFCostsFromTheCalibration(t *testing.T) {
	c := ohrCostDefault(t)
	costs, why := bpfCostsFor(*c, 1000)
	if why != "" {
		t.Fatal(why)
	}
	for p, want := range map[string]float64{
		"connect_entry": ohrCostEntryNS, "connect_exit": ohrCostExitNS, "state_change": ohrCostStateNS,
		"state_change_b": ohrCostStateNS, "retransmit": ohrCostRetransN,
	} {
		got := costs.ProgramNS[p]
		if got == nil || !near2(*got, want, 1e-9) {
			t.Errorf("c_p(%s) = %v, want %v", p, got, want)
		}
	}
	if !near2(costs.EventNS, ohrCostEventNS, 1e-6) || costs.Events != 180000 || costs.Repeats != 3 {
		t.Errorf("c_e %v over %d events and %d repeats", costs.EventNS, costs.Events, costs.Repeats)
	}
}

func TestBPFCostCalibrationThatCannotPrice(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*rateSweepReport)
		want string
	}{
		{"bpf_stats_enabled off", func(r *rateSweepReport) { r.Provenance.Host.BPFStatsEnabled = "0" }, "bpf_stats_enabled"},
		{"no point at the rate", func(r *rateSweepReport) { r.Points[0].TargetRatePerSec = 500 }, "no point at the fixed rate"},
		{"two points at the rate", func(r *rateSweepReport) { r.Points = append(r.Points, r.Points[0]) }, "2 points"},
		{"no repeats", func(r *rateSweepReport) { r.Points[0].Runs = nil }, "no repeats"},
		{"no metrics", func(r *rateSweepReport) { r.Points[0].Runs[1].MetricsInnerPre = nil }, "no inner /metrics"},
		{"stats not collected in a repeat", func(r *rateSweepReport) { r.Points[0].Runs[1].MetricsInnerPost["bpf_stats_enabled"] = 0 }, "bpf_stats_enabled=1"},
		{"a program's counter absent", func(r *rateSweepReport) { delete(r.Points[0].Runs[0].MetricsInnerPost, "bpf_run_cnt_state_change") }, "bpf_run_cnt_state_change"},
		{"connect_entry never ran", func(r *rateSweepReport) {
			for i := range r.Points[0].Runs {
				r.Points[0].Runs[i].MetricsInnerPost["bpf_run_cnt_connect_entry"] = r.Points[0].Runs[i].MetricsInnerPre["bpf_run_cnt_connect_entry"]
			}
		}, "no connect_entry runs"},
		{"no events", func(r *rateSweepReport) {
			for i := range r.Points[0].Runs {
				r.Points[0].Runs[i].MetricsInnerPost["go_events_processed"] = r.Points[0].Runs[i].MetricsInnerPre["go_events_processed"]
			}
		}, "processed no events"},
		{"no cpu bracket", func(r *rateSweepReport) { r.Points[0].Runs[0].CPUBracketSeconds = 0 }, "cpu_bracket_seconds"},
		{"no event bracket", func(r *rateSweepReport) { r.Points[0].Runs[2].InnerBracketSeconds = 0 }, "inner_bracket_seconds"},
		{"cpu span outside the event bracket", func(r *rateSweepReport) { r.Points[0].Runs[1].InnerBracketSeconds = 29 }, "inside the event bracket"},
		{"stats off at the inner pre", func(r *rateSweepReport) { r.Points[0].Runs[1].MetricsInnerPre["bpf_stats_enabled"] = 0 }, "inner pre"},
		{"stats absent at the inner pre", func(r *rateSweepReport) { delete(r.Points[0].Runs[0].MetricsInnerPre, "bpf_stats_enabled") }, "inner pre"},
		{"a subscriber at the inner pre", func(r *rateSweepReport) { r.Points[0].Runs[2].MetricsInnerPre["live_subscribers"] = 1 }, "1 live subscriber"},
		{"a subscriber at the inner post", func(r *rateSweepReport) { r.Points[0].Runs[0].MetricsInnerPost["live_subscribers"] = 2 }, "2 live subscriber"},
		{"no subscriber gauge", func(r *rateSweepReport) { delete(r.Points[0].Runs[1].MetricsInnerPost, "live_subscribers") }, "no live_subscribers gauge"},
		{"a program ran with no run time", func(r *rateSweepReport) {
			run := r.Points[0].Runs[1]
			run.MetricsInnerPost["bpf_run_time_ns_state_change"] = run.MetricsInnerPre["bpf_run_time_ns_state_change"]
		}, "state_change ran 30000 times and recorded no run time"},
		{"no CPU time at all", func(r *rateSweepReport) {
			for i := range r.Points[0].Runs {
				r.Points[0].Runs[i].AgentProcessCPUPctMean = 0
			}
		}, "not a positive finite number"},
		{"agent CPU is negative", func(r *rateSweepReport) { r.Points[0].Runs[0].AgentProcessCPUPctMean = -1 }, "agent_process_cpu_pct_mean"},
	} {
		c := c
		t.Run(c.name, func(t *testing.T) {
			in := ohrCostWith(t, c.edit)
			_, why := bpfCostsFor(*in, 1000)
			if !strings.Contains(why, c.want) {
				t.Errorf("reason %q, want %q", why, c.want)
			}
		})
	}
}

func TestBPFCostRefusals(t *testing.T) {
	fo, _ := ohrFixedPair(t, nil, nil)
	for _, c := range []struct {
		name string
		edit func(*rateSweepReport)
		want string
	}{
		{"quick", func(r *rateSweepReport) { r.Quick = true }, "--quick"},
		{"another kernel", func(r *rateSweepReport) { r.Provenance.Host.KernelRelease = "6.8.0" }, "kernel release"},
		{"another preempt mode", func(r *rateSweepReport) { r.Provenance.Host.PreemptMode = "full" }, "preempt mode"},
	} {
		in := ohrCostWith(t, c.edit)
		if rs := bpfCostRefusals(*in, fo); !hasReason(rs, c.want) {
			t.Errorf("%s: refusals %v lack %q", c.name, rs, c.want)
		}
	}
	if rs := bpfCostRefusals(*ohrCostDefault(t), fo); len(rs) != 0 {
		t.Errorf("clean calibration refused: %v", rs)
	}
}

// --- the bound --------------------------------------------------------------

// skippedWorkCounts is a fixed set of undone work; ohrApplySkippedWork puts it
// on every on arm of a fixed report. The census-counted items are the ones the
// fixed-rate rule only reports, so the blocks stay valid.
type skippedWorkCounts struct {
	stateChange, stateChangeB, retransmit int64
	ringDrops                             uint64 // started_reserve_failed
	queueOverflow                         uint64
}

func ohrApplySkippedWork(r *overheadReport, w skippedWorkCounts) {
	for i := range r.Blocks {
		g := ohrOnArm(r, i)
		g.Recursion = recursionResult{Available: true, MissesStateChange: w.stateChange, MissesStateChangeB: w.stateChangeB, MissesRetransmit: w.retransmit}
		g.CensusPost = cleanCensus(statsWith(1000, map[string]uint64{statStartedReserveFail: w.ringDrops}))
		g.MetricsPost["go_queue_overflow"] = w.queueOverflow
	}
}

// The arithmetic of one block: 100 x (sum misses x c_p + L x c_e) / T_window_ns,
// with L = stale_outcome_lost + ring drops + go_queue_overflow + retransmit
// misses.
func TestSkippedWorkBlockArithmetic(t *testing.T) {
	rep := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas[:2], nil)
	g := ohrOnArm(&rep, 0)
	g.Recursion = recursionResult{Available: true, MissesConnectEntry: 3, MissesStateChange: 1000, MissesStateChangeB: 50, MissesRetransmit: 10}
	// stale_outcome_lost 5, ring drops 2 + 1 + 1 = 4, queue overflow 4.
	g.CensusPost = cleanCensus(statsWith(1000, map[string]uint64{
		statStaleOutcomeLost: 5, statStartedReserveFail: 2, statRetransmitReserveFail: 1, statOutcomeDropped: 1,
	}))
	g.MetricsPost["go_queue_overflow"] = 4
	costs, why := bpfCostsFor(*ohrCostDefault(t), 1000)
	if why != "" {
		t.Fatal(why)
	}
	blk, why := skippedWorkBlockBound(rep.Blocks[0], &costs)
	if why != "" {
		t.Fatal(why)
	}
	missNS := 3*ohrCostEntryNS + 1000*ohrCostStateNS + 50*ohrCostStateNS + 10*ohrCostRetransN
	lost := int64(5 + 4 + 4 + 10)
	want := 100 * (missNS + float64(lost)*ohrCostEventNS) / (60 * 1e9)
	if blk.LostEvents != lost || !near2(blk.BoundPct, want, 1e-12) || !near2(blk.MissCostNS, missNS, 1e-6) {
		t.Errorf("L %d (want %d), misses cost %v (want %v), bound %v (want %v)", blk.LostEvents, lost, blk.MissCostNS, missNS, blk.BoundPct, want)
	}
	if blk.LostByKind["stale_outcome_lost"] != 5 || blk.LostByKind["ring_drops"] != 4 || blk.LostByKind["go_queue_overflow"] != 4 || blk.LostByKind["retransmit_recursion_misses"] != 10 {
		t.Errorf("L by kind %v", blk.LostByKind)
	}

	// A program that missed with no priced runs cannot be bounded.
	noRetrans := costs
	noRetrans.ProgramNS = map[string]*float64{"connect_entry": costs.ProgramNS["connect_entry"], "state_change": costs.ProgramNS["state_change"], "state_change_b": costs.ProgramNS["state_change_b"]}
	if _, why := skippedWorkBlockBound(rep.Blocks[0], &noRetrans); !strings.Contains(why, "retransmit") {
		t.Errorf("an unpriced program: %q", why)
	}
	// A missing measure fails closed: the record has no go_queue_overflow.
	delete(g.MetricsPost, "go_queue_overflow")
	if _, why := skippedWorkBlockBound(rep.Blocks[0], &costs); !strings.Contains(why, itemQueueOverflow) {
		t.Errorf("a missing measure: %q", why)
	}
}

func TestSkippedWorkMeanAndOrderGroups(t *testing.T) {
	rep := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas[:4], nil)
	for i := range rep.Blocks {
		ohrOnArm(&rep, i).Recursion = recursionResult{Available: true, MissesStateChange: int64(100000 * (i + 1))}
	}
	in := ohrWrite(t, rep, nil)
	costs, _ := bpfCostsFor(*ohrCostDefault(t), 1000)
	w := skippedWorkBoundFor(in, &costs, "", nil)
	if w.Status != skippedWorkStatusComputed || len(w.Blocks) != 4 {
		t.Fatalf("status %q, %d blocks: %s", w.Status, len(w.Blocks), w.Reason)
	}
	var sum float64
	for i, b := range w.Blocks {
		want := 100 * float64(100000*(i+1)) * ohrCostStateNS / (60 * 1e9)
		if !near2(b.BoundPct, want, 1e-12) {
			t.Errorf("block %d: %v, want %v", i, b.BoundPct, want)
		}
		sum += b.BoundPct
	}
	if !near2(w.BoundPct, sum/4, 1e-12) {
		t.Errorf("mean %v, want %v", w.BoundPct, sum/4)
	}
	if w.NTestFirst+w.NTestSecond != 4 || !near2(w.SumTestFirst+w.SumTestSecond, sum, 1e-12) {
		t.Errorf("groups: %d + %d blocks, sums %v + %v", w.NTestFirst, w.NTestSecond, w.SumTestFirst, w.SumTestSecond)
	}
}

// The bound is a separate term added to every decision bound, and the rate
// shortfall adjustment is not touched by it.
func TestSkippedWorkIsAddedToEveryDecisionBound(t *testing.T) {
	build := func(w skippedWorkCounts) overheadVerdict {
		v, err := ohrVerdict(t, func(r *overheadReport) { ohrApplySkippedWork(r, w) }, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	base := build(skippedWorkCounts{})
	b := base.CPUDelta
	if b.SkippedWorkBoundPct == nil || *b.SkippedWorkBoundPct != 0 || b.SkippedWork == nil || b.SkippedWork.Status != skippedWorkStatusComputed {
		t.Fatalf("clean bound: %v %+v", b.SkippedWorkBoundPct, b.SkippedWork)
	}

	// 200,000 state_change misses x 300 ns + 1,000 retransmit misses x 400 ns, and
	// L = 1000 ring drops + 500 queue overflows + 1000 retransmit misses at
	// 5000 ns each, over a 60 s window.
	w := skippedWorkCounts{stateChange: 200000, retransmit: 1000, ringDrops: 1000, queueOverflow: 500}
	wantNS := 200000*ohrCostStateNS + 1000*ohrCostRetransN + 2500*ohrCostEventNS
	want := 100 * wantNS / (60 * 1e9)
	v := build(w)
	c := v.CPUDelta
	if v.CPUDelta.OnOff.Valid != 10 || len(c.Unpublishable) != 0 {
		t.Fatalf("valid %d, cpu reasons %v", v.CPUDelta.OnOff.Valid, c.Unpublishable)
	}
	if c.SkippedWorkBoundPct == nil || !near2(*c.SkippedWorkBoundPct, want, 1e-9) || want < 0.1 {
		t.Fatalf("skipped-work bound %v, want %v", c.SkippedWorkBoundPct, want)
	}
	// The rate adjustment is the same number with and without the bound.
	if *c.RateShortfallAdjustmentPct != *b.RateShortfallAdjustmentPct {
		t.Errorf("the rate shortfall adjustment moved: %v vs %v", *c.RateShortfallAdjustmentPct, *b.RateShortfallAdjustmentPct)
	}
	// Verdict side: adjusted = ci_high + rate adjustment + skipped work.
	if got, sum := *c.AdjustedCIHigh, *c.CIHigh+*c.RateShortfallAdjustmentPct+*c.SkippedWorkBoundPct; !near2(got, sum, 1e-12) {
		t.Errorf("adjusted_ci_high %v, ci_high + rate + skipped work = %v", got, sum)
	}
	// Crossover: the same term, period-weighted (every block here has the same
	// bound, so the weights do not matter).
	xo := c.CrossoverCI
	if xo == nil || xo.Error != "" {
		t.Fatalf("crossover %+v", xo)
	}
	if !near2(xo.SkippedWorkPct, want, 1e-9) || !near2(xo.AdjustedHigh, xo.High+xo.RateAdjustment+xo.SkippedWorkPct, 1e-12) {
		t.Errorf("crossover skipped work %v adjusted %v, high %v rate %v", xo.SkippedWorkPct, xo.AdjustedHigh, xo.High, xo.RateAdjustment)
	}
	// Sign-flip.
	sf := c.SignFlipCI
	if sf == nil || sf.Error != "" || !near2(sf.SkippedWorkPct, want, 1e-9) || !near2(sf.AdjustedHigh, sf.High+*c.RateShortfallAdjustmentPct+sf.SkippedWorkPct, 1e-12) {
		t.Errorf("sign-flip %+v", sf)
	}
	// The quoted bound is the larger of the t and crossover adjusted bounds.
	if c.QuotedAdjustedHigh == nil || !near2(*c.QuotedAdjustedHigh, math.Max(*c.AdjustedCIHigh, xo.AdjustedHigh), 1e-12) {
		t.Errorf("quoted %v, t %v crossover %v", c.QuotedAdjustedHigh, *c.AdjustedCIHigh, xo.AdjustedHigh)
	}
	// And it moved every one of them up by the bound.
	if !near2(*c.AdjustedCIHigh-*b.AdjustedCIHigh, want, 1e-9) || !near2(b.CrossoverCI.AdjustedHigh+want, xo.AdjustedHigh, 1e-9) {
		t.Errorf("shift: t %v (want %v), crossover %v", *c.AdjustedCIHigh-*b.AdjustedCIHigh, want, xo.AdjustedHigh-b.CrossoverCI.AdjustedHigh)
	}
	if !strings.Contains(v.summary(), "skipped-work bound") {
		t.Error("the summary does not show the skipped-work term")
	}
}

// A bound large enough to push the adjusted upper bound over the budget moves
// the verdict, which the raw interval alone would call within budget.
func TestSkippedWorkCanMoveTheBudgetDecision(t *testing.T) {
	clean, err := ohrVerdict(t, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if clean.CPUDelta.VerdictCode != verdictWithin {
		t.Fatalf("baseline is %s", clean.CPUDelta.VerdictCode)
	}
	// 20 million state_change misses at 300 ns each over a 60 s window is 10% of
	// one CPU: far beyond a real run, but it shows the term is in the decision.
	v, err := ohrVerdict(t, func(r *overheadReport) { ohrApplySkippedWork(r, skippedWorkCounts{stateChange: 20_000_000}) }, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	c := v.CPUDelta
	if *c.SkippedWorkBoundPct < 3 || c.VerdictCode == verdictWithin || *c.WithinBudget {
		t.Errorf("skipped work %v, code %s, within %v", *c.SkippedWorkBoundPct, c.VerdictCode, *c.WithinBudget)
	}
}

// Without a calibration the CPU result has no skipped-work term and is
// unpublishable; a calibration that cannot price the work is unpublishable too.
func TestBPFCostCalibrationMissingOrInvalidIsUnpublishable(t *testing.T) {
	s := newOhrScenario(t, false)
	s.cost = nil
	s.recordAll()
	v, err := s.verdict()
	if err != nil {
		t.Fatal(err)
	}
	if v.Publishable || v.CPUDelta.Publishable {
		t.Fatalf("publishable without a calibration: %v", v.Unpublishable)
	}
	var found bool
	for _, r := range v.CPUDelta.UnpublishableCoded {
		if r.Code == codeBPFCostCalibrationMissing && r.Class == classProtocol && r.Role == roleBPFCost {
			found = true
		}
	}
	if !found {
		t.Errorf("cpu reasons %+v", v.CPUDelta.UnpublishableCoded)
	}
	if v.CPUDelta.SkippedWork == nil || v.CPUDelta.SkippedWork.Status != skippedWorkStatusNoCalibration || v.CPUDelta.SkippedWorkBoundPct == nil {
		t.Errorf("skipped work %+v", v.CPUDelta.SkippedWork)
	}

	s = newOhrScenario(t, false)
	s.cost = ohrCostWith(t, func(r *rateSweepReport) { r.Provenance.Host.BPFStatsEnabled = "0" })
	s.recordAll()
	v, err = s.verdict()
	if err != nil {
		t.Fatal(err)
	}
	if v.Publishable || !slices.ContainsFunc(v.CPUDelta.UnpublishableCoded, func(r codedReason) bool { return r.Code == codeBPFCostCalibrationInvalid }) {
		t.Errorf("invalid calibration: publishable %v reasons %+v", v.Publishable, v.CPUDelta.UnpublishableCoded)
	}

	// The calibration is an input of the verdict, hashed.
	s = newOhrScenario(t, false)
	s.recordAll()
	v, err = s.verdict()
	if err != nil {
		t.Fatal(err)
	}
	var recorded bool
	for _, in := range v.Inputs {
		if in.Role == roleBPFCost && len(in.SHA256) == 64 {
			recorded = true
		}
	}
	if !recorded || v.CPUDelta.SkippedWork.Input == nil || v.CPUDelta.SkippedWork.Status != skippedWorkStatusComputed || !v.Publishable {
		t.Errorf("recorded %v, skipped work %+v, publishable %v %v", recorded, v.CPUDelta.SkippedWork, v.Publishable, v.Unpublishable)
	}
}

// A calibration from another boot is refused like any other input.
func TestBPFCostCalibrationFromAnotherBootIsRefused(t *testing.T) {
	s := newOhrScenario(t, false)
	s.cost = ohrCostWith(t, func(r *rateSweepReport) {
		r.Provenance.Host.BootID, r.Provenance.Host.BootIDEnd = ohrOtherBoot, ohrOtherBoot
	})
	s.recordAll()
	if _, err := s.verdict(); err == nil || !strings.Contains(err.Error(), "different boots") {
		t.Errorf("err = %v", err)
	}
}

// --- the summary re-derives the bound ----------------------------------------

func TestSummaryRederivesTheSkippedWorkTerm(t *testing.T) {
	for _, c := range []struct {
		name string
		mut  func(c *headlineResult)
		want string
	}{
		{"skipped work not in the adjusted bound", func(c *headlineResult) { c.SkippedWorkBoundPct = ptr(0.3) }, "plus skipped_work_bound_pct"},
		{"adjusted lacks a real skipped-work term", func(c *headlineResult) {
			c.SkippedWorkBoundPct = ptr(0.3)
			c.AdjustedCIHigh = ptr(*c.CIHigh + *c.RateShortfallAdjustmentPct)
		}, "plus skipped_work_bound_pct"},
		{"adjusted folds skipped work into the rate adjustment", func(c *headlineResult) {
			c.RateShortfallAdjustmentPct = ptr(*c.RateShortfallAdjustmentPct + 0.3)
			c.AdjustedCIHigh = ptr(*c.CIHigh + *c.RateShortfallAdjustmentPct)
			c.SkippedWorkBoundPct = ptr(0.3)
		}, "plus skipped_work_bound_pct"},
		{"negative skipped work", func(c *headlineResult) {
			c.SkippedWorkBoundPct = ptr(-0.2)
			c.AdjustedCIHigh = ptr(*c.CIHigh + *c.RateShortfallAdjustmentPct - 0.2)
		}, "skipped_work_bound_pct -0.2 is negative"},
		{"skipped work absent", func(c *headlineResult) { c.SkippedWorkBoundPct = nil }, "skipped_work_bound_pct"},
		{"skipped work not finite", func(c *headlineResult) { c.SkippedWorkBoundPct = ptr(math.Inf(1)) }, "not finite"},
		{"crossover adjusted lacks skipped work", func(c *headlineResult) { c.CrossoverCI.SkippedWorkPct = 0.3 }, "crossover adjusted_high"},
		{"crossover skipped work negative", func(c *headlineResult) {
			c.CrossoverCI.SkippedWorkPct = -0.1
			c.CrossoverCI.AdjustedHigh = c.CrossoverCI.High + c.CrossoverCI.RateAdjustment - 0.1
		}, "crossover skipped_work_bound_pct"},
	} {
		f := newSumFixture(t, false)
		c.mut(&f.ins[1].V.CPUDelta)
		wantRefusal(t, c.name, f.refusals(), c.want)
		if _, err := f.build(); err == nil {
			t.Errorf("%s: summarized", c.name)
		}
	}

	// A consistent nonzero bound summarizes, and the row carries it.
	f := newSumFixture(t, false)
	c := &f.ins[1].V.CPUDelta
	c.SkippedWorkBoundPct = ptr(0.25)
	c.SkippedWork = consistentSkippedWork(0.25)
	if c.SignFlipCI != nil {
		c.SignFlipCI.SkippedWorkPct = 0.25
	}
	c.AdjustedCIHigh = ptr(*c.CIHigh + *c.RateShortfallAdjustmentPct + 0.25)
	c.CrossoverCI.SkippedWorkPct = 0.25
	c.CrossoverCI.AdjustedHigh = c.CrossoverCI.High + c.CrossoverCI.RateAdjustment + 0.25
	q := math.Max(*c.AdjustedCIHigh, c.CrossoverCI.AdjustedHigh)
	c.QuotedAdjustedHigh = &q
	if rs := f.refusals(); len(rs) != 0 {
		t.Fatalf("a consistent bound was refused: %v", rs)
	}
	s, err := f.build()
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, row := range s.Setups[0].Instances {
		if row.SkippedWorkBoundPct == 0.25 {
			found = true
		}
	}
	if !found {
		t.Errorf("no instance row carries the bound: %+v", s.Setups[0].Instances)
	}
	if !strings.Contains(s.summary(), "mean skipped-work bound") {
		t.Error("the summary does not show the mean skipped-work bound")
	}
}

// A replaced instance's raw report carries no calibration; its re-derivation uses
// a zero bound, which cannot promote a result: favorable ones are not carried.
func TestNoSkippedWorkReDerivationIsZeroWithMatchingGroups(t *testing.T) {
	rate := rateAdjustment{NTestFirst: 5, NTestSecond: 5}
	w := noSkippedWork(rate)
	if w.Status != skippedWorkStatusComputed || w.BoundPct != 0 || w.NTestFirst != 5 || w.NTestSecond != 5 || w.reason() != "" {
		t.Errorf("%+v", w)
	}
}

// --- ground truth, census and closed load, through the re-gate -----------------

func TestRegateBlocksOnGroundTruthMismatchAndMissingCensus(t *testing.T) {
	for _, c := range []struct {
		name string
		mut  func(*armResult)
		code string
	}{
		{"CPU-arm ground truth mismatch", func(a *armResult) {
			a.GroundTruthCPU = &cpuArmGroundTruth{Status: gtFail, InputsMissing: []string{}, Check: &cpuBlockGroundTruth{Status: gtFail, Failures: []string{"foreign_identity_edges"}}}
		}, codeGroundTruthMismatch},
		{"CPU-arm ground truth missing inputs", func(a *armResult) {
			a.GroundTruthCPU = &cpuArmGroundTruth{Status: gtInputsMissing, InputsMissing: []string{gtMissArmOverlap}}
		}, codeAgentInputsMissing},
		{"unstable census", func(a *armResult) {
			a.Agent.CensusPost = &censusRecord{Status: censusStatusUnstable, Reason: "counters kept moving", Attempts: 5}
		}, codeAgentInputsMissing},
		{"failed dead join", func(a *armResult) { a.Agent.DeadJoin = &deadJoinResult{Status: deadJoinUnstable, Reason: "cookie 9"} }, codeAgentInputsMissing},
		{"R != 0", func(a *armResult) {
			post := map[string]uint64{}
			for k, v := range a.Agent.CensusPost.Counters {
				post[k] = v
			}
			post[statOutcomeEmitted] -= 4
			a.Agent.CensusPost = cleanCensus(post)
		}, codeAgentResidual},
		{"stale_outcome_lost at the fixed rate", func(a *armResult) {
			a.Agent.CensusPost = cleanCensus(statsWith(1000, map[string]uint64{statStaleOutcomeLost: 1}))
		}, codeAgentHarmUnlisted},
	} {
		t.Run(c.name, func(t *testing.T) {
			v, err := ohrVerdict(t, func(r *overheadReport) {
				a := ohrArmByLabel(r, 3, "on")
				c.mut(a)
			}, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			a := v.CPUDelta.OnOff
			if v.Publishable || a.Valid != 9 || a.Invalid != 1 {
				t.Errorf("publishable %v valid %d invalid %d", v.Publishable, a.Valid, a.Invalid)
			}
			if len(v.BlockFailures) != 1 || v.BlockFailures[0].Code != c.code || v.BlockFailures[0].Cause != causeAgent || v.BlockFailures[0].Block != 3 {
				t.Errorf("block failures %+v, want one %s", v.BlockFailures, c.code)
			}
		})
	}

	// An arm that already failed on the agent's side (the drain never settled)
	// has no complete inputs and is not blamed for them a second time.
	v, err := ohrVerdict(t, func(r *overheadReport) {
		a := ohrArmByLabel(r, 3, "on")
		a.Agent.CensusPost = &censusRecord{Status: censusStatusError, Error: "dial unix: connection refused"}
		a.InvalidReasons = []invalidReason{{Code: codeDrainUnstable, Arm: "on", AgentPresent: true, Cause: causeAgent, Detail: "still moving"}}
		r.Blocks[3].Status = blockInvalid
		r.tally()
	}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.BlockFailures) != 1 || v.BlockFailures[0].Code != codeDrainUnstable {
		t.Errorf("block failures %+v", v.BlockFailures)
	}
}

// At the fixed rate established_inferred, the stale_* events, state_change and
// retransmit misses, ring drops and go_queue_overflow are reported and the block
// stays valid.
func TestStateChangeAndRetransmitMissesAreReportedAtTheFixedRate(t *testing.T) {
	v, err := ohrVerdict(t, func(r *overheadReport) {
		g := ohrOnArm(r, 3)
		g.Recursion = recursionResult{Available: true, MissesStateChange: 2818, MissesStateChangeB: 3, MissesRetransmit: 7}
		g.CensusPost = cleanCensus(statsWith(1000, map[string]uint64{
			statEstablishedInferred: 5, statStaleReplaced: 4, statStaleReplacedSame: 1, statStaleMismatchFexit: 2,
			statStaleMismatchState: 2, statStaleMismatchRetrans: 1, statStartedReserveFail: 2, statOutcomeDropped: 1,
		}))
		g.MetricsPost["go_queue_overflow"] = 3
	}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if v.CPUDelta.OnOff.Valid != 10 || len(v.BlockFailures) != 0 {
		t.Fatalf("valid %d failures %+v", v.CPUDelta.OnOff.Valid, v.BlockFailures)
	}
	var row *agentHarmRow
	for i := range v.AgentHarm {
		if v.AgentHarm[i].Role == roleFixedOnOff && v.AgentHarm[i].Where == "block 3 arm on" {
			row = &v.AgentHarm[i]
		}
	}
	if row == nil || row.Kind != kindFixedBlock || row.Connections == nil || *row.Connections != 1000 {
		t.Fatalf("harm row %+v", row)
	}
	reported := map[string]int64{}
	for _, m := range row.Reported {
		reported[m.Item] = m.N
	}
	for item, want := range map[string]int64{
		statEstablishedInferred: 5, statStaleReplaced: 4, itemRingDrops: 3, itemQueueOverflow: 3,
		"recursion_misses_state_change": 2818, "recursion_misses_retransmit": 7,
	} {
		if reported[item] != want {
			t.Errorf("reported %s = %d, want %d (%v)", item, reported[item], want, reported)
		}
	}
	if *v.CPUDelta.SkippedWorkBoundPct <= 0 {
		t.Errorf("skipped-work bound %v", *v.CPUDelta.SkippedWorkBoundPct)
	}
}

// Closed load: counted harm is published, with per-connection rates, and does
// not block; go_queue_overflow and retransmit misses do.
func TestClosedLoadCountedHarmIsReportedAndDoesNotBlock(t *testing.T) {
	// The arm made 1000 connects and the agent's windows are short of them by
	// what the counted harm below can explain: 2 attempts (started_reserve_failed)
	// and 9 outcomes of the 11 the closed budget holds (outcome_dropped 2,
	// stale_outcome_lost 3, insert_fail_e2big 4, dead_unclaimed 2).
	shortArm := func(established uint64) *cpuArmGroundTruth {
		g := cleanGTCPU()
		g.Check.ConnectCalls, g.Check.Successes = 1000, 1000
		g.Check.GeneratorAttempts, g.Check.GeneratorEstablished = 998, established
		return g
	}
	closedWith := func(gt *cpuArmGroundTruth, mut func(*onArmResult)) regateResult {
		rep := ohrReport(overheadOnOff, "closed:64", ohrOnDeltas, make([]float64, 10))
		ohrArmByLabel(&rep, 3, "on").GroundTruthCPU = gt
		mut(ohrOnArm(&rep, 3))
		return regateInput(ohrWrite(t, rep, nil), roleClosedOnOff)
	}
	closed := func(mut func(*onArmResult)) regateResult { return closedWith(shortArm(991), mut) }
	harm := map[string]uint64{
		statInsertFailE2big: 4, statStaleOutcomeLost: 3, statEstablishedInferred: 6,
		statStartedReserveFail: 2, statRetransmitReserveFail: 1, statOutcomeDropped: 2,
	}
	res := closed(func(g *onArmResult) {
		g.CensusPost = cleanCensus(statsWith(1000, harm))
		g.DeadJoin.Dead, g.DeadJoin.DeadUnclaimed = 2, 2
	})
	if b := res.Input.Rep.Blocks[3]; b.Status != blockValid || len(res.Failures) != 0 {
		t.Fatalf("counted harm blocked the closed block: %q %+v", b.Status, res.Failures)
	}
	rows := agentHarmFor([]roleInput{{roleClosedOnOff, res.Input}}, nil)
	var row *agentHarmRow
	for i := range rows {
		if rows[i].Where == "block 3 arm on" {
			row = &rows[i]
		}
	}
	if row == nil || row.Kind != kindClosedBlock || len(row.BlockingCodes) != 0 {
		t.Fatalf("row %+v", row)
	}
	got := map[string]int64{}
	for _, m := range row.Counted {
		got[m.Item] = m.N
	}
	for item, want := range map[string]int64{
		statInsertFailE2big: 4, statStaleOutcomeLost: 3, statEstablishedInferred: 6, itemRingDrops: 5, itemDeadUnclaimed: 2,
	} {
		if got[item] != want {
			t.Errorf("counted %s = %d, want %d", item, got[item], want)
		}
	}
	if r := row.PerConnection[statStaleOutcomeLost]; !near2(r, 3.0/1000, 1e-12) {
		t.Errorf("per-connection stale_outcome_lost %v", r)
	}
	// Every block and arm has a row, so the table is complete.
	if len(rows) != 10 {
		t.Errorf("%d rows, want one per on arm", len(rows))
	}

	// go_queue_overflow blocks a closed block; so do retransmit misses.
	for _, c := range []struct {
		name string
		mut  func(*onArmResult)
	}{
		{"go_queue_overflow", func(g *onArmResult) {
			g.CensusPost = cleanCensus(statsWith(1000, harm))
			g.MetricsPost["go_queue_overflow"] = 1
		}},
		{"retransmit misses", func(g *onArmResult) {
			g.CensusPost = cleanCensus(statsWith(1000, harm))
			g.Recursion = recursionResult{Available: true, MissesRetransmit: 1}
		}},
	} {
		res := closed(c.mut)
		if b := res.Input.Rep.Blocks[3]; b.Status != blockInvalid || len(res.Failures) != 1 || res.Failures[0].Code != codeAgentHarmUnlisted {
			t.Errorf("%s: status %q failures %+v", c.name, b.Status, res.Failures)
		}
	}

	// One outcome more than the closed budget covers blocks the block.
	res = closedWith(shortArm(988), func(g *onArmResult) {
		g.CensusPost = cleanCensus(statsWith(1000, harm))
		g.DeadJoin.Dead, g.DeadJoin.DeadUnclaimed = 2, 2
	})
	if b := res.Input.Rep.Blocks[3]; b.Status != blockInvalid || len(res.Failures) != 1 || res.Failures[0].Code != codeGroundTruthMismatch {
		t.Errorf("a shortfall past the budget: status %q failures %+v", b.Status, res.Failures)
	}

	// A closed block with R != 0 or a ground-truth mismatch blocks too.
	if res := closedWith(cleanGTCPU(), func(g *onArmResult) {
		post := map[string]uint64{}
		for k, v := range g.CensusPost.Counters {
			post[k] = v
		}
		post[statOutcomeEmitted] -= 2
		g.CensusPost = cleanCensus(post)
	}); len(res.Failures) != 1 || res.Failures[0].Code != codeAgentResidual {
		t.Errorf("closed R != 0: %+v", res.Failures)
	}
}

// An excluded block is judged under the saturation rule: counted harm stands,
// R != 0 still blocks.
func TestExcludedBlockIsJudgedUnderTheSaturationRule(t *testing.T) {
	rep := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
	g := ohrOnArm(&rep, 3)
	g.CensusPost = cleanCensus(statsWith(1000, map[string]uint64{statStaleOutcomeLost: 3}))
	ohrArmByLabel(&rep, 3, "on").InvalidReasons = []invalidReason{{Code: codeNotSaturated, Arm: "on", AgentPresent: true, Cause: causeEnvironment, Detail: "idle"}}
	rep.Blocks[3].Status = blockExcludedEnvironment
	rep.tally()
	res := regateInput(ohrWrite(t, rep, nil), roleFixedOnOff)
	if b := res.Input.Rep.Blocks[3]; b.Status != blockExcludedEnvironment || len(res.Failures) != 0 {
		t.Errorf("an excluded block with counted harm: %q %+v", b.Status, res.Failures)
	}

	g.CensusPost = cleanCensus(statsWith(1000, map[string]uint64{statStaleOutcomeLost: 3}))
	post := map[string]uint64{}
	for k, v := range g.CensusPost.Counters {
		post[k] = v
	}
	post[statOutcomeEmitted] -= 2
	g.CensusPost = cleanCensus(post)
	res = regateInput(ohrWrite(t, rep, nil), roleFixedOnOff)
	if b := res.Input.Rep.Blocks[3]; b.Status != blockInvalid || len(res.Failures) != 1 || res.Failures[0].Code != codeAgentResidual {
		t.Errorf("an excluded block with R != 0: %q %+v", b.Status, res.Failures)
	}
}

// An agent-free arm that carries an agent record is impossible.
func TestAgentFreeArmWithARecordIsImpossible(t *testing.T) {
	rep := ohrReport(overheadAA, "fixed:1000", ohrAADeltas, nil)
	a := ohrArmByLabel(&rep, 0, "a")
	a.Agent = &onArmResult{}
	res := regateInput(ohrWrite(t, rep, nil), roleFixedAA)
	var found bool
	for _, f := range res.Failures {
		if f.Code == codeAgentImpossible {
			found = true
		}
	}
	if !found {
		t.Errorf("failures %+v", res.Failures)
	}
}

// The loss section re-derives the agent rules from each repeat's raw record: a
// repeat whose recorded flag says all is well still blocks on its own counters.
func TestLossSectionRederivesTheAgentRules(t *testing.T) {
	v := ohrLossVerdict(t, func(r *rateSweepReport) {
		pt := ohrLossPoint(r)
		pt.Runs[1].CensusPost = cleanCensus(statsWith(30000, map[string]uint64{statStaleOutcomeLost: 2}))
	})
	var found bool
	for _, r := range v.Loss.UnpublishableCoded {
		if r.Code == codeAgentHarmUnlisted && strings.Contains(r.Detail, "repeat 1") && strings.Contains(r.Detail, statStaleOutcomeLost) {
			found = true
		}
	}
	if !found || v.Loss.Publishable {
		t.Errorf("reasons %+v", v.Loss.UnpublishableCoded)
	}
	if got := v.Loss.Repeats[1].AgentGateCodes; !slices.Equal(got, []string{codeAgentHarmUnlisted}) {
		t.Errorf("repeat 1 codes %v", got)
	}
	if len(v.Loss.Repeats[0].AgentGateCodes) != 0 {
		t.Errorf("repeat 0 codes %v", v.Loss.Repeats[0].AgentGateCodes)
	}

	// A loss run whose census was not taken (no --daemon-socket) is unpublishable.
	v = ohrLossVerdict(t, func(r *rateSweepReport) {
		pt := ohrLossPoint(r)
		for i := range pt.Runs {
			pt.Runs[i].accountingEvidence = accountingEvidence{
				CensusPre:  &censusRecord{Status: censusStatusNotTaken, Reason: "no daemon socket path is known"},
				CensusPost: &censusRecord{Status: censusStatusNotTaken, Reason: "no daemon socket path is known"},
				DeadJoin:   &deadJoinResult{Status: deadJoinNotTaken},
			}
		}
	})
	if v.Loss.Publishable || !slices.ContainsFunc(v.Loss.UnpublishableCoded, func(r codedReason) bool { return r.Code == codeAgentInputsMissing }) {
		t.Errorf("census not taken: %+v", v.Loss.UnpublishableCoded)
	}
}
