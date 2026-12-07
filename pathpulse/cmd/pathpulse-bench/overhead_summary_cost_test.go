package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// A replaced instance's CPU result is priced with the calibration its own ledger
// holds. When that bound cannot be computed the result is carried without it and
// labelled, or as a blocker when it is favorable.

func regatedOnOff(t *testing.T, mut func(*overheadReport)) regateResult {
	t.Helper()
	fo, _ := ohrFixedPair(t, mut, nil)
	return regateInput(fo, roleFixedOnOff)
}

func TestCarryOnOffReportPricesTheSkippedWork(t *testing.T) {
	work := func(r *overheadReport) { ohrApplySkippedWork(r, skippedWorkCounts{stateChange: 20_000_000}) }
	favorable := regatedOnOff(t, nil)
	if favorable.Input.Rep.Load != "fixed:1000" {
		t.Fatal("fixture load")
	}

	// A favorable result with a computed bound is ignored, as before.
	cpu, note, problems := carryOnOffReport("i-1", favorable, 3, ohrCostDefault(t))
	if cpu != nil || len(problems) != 0 || !strings.Contains(note, "ignored") {
		t.Errorf("computed bound: carried %+v note %q problems %v", cpu, note, problems)
	}

	// With no calibration, or one that cannot price, a favorable result is a
	// blocker and says its bound is missing.
	for _, c := range []struct {
		name string
		cost *bpfCostInput
	}{
		{"no calibration", nil},
		{"bpf stats off", ohrCostWith(t, func(r *rateSweepReport) { r.Provenance.Host.BPFStatsEnabled = "0" })},
		{"a subscriber", ohrCostWith(t, func(r *rateSweepReport) { r.Points[0].Runs[1].MetricsInnerPre["live_subscribers"] = 3 })},
		{"another rate", ohrCostWith(t, func(r *rateSweepReport) { r.Points[0].TargetRatePerSec = 500 })},
		{"another daemon configuration", ohrCostWith(t, func(r *rateSweepReport) {
			r.Provenance.DaemonConfig.Flags = append(r.Provenance.DaemonConfig.Flags, "--window", "5s")
		})},
	} {
		cpu, note, problems := carryOnOffReport("i-1", favorable, 3, c.cost)
		if len(problems) != 0 || cpu == nil || !cpu.BlockerOnly || cpu.SkippedWorkBound != skippedWorkExcluded || !strings.Contains(note, "could not be computed") {
			t.Errorf("%s: carried %+v note %q problems %v", c.name, cpu, note, problems)
		}
	}

	// A non-favorable result is carried either way; without the bound it is
	// labelled, and its upper bounds are the bound-free ones.
	exceeds := regatedOnOff(t, func(r *overheadReport) {
		for i := range r.Blocks {
			ohrArmByLabel(r, i, "on").System.BusyPct += 4
		}
	})
	with, _, _ := carryOnOffReport("i-1", exceeds, 3, ohrCostDefault(t))
	without, wnote, _ := carryOnOffReport("i-1", exceeds, 3, nil)
	if with == nil || without == nil {
		t.Fatalf("the exceeding result was dropped: %+v %+v", with, without)
	}
	if with.VerdictCode != verdictExceeds || with.BlockerOnly || with.SkippedWorkBound != "" || without.BlockerOnly || without.SkippedWorkBound != skippedWorkExcluded {
		t.Errorf("labels: with %+v, without %+v", with, without)
	}
	if !strings.Contains(wnote, "without the skipped-work bound") {
		t.Errorf("note %q", wnote)
	}
	if with.AdjustedCIHigh != without.AdjustedCIHigh {
		t.Errorf("a calibration with no undone work moved the bound: %v vs %v", with.AdjustedCIHigh, without.AdjustedCIHigh)
	}

	// With undone work the computed bound is in the carried result, and the
	// bound-free one is lower by exactly it.
	busy := func(r *overheadReport) {
		for i := range r.Blocks {
			ohrArmByLabel(r, i, "on").System.BusyPct += 4
		}
		work(r)
	}
	worked := regatedOnOff(t, busy)
	with, _, _ = carryOnOffReport("i-1", worked, 3, ohrCostDefault(t))
	without, _, _ = carryOnOffReport("i-1", worked, 3, nil)
	if with == nil || without == nil || !(with.AdjustedCIHigh > without.AdjustedCIHigh+1) {
		t.Fatalf("bound not carried: %+v vs %+v", with, without)
	}
	want := ledgerSkippedWorkFor(worked.Input, ohrCostDefault(t)).BoundPct
	if got := with.AdjustedCIHigh - without.AdjustedCIHigh; !near2(got, want, 1e-9) || want < 1 {
		t.Errorf("bound in the carried result %v, want %v", got, want)
	}

	// A valid block with no recursion counters leaves the bound uncomputed: the
	// same labels.
	blind := regatedOnOff(t, nil)
	for _, b := range blind.Input.Rep.Blocks {
		for _, a := range b.Arms {
			if a.Agent != nil {
				a.Agent.Recursion.Available = false
			}
		}
	}
	if w := ledgerSkippedWorkFor(blind.Input, ohrCostDefault(t)); w.Status != skippedWorkStatusNoInputs {
		t.Fatalf("fixture bound %+v", w)
	}
	if cpu, _, _ := carryOnOffReport("i-1", blind, 3, ohrCostDefault(t)); cpu == nil || !cpu.BlockerOnly || cpu.SkippedWorkBound != skippedWorkExcluded {
		t.Errorf("a block the bound cannot read: %+v", cpu)
	}

	// A result-dependent cross-check on a computed bound still blocks, with no
	// label: the bound is in it.
	breach := regatedOnOff(t, func(r *overheadReport) {
		*r = ohrReport(overheadOnOff, "fixed:1000", onOffCrossoverDeltas(t, 3, true), nil)
	})
	cpu, note, _ = carryOnOffReport("i-1", breach, 3, ohrCostDefault(t))
	if cpu == nil || !cpu.BlockerOnly || cpu.SkippedWorkBound != "" || !strings.Contains(note, "result-dependent") {
		t.Errorf("a cross-check on a computed bound: %+v note %q", cpu, note)
	}
}

func TestLedgerSkippedWorkForUsesTheCalibrationOnlyWhenItMatches(t *testing.T) {
	fixed := regatedOnOff(t, nil).Input
	if w := ledgerSkippedWorkFor(fixed, nil); w.Status != skippedWorkStatusNoCalibration {
		t.Errorf("no calibration: %+v", w)
	}
	w := ledgerSkippedWorkFor(fixed, ohrCostDefault(t))
	if w.Status != skippedWorkStatusComputed || w.Input == nil || w.Input.Role != roleBPFCost {
		t.Errorf("matching calibration: %+v", w)
	}
	w = ledgerSkippedWorkFor(fixed, ohrCostWith(t, func(r *rateSweepReport) { r.Provenance.Host.KernelRelease = "6.8.0" }))
	if w.Status != skippedWorkStatusBadCalibration || !strings.Contains(w.Reason, "kernel release") || w.Input == nil {
		t.Errorf("another kernel: %+v", w)
	}
	w = ledgerSkippedWorkFor(fixed, ohrCostWith(t, func(r *rateSweepReport) { r.Provenance.Host.BPFStatsEnabled = "0" }))
	if w.Status != skippedWorkStatusBadCalibration || !strings.Contains(w.Reason, "bpf_stats_enabled") {
		t.Errorf("stats off: %+v", w)
	}
	noRate := fixed
	noRate.Rep.Load = "closed:4"
	if w := ledgerSkippedWorkFor(noRate, ohrCostDefault(t)); w.Status != skippedWorkStatusBadCalibration {
		t.Errorf("a load with no rate: %+v", w)
	}
}

// A verdict given as evidence: a favorable result with a missing or invalid
// calibration is a blocker, and a non-favorable one is labelled.
func TestVerdictEvidenceLabelsAnUncomputedBound(t *testing.T) {
	build := func(onBusy float64, cost func(*ohrScenario)) overheadVerdict {
		s := newOhrScenario(t, false)
		s.fo, s.fa = ohrFixedPair(t, func(r *overheadReport) {
			for i := range r.Blocks {
				ohrArmByLabel(r, i, "on").System.BusyPct += onBusy
			}
		}, nil)
		cost(s)
		s.recordAll()
		v, err := s.verdict()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	none := func(s *ohrScenario) { s.cost = nil }
	invalid := func(s *ohrScenario) {
		s.cost = ohrCostWith(t, func(r *rateSweepReport) { r.Provenance.Host.BPFStatsEnabled = "0" })
	}
	good := func(*ohrScenario) {}
	ctx := replacementContext{Budget: 3}

	for name, mk := range map[string]func(*ohrScenario){"missing": none, "invalid": invalid} {
		v := build(0, mk)
		if v.CPUDelta.VerdictCode != verdictWithin && v.CPUDelta.VerdictCode != verdictNoDiff {
			t.Fatalf("%s: fixture verdict %s", name, v.CPUDelta.VerdictCode)
		}
		b := favorableBlocker("i-1", v, 3)
		if b == nil || !b.BlockerOnly || b.SkippedWorkBound != skippedWorkExcluded {
			t.Errorf("%s: favorable blocker %+v", name, b)
		}
		if ce := carryVerdict("i-1", v, ctx); ce.CPU != nil {
			t.Errorf("%s: a favorable result was carried as a count: %+v", name, ce.CPU)
		}

		bad := build(4, mk)
		ce := carryVerdict("i-1", bad, ctx)
		if ce.CPU == nil || ce.CPU.SkippedWorkBound != skippedWorkExcluded || ce.CPU.BlockerOnly {
			t.Errorf("%s: non-favorable carry %+v", name, ce.CPU)
		}
	}

	v := build(0, good)
	if b := favorableBlocker("i-1", v, 3); b != nil {
		t.Errorf("a priced favorable result is a blocker: %+v", b)
	}
	if ce := carryVerdict("i-1", build(4, good), ctx); ce.CPU == nil || ce.CPU.SkippedWorkBound != "" {
		t.Errorf("a priced result carried as %+v", ce.CPU)
	}
	if !resultDependentCode(codeBPFCostCalibrationMissing) || !resultDependentCode(codeBPFCostCalibrationInvalid) || !resultDependentCode(reasonSignFlip) || resultDependentCode(codeLossUnexplained) {
		t.Error("resultDependentCode")
	}
}

func TestSetupHeadlineLabelsAnExcludedBound(t *testing.T) {
	rows := []instanceRow{{InstanceID: "i-1", AdjustedCIHigh: 1, QuotedAdjustedHigh: 1}}
	h := intersectionUnion(rows, []float64{0}, nil, 3)
	if h.MaxSkippedWorkBound != skippedWorkIncluded || h.VerdictCode != verdictWithin {
		t.Errorf("rows only: %+v", h)
	}
	if h := intersectionUnion(nil, nil, nil, 3); h.MaxSkippedWorkBound != skippedWorkIncluded {
		t.Errorf("empty: %+v", h)
	}
	carried := []carriedCPU{{InstanceID: "i-2", VerdictCode: verdictInconclusive, AdjustedCIHigh: 4, QuotedAdjustedHigh: 4, CILow: 1, SkippedWorkBound: skippedWorkExcluded}}
	h = intersectionUnion(rows, []float64{0}, carried, 3)
	if h.MaxAdjustedCIHigh != 4 || h.MaxFromInstance != "i-2" || h.MaxSkippedWorkBound != skippedWorkExcluded || !strings.Contains(h.Verdict, "exclude the skipped-work bound") {
		t.Errorf("carried without the bound: %+v", h)
	}
	// The label follows the maximum: a larger included bound takes it back.
	rows[0].AdjustedCIHigh, rows[0].QuotedAdjustedHigh = 5, 5
	if h := intersectionUnion(rows, []float64{0}, carried, 3); h.MaxFromInstance != "i-1" || h.MaxSkippedWorkBound != skippedWorkIncluded {
		t.Errorf("a larger included bound: %+v", h)
	}
	raw, err := json.Marshal(carried[0])
	if err != nil || !strings.Contains(string(raw), `"skipped_work_bound":"excluded"`) {
		t.Errorf("carried json %s (%v)", raw, err)
	}
}

// A replaced instance whose ledger holds a complete calibration has the bound
// computed from it; the verdict, which hash-binds it, agrees.
func TestLedgerEvidenceUsesTheLedgersCalibration(t *testing.T) {
	x, v, idx := ledgerVerdictFixtureWith(t, exceedsDeltas, ohrAADeltas, lossComplete)
	if v.CPUDelta.SkippedWork == nil || v.CPUDelta.SkippedWork.Status != skippedWorkStatusComputed {
		t.Fatalf("fixture verdict bound %+v", v.CPUDelta.SkippedWork)
	}
	supplyLostEvidence(x, idx, v)
	if rs := x.f.refusals(); len(rs) != 0 {
		t.Fatalf("refused: %q", rs)
	}
	s, err := x.f.build()
	if err != nil {
		t.Fatal(err)
	}
	c := s.Replaced[0].Carried
	if c == nil || c.CPU == nil || c.CPU.SkippedWorkBound != "" || c.CPU.BlockerOnly {
		t.Fatalf("carried %+v", c)
	}
	if want := *v.CPUDelta.AdjustedCIHigh; !near2(c.CPU.AdjustedCIHigh, want, 1e-9) {
		t.Errorf("carried adjusted bound %v, the verdict's %v", c.CPU.AdjustedCIHigh, want)
	}
	if cr := s.Replaced[0].ClaimRuns; cr == nil || !slices.Contains(cr.CompletedRoles, roleBPFCost) {
		t.Errorf("claim runs %+v", cr)
	}

	// A verdict over another calibration is refused, as the ledger's hash binds it.
	other := v
	other.Inputs = append([]inputRecord{}, v.Inputs...)
	for i := range other.Inputs {
		if other.Inputs[i].Role == roleBPFCost {
			other.Inputs[i].SHA256 = strings.Repeat("c", 64)
		}
	}
	x, _, idx = ledgerVerdictFixtureWith(t, exceedsDeltas, ohrAADeltas, lossComplete)
	supplyLostEvidence(x, idx, other)
	wantRefusal(t, "verdict over another calibration", x.f.refusals(), "input bpf-cost-calibration has sha256")
}

func TestClaimRunsProblemsHoldTheCostRole(t *testing.T) {
	// A second run with progress is a rerun.
	x := newIncFix(t, false)
	x.completeOverhead(overheadOnOff, "fixed:1000", nil)
	x.completeOverhead(overheadAA, "fixed:1000", nil)
	x.completeCost(nil)
	x.partialCost(nil)
	if ps := claimRunsProblems("w", *x.book.load(), false); !hasReason(ps, "2 progress-bearing runs of the bpf-cost-calibration role") {
		t.Errorf("rerun: %v", ps)
	}

	// A run with no end line may hide one.
	x = newIncFix(t, false)
	x.completeOverhead(overheadOnOff, "fixed:1000", nil)
	x.completeOverhead(overheadAA, "fixed:1000", nil)
	x.completeCost(nil)
	x.noEnd(x.costStartLine())
	if ps := claimRunsProblems("w", *x.book.load(), false); !hasReason(ps, "bpf-cost-calibration role") {
		t.Errorf("no end line: %v", ps)
	}

	// The order rule applies to the summary's reading of the ledger too.
	x = newIncFix(t, false)
	x.completeOverhead(overheadOnOff, "fixed:1000", nil)
	x.completeCost(nil)
	x.completeOverhead(overheadAA, "fixed:1000", nil)
	ps := claimRunsProblems("w", *x.book.load(), false)
	if !hasReason(ps, "no complete fixed-aa run before it") || !hasReason(ps, "fixed-aa run") {
		t.Errorf("order: %v", ps)
	}

	x = newIncFix(t, false)
	x.completeOverhead(overheadOnOff, "fixed:1000", nil)
	x.completeOverhead(overheadAA, "fixed:1000", nil)
	x.completeCost(nil)
	if ps := claimRunsProblems("w", *x.book.load(), false); len(ps) != 0 {
		t.Errorf("in order: %v", ps)
	}
}

// An interrupted cost calibration is a replaceable incomplete claim run on the
// same terms as an interrupted loss run, without the loss run's own checks.
func TestPartialCostCalibrationIsReplaceableOnTheSameTerms(t *testing.T) {
	supply := func(x *incFix) {
		idx := x.entry()
		led := x.book.load()
		v := x.f.evidenceVerdictFor(0, func(v *overheadVerdict) {
			v.Host.LedgerID = led.Header.LedgerID
			v.Inputs = nil
			for _, r := range led.Runs {
				if role := claimRoleOf(r.Start, false); r.End != nil && r.End.Status == endComplete && (role == roleFixedOnOff || role == roleFixedAA) {
					v.Inputs = append(v.Inputs, inputRecord{Role: role, SHA256: r.End.SHA256})
				}
			}
			setVerdictCPU(v, 4, 3.5, 4.5, 4.5)
			v.CPUDelta.VerdictCode = verdictExceeds
		})
		x.f.entries[idx].Evidence = append(x.f.entries[idx].Evidence, x.f.writeEvidence(evidenceVerdict, "ev-verdict.json", mustJSON(t, v)))
	}
	base := func(mut func(*rateSweepReport)) *incFix {
		x := newIncFix(t, false)
		x.completeOverhead(overheadOnOff, "fixed:1000", nil)
		x.completeOverhead(overheadAA, "fixed:1000", nil)
		x.partialCost(mut)
		supply(x)
		return x
	}

	x := base(nil)
	if rs := x.f.refusals(); len(rs) != 0 {
		t.Fatalf("refused: %q", rs)
	}
	s, err := x.f.build()
	if err != nil {
		t.Fatal(err)
	}
	cr := s.Replaced[0].ClaimRuns
	if cr == nil || len(cr.IncompleteRuns) != 1 {
		t.Fatalf("claim runs %+v", cr)
	}
	if ir := cr.IncompleteRuns[0]; ir.Role != roleBPFCost || ir.FailCode != failInterrupted || ir.InFlight != "none" || ir.Absent != "ok" {
		t.Errorf("incomplete run %+v", ir)
	}

	for _, c := range []struct {
		name string
		mut  func(*rateSweepReport)
		want string
	}{
		{"mid-repeat", func(r *rateSweepReport) { yes := true; r.FailRepeatInFlight = &yes }, "mid-repeat is not replaceable"},
		{"daemon health failed", func(r *rateSweepReport) { r.FailDaemonHealth = &daemonHealth{Error: "refused"} }, "daemon health read after the stop failed"},
		{"another fail code", func(r *rateSweepReport) { r.FailCode = failPrecheckFailed }, "only interrupted can be set aside"},
		{"another kernel", func(r *rateSweepReport) { r.Provenance.Host.KernelRelease = "9.9.9" }, "ran kernel"},
	} {
		wantRefusal(t, c.name, base(c.mut).f.refusals(), c.want)
	}

	// The loss run's tolerance and repeat rules are not the calibration's: a
	// cost report has no tolerance and its repeat count is not a loss finding.
	x = base(func(r *rateSweepReport) { r.Points = nil })
	if rs := x.f.refusals(); len(rs) != 0 {
		t.Errorf("cost partial held to loss rules: %q", rs)
	}
}
