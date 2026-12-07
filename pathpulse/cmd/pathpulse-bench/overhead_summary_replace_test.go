package main

import (
	"math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// completeOverheadDeltas ledgers a complete overhead run whose blocks have the
// given busy deltas.
func (x *incFix) completeOverheadDeltas(mode, load string, deltas []float64) {
	x.t.Helper()
	rep := ohrReport(mode, load, deltas, nil)
	x.onSetup(&rep.Provenance.Host)
	run := x.book.begin(ohrStartFor(rep))
	ohrPatchRef(&rep.LedgerRef, run)
	ohrFillParity(&rep)
	path := x.writeReport(mustJSON(x.t, rep))
	if err := run.finish(endComplete, path, ledgerCounts{Blocks: intPtr(len(rep.Blocks))}, nil); err != nil {
		x.t.Fatal(err)
	}
}

var exceedsDeltas = []float64{4.0, 4.1, 3.9, 4.05, 3.95, 4.0, 4.1, 3.9, 4.0, 4.05}

// A complete on-off result that exceeds the budget counts even when the A/A
// after it lost its end line and no verdict exists.
func TestReplacementCarriesOnOffResultWithoutAA(t *testing.T) {
	x := newIncFix(t, false)
	x.completeOverheadDeltas(overheadOnOff, "fixed:1000", exceedsDeltas)
	x.noEnd(x.aaStart())
	rec := x.accepted()
	c := rec.Carried
	if c == nil || c.CPU == nil || c.CPU.VerdictCode != verdictExceeds || c.CPU.CILow <= 3 {
		t.Fatalf("carried = %+v", c)
	}
	s, err := x.f.build()
	if err != nil {
		t.Fatal(err)
	}
	if h := s.Setups[0].Headline; h.VerdictCode != verdictExceeds {
		t.Errorf("setup headline %+v, want exceeds", h)
	}
}

func TestReplacementRefusesAReroll(t *testing.T) {
	x := newIncFix(t, false)
	x.completeOverheadDeltas(overheadOnOff, "fixed:1000", exceedsDeltas)
	x.completeOverheadDeltas(overheadOnOff, "fixed:1000", ohrOnDeltas)
	x.noEnd(x.aaStart())
	x.refused("two on-off runs", "progress-bearing runs of the "+roleFixedOnOff+" role")

	// A run with no end line may hide a result, so it counts too.
	x = newIncFix(t, false)
	x.completeOverheadDeltas(overheadOnOff, "fixed:1000", exceedsDeltas)
	x.noEnd(x.onOffStart())
	x.refused("on-off and an unended on-off", "progress-bearing runs of the "+roleFixedOnOff+" role")
}

func TestReplacementVerdictMustMatchLedger(t *testing.T) {
	good := map[string]string{roleFixedOnOff: strings.Repeat("a", 64), roleFixedAA: strings.Repeat("b", 64)}
	v := overheadVerdict{Inputs: []inputRecord{
		{Role: roleFixedOnOff, SHA256: good[roleFixedOnOff]},
		{Role: roleFixedAA, SHA256: good[roleFixedAA]},
	}}
	if ps := verdictLedgerProblems("w", "v.json", v, good, false); len(ps) != 0 {
		t.Errorf("matching verdict refused: %q", ps)
	}
	rerun := v
	rerun.Inputs = []inputRecord{{Role: roleFixedOnOff, SHA256: strings.Repeat("c", 64)}, v.Inputs[1]}
	wantRefusal(t, "verdict over a rerun", verdictLedgerProblems("w", "v.json", rerun, good, false), "is over another run")
	missing := v
	missing.Inputs = v.Inputs[:1]
	wantRefusal(t, "verdict without the A/A", verdictLedgerProblems("w", "v.json", missing, good, false), "has no "+roleFixedAA+" input")

	// A loss-run input when the ledger has no complete loss run is another run's.
	loss := v
	loss.Inputs = append(slices.Clone(v.Inputs), inputRecord{Role: roleLossRun, SHA256: strings.Repeat("d", 64)})
	wantRefusal(t, "verdict with a loss run the ledger lacks", verdictLedgerProblems("w", "v.json", loss, good, false), "is over another run")

	// A closed-load input when the setup has no closed reports is refused, accurately.
	closed := v
	closed.Inputs = append(slices.Clone(v.Inputs), inputRecord{Role: roleClosedOnOff, SHA256: strings.Repeat("e", 64)})
	wantRefusal(t, "closed input without closed reports", verdictLedgerProblems("w", "v.json", closed, good, false), "have no closed reports")
}

// A verdict file whose path imitates the loss_run_missing reason text cannot
// exempt the anomaly in it: the exemption is by code, not by text.
func TestLedgerVerdictPathCannotExemptAnomaly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file names with quotes")
	}
	x, v, idx := ledgerVerdictFixtureWith(t, exceedsDeltas, ohrAADeltas, lossPartialRun)
	addReason(&v, roleFixedOnOff, reasonAnomalyNegativeCPU+": resolved negative delta", false)
	x.f.entries[idx].Evidence = append(x.f.entries[idx].Evidence,
		x.f.writeEvidence(evidenceVerdict, `ev reason "loss_run_missing".json`, mustJSON(x.t, v)),
		x.f.writeEvidence(evidenceAWSRecord, "aws.json", mustJSON(x.t, goodAWS())))
	wantRefusal(t, "anomaly with a crafted path", x.f.refusals(), "class anomaly")
}

// A favorable verdict that carries a result-dependent reason cannot be dropped:
// it blocks "within" for the setup without counting a bound against the claim.
func TestFavorableVerdictWithFCodeBlocksWithin(t *testing.T) {
	f := newSumFixture(t, false)
	v := f.ins[0].V
	setVerdictCPU(&v, 0.5, 0.1, 0.9, 0.9)
	if b := favorableBlocker("i-1", v, 3); b != nil {
		t.Fatalf("a verdict with no F code is a blocker: %+v", b)
	}
	addReason(&v, roleFixedAA, reasonAAHalfWidth+": half-width too wide", true)
	b := favorableBlocker("i-1", v, 3)
	if b == nil || !b.BlockerOnly {
		t.Fatalf("blocker = %+v", b)
	}
	rows := []instanceRow{{InstanceID: "i-2", AdjustedCIHigh: 1, QuotedAdjustedHigh: 1}}
	h := intersectionUnion(rows, []float64{0}, []carriedCPU{*b}, 3)
	if h.VerdictCode != verdictInconclusive || !strings.Contains(h.Verdict, "blocks within") {
		t.Errorf("headline %+v, want inconclusive naming the blocker", h)
	}
	if h.MaxAdjustedCIHigh != 1 {
		t.Errorf("a blocker moved the bound to %v", h.MaxAdjustedCIHigh)
	}
}

// A loss repeat off the fixed rate is refused even with no_unexplained true, in
// a complete or a partial loss report.
func TestReplacementChecksLossReports(t *testing.T) {
	offTarget := func(rep *rateSweepReport) { ohrLossPoint(rep).Runs[1].GeneratorN = 25000 }
	x := newIncFix(t, false)
	x.completeLoss(offTarget)
	x.noEnd(x.aaStart())
	x.refused("complete loss report off target", codeLossRunRate)

	x = newIncFix(t, false)
	// The partial holds the 500/s point; at the fixed 1000/s its repeats are short.
	x.partialLoss(func(rep *rateSweepReport) { rep.Points[0].TargetRatePerSec = 1000 })
	x.refused("partial loss report off target", codeLossRunRate)

	// A loss report on target is accepted.
	x = newIncFix(t, false)
	x.completeLoss(nil)
	x.noEnd(x.aaStart())
	x.accepted()
}

// An interrupted block's completed on arm is gated on its raw record: recursion
// misses or a metadata insert failure with no recorded reason are refused.
func TestIncompleteBlockOnArmIsGated(t *testing.T) {
	for _, c := range []struct {
		name string
		mut  func(*armResult)
		want string
		code string
	}{
		// A skipped connect_entry run still blocks under the rule mapper; a
		// state_change miss no longer does (it is reported with the skipped-work
		// bound).
		{"recursion misses", func(a *armResult) { a.Agent.Recursion.MissesConnectEntry = 2 }, "agent-caused", codeAgentHarmUnlisted},
		{"metadata insert failures", func(a *armResult) {
			a.Agent.CensusPost = cleanCensus(statsWith(1000, map[string]uint64{statInsertFailOther: 1}))
		}, "agent-caused", codeAgentHarmUnlisted},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newIncFix(t, false)
			x.partialOverhead(overheadOnOff, "fixed:1000", func(r *overheadReport) {
				a := &r.IncompleteBlock.Arms[0]
				if a.Label != "on" || a.Agent == nil || len(a.InvalidReasons) != 0 {
					t.Fatalf("fixture arm %+v", a)
				}
				c.mut(a)
			})
			x.refused(c.name, c.want)
			wantRefusal(t, c.name, x.f.refusals(), c.code)
		})
	}

	// Control: the same arm with no misses is accepted.
	x := newIncFix(t, false)
	x.partialOverhead(overheadOnOff, "fixed:1000", nil)
	x.accepted()
}

// ledgerVerdictFixture is a lost instance whose ledger shows all three claim
// runs complete and whose verdict is the one overhead-report builds over them.
// aaDeltas set the A/A's width: wide ones make the favorable CPU result carry
// the A/A half-width reason (an F code).
func ledgerVerdictFixture(t *testing.T, aaDeltas []float64) (*incFix, overheadVerdict, int) {
	t.Helper()
	return ledgerVerdictFixtureWith(t, ohrOnDeltas, aaDeltas, lossComplete)
}

// How the ledger fixture's loss run ended.
const (
	lossComplete = iota
	lossPartialRun
)

// ledgerVerdictFixtureWith is ledgerVerdictFixture with the on-off deltas and
// the loss run's end chosen. A partial loss run is not given to the verdict, as
// overhead-report refuses a partial one.
func ledgerVerdictFixtureWith(t *testing.T, onDeltas, aaDeltas []float64, lossEnd int) (*incFix, overheadVerdict, int) {
	t.Helper()
	saved := protocolLossTolerance
	protocolLossTolerance = ohrLossTol
	t.Cleanup(func() { protocolLossTolerance = saved })

	x := newIncFix(t, false)
	complete := func(rep overheadReport) overheadInput {
		x.onSetup(&rep.Provenance.Host)
		run := x.book.begin(ohrStartFor(rep))
		ohrPatchRef(&rep.LedgerRef, run)
		ohrFillParity(&rep)
		raw := mustJSON(t, rep)
		path := x.writeReport(raw)
		if err := run.finish(endComplete, path, ledgerCounts{Blocks: intPtr(len(rep.Blocks))}, nil); err != nil {
			t.Fatal(err)
		}
		in, err := parseOverheadBytes(path, raw)
		if err != nil {
			t.Fatal(err)
		}
		return in
	}
	on := complete(ohrReport(overheadOnOff, "fixed:1000", onDeltas, nil))
	aa := complete(ohrReport(overheadAA, "fixed:1000", aaDeltas, nil))

	var loss *lossRunInput
	if lossEnd == lossPartialRun {
		x.partialLoss(nil)
	} else {
		lrep := ohrLossReport()
		x.onSetup(&lrep.Provenance.Host)
		lrun := x.book.begin(lossStart(lrep))
		ohrPatchRef(&lrep.LedgerRef, lrun)
		lraw := mustJSON(t, lrep)
		lpath := x.writeReport(lraw)
		if err := lrun.finish(endComplete, lpath, ledgerCounts{Points: intPtr(len(lrep.Points)), Runs: intPtr(6)}, nil); err != nil {
			t.Fatal(err)
		}
		l, err := loadLossRunBytes(lpath, lraw)
		if err != nil {
			t.Fatal(err)
		}
		loss = &l
	}

	crep := x.costReport(nil)
	crun := x.book.begin(costStart(crep))
	ohrPatchRef(&crep.LedgerRef, crun)
	craw := mustJSON(t, crep)
	cpath := x.writeReport(craw)
	if err := crun.finish(endComplete, cpath, ledgerCounts{Points: intPtr(1), Runs: intPtr(3)}, nil); err != nil {
		t.Fatal(err)
	}
	cost, err := parseBPFCostBytes(cpath, craw)
	if err != nil {
		t.Fatal(err)
	}

	led := x.book.load()
	v, err := buildOverheadVerdict(on, aa, nil, nil, nil, loss, &cost, led, 3, true)
	if err != nil {
		t.Fatal(err)
	}
	v.Host.InstanceID = testReplacedID
	return x, v, x.entry(codeInstanceLost + ": unreachable")
}

// supplyLostEvidence attaches the verdict and an AWS record to a lost entry.
func supplyLostEvidence(x *incFix, idx int, v overheadVerdict) {
	x.f.entries[idx].Evidence = append(x.f.entries[idx].Evidence,
		x.f.writeEvidence(evidenceVerdict, "ev-verdict.json", mustJSON(x.t, v)),
		x.f.writeEvidence(evidenceAWSRecord, "aws.json", mustJSON(x.t, goodAWS())))
}

var wideAADeltas = []float64{2.5, -2.5, 2.4, -2.4, 2.6, -2.6, 2.5, -2.5, 2.3, -2.3}

// A favorable verdict that matches the ledger and carries an F code is a
// blocker of "within" for its setup.
func TestLedgerVerdictWithFCodeBlocksWithin(t *testing.T) {
	x, v, idx := ledgerVerdictFixture(t, wideAADeltas)
	if b := favorableBlocker(testReplacedID, v, 3); b == nil {
		t.Fatalf("fixture is not a favorable verdict with an F code: %s, reasons %q", v.CPUDelta.VerdictCode, verdictReasonCodes(v))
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
	if c == nil || c.CPU == nil || !c.CPU.BlockerOnly {
		t.Fatalf("carried %+v", c)
	}
	if h := s.Setups[0].Headline; h.VerdictCode == verdictWithin || !strings.Contains(h.Verdict, "blocks within") {
		t.Errorf("setup headline %+v, want not within", h)
	}

	// Control: with a narrow A/A there is no F code and nothing blocks.
	x, v, idx = ledgerVerdictFixture(t, ohrAADeltas)
	if b := favorableBlocker(testReplacedID, v, 3); b != nil {
		t.Fatalf("control verdict carries an F code: %q", verdictReasonCodes(v))
	}
	supplyLostEvidence(x, idx, v)
	if rs := x.f.refusals(); len(rs) != 0 {
		t.Fatalf("control refused: %q", rs)
	}
}

// A supplied verdict with an anomaly or an agent_result code is refused on the
// ledger path.
func TestLedgerVerdictRefusesAnomalyAndAgentResult(t *testing.T) {
	for _, c := range []struct {
		name, reason, want string
	}{
		{"anomaly", reasonAnomalyNegativeCPU + ": resolved negative delta", "class anomaly"},
		{"agent result", codeLossUnexplained + ": no_unexplained_loss_supported is false", "class agent_result"},
	} {
		t.Run(c.name, func(t *testing.T) {
			x, v, idx := ledgerVerdictFixture(t, ohrAADeltas)
			addReason(&v, roleFixedOnOff, c.reason, false)
			supplyLostEvidence(x, idx, v)
			wantRefusal(t, c.name, x.f.refusals(), c.want)
		})
	}
}

// With the fixed pair complete and the loss run interrupted, the required
// verdict has no loss run to carry and says so; that is no reason to refuse it.
// With a complete loss run in the ledger the same reason is refused.
func TestLedgerVerdictLossRunMissingOnlyWithoutACompleteLossRun(t *testing.T) {
	x, v, idx := ledgerVerdictFixtureWith(t, exceedsDeltas, ohrAADeltas, lossPartialRun)
	if !slices.Contains(verdictReasonCodes(v), codeLossRunMissing) {
		t.Fatalf("fixture verdict lacks %s: %q", codeLossRunMissing, verdictReasonCodes(v))
	}
	supplyLostEvidence(x, idx, v)
	if rs := x.f.refusals(); len(rs) != 0 {
		t.Fatalf("refused: %q", rs)
	}
	s, err := x.f.build()
	if err != nil {
		t.Fatal(err)
	}
	if c := s.Replaced[0].Carried; c == nil || c.CPU == nil || c.CPU.VerdictCode != verdictExceeds {
		t.Errorf("carried %+v, want the exceeding CPU result", c)
	}

	x, v, idx = ledgerVerdictFixtureWith(t, exceedsDeltas, ohrAADeltas, lossComplete)
	addReason(&v, roleVerdict, codeLossRunMissing+": no --loss-run was given", false)
	supplyLostEvidence(x, idx, v)
	wantRefusal(t, "loss_run_missing with a complete loss run", x.f.refusals(), "class agent_result")
}

// Once the loss tolerance is pinned, a loss run recorded at another tolerance
// is refused; at the pinned one it is accepted.
func TestReplacementRefusesLossRunAtAnotherTolerance(t *testing.T) {
	ohrPreregisterLossTolerance(t, ohrLossTol)
	for _, c := range []struct {
		name string
		mut  func(*rateSweepReport)
	}{
		{"looser tolerance", func(r *rateSweepReport) { r.LossTolerance = ptr(int64(ohrLossTol + 4)) }},
		{"no tolerance", func(r *rateSweepReport) { r.LossTolerance = nil }},
	} {
		x := newIncFix(t, false)
		x.completeLoss(c.mut)
		x.noEnd(x.aaStart())
		x.refused(c.name, codeLossToleranceNotSet)
	}
	x := newIncFix(t, false)
	x.completeLoss(nil)
	x.noEnd(x.aaStart())
	x.accepted()
}

// onOffCrossoverDeltas finds deterministic on-off deltas whose t interval is
// below the budget while the crossover adjusted bound is not (breach), or for
// which no cross-check fires (control). In the breach case the only reason
// is crossover_disagrees. It returns them with the budget.
func onOffCrossoverDeltas(t *testing.T, budget float64, breach bool) []float64 {
	t.Helper()
	rng := rand.New(rand.NewPCG(7, 11))
	for range 400 {
		z := make([]float64, 10)
		for i := range z {
			z[i] = rng.NormFloat64()
		}
		in := ohrWrite(t, ohrReport(overheadOnOff, "fixed:1000", z, nil), nil)
		an, err := analyzeOverheadReport(in, seriesBusyDelta)
		if err != nil || !an.hasStats() {
			continue
		}
		rate, rr := rateAdjustmentFor(in)
		if len(rr) > 0 {
			continue
		}
		xo, err := crossoverFor(an.Pairs, rate)
		if err != nil || xo.Error != "" {
			continue
		}
		hi := an.Headline.Stats.CIHigh + rate.ShortfallPct
		gap := xo.AdjustedHigh - hi
		target := budget - 0.02 // t bound just below the budget
		if !breach {
			target = budget - 1.5
		}
		shift := target - hi
		if breach && gap < 0.04 {
			continue
		}
		d := make([]float64, len(z))
		for i := range z {
			d[i] = z[i] + shift
		}
		in = ohrWrite(t, ohrReport(overheadOnOff, "fixed:1000", d, nil), nil)
		an, _ = analyzeOverheadReport(in, seriesBusyDelta)
		rate, _ = rateAdjustmentFor(in)
		cpu, extra, err := cpuResultFor(an, nil, rate, noSkippedWork(rate), budget, in.Raw)
		if err != nil || !favorableCPU(cpu.VerdictCode, *cpu.AdjustedCIHigh, budget) {
			continue
		}
		if !breach && len(extra.texts) == 0 {
			return d
		}
		if breach && len(extra.texts) > 0 {
			// The cross-check that fires must be the crossover disagreement.
			only := true
			for _, tx := range extra.texts {
				if code, _ := parseReasonCode(tx); code != codeCrossoverDisagrees || verdictReasons[code].Class != classF {
					only = false
				}
			}
			if only {
				return d
			}
		}
	}
	t.Fatalf("no on-off deltas with breach = %v found", breach)
	return nil
}

// A favorable on-off result whose crossover bound reaches the budget cannot
// count for "within" when the A/A has no end line and no verdict exists: it is
// carried as a blocker, as the verdict would have flagged it.
func TestReplacementCarriesOnOffCrossoverBreachAsBlocker(t *testing.T) {
	x := newIncFix(t, false)
	x.completeOverheadDeltas(overheadOnOff, "fixed:1000", onOffCrossoverDeltas(t, 3, true))
	x.noEnd(x.aaStart())
	c := x.accepted().Carried
	if c == nil || c.CPU == nil || !c.CPU.BlockerOnly {
		t.Fatalf("carried %+v, want a blocker", c)
	}
	s, err := x.f.build()
	if err != nil {
		t.Fatal(err)
	}
	if h := s.Setups[0].Headline; h.VerdictCode == verdictWithin || !strings.Contains(h.Verdict, "blocks within") {
		t.Errorf("setup headline %+v, want not within", h)
	}

	// With no cross-check firing the result is still a blocker: the ledger holds
	// no calibration, so its skipped-work bound cannot be computed.
	x = newIncFix(t, false)
	x.completeOverheadDeltas(overheadOnOff, "fixed:1000", onOffCrossoverDeltas(t, 3, false))
	x.noEnd(x.aaStart())
	c = x.accepted().Carried
	if c == nil || c.CPU == nil || !c.CPU.BlockerOnly || !strings.Contains(c.CPUNote, "skipped-work bound could not be computed") {
		t.Errorf("control carried %+v, want a blocker for the missing bound", c)
	}
}
