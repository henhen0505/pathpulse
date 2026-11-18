package main

import (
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
	if ps := verdictLedgerProblems("w", "v.json", v, good); len(ps) != 0 {
		t.Errorf("matching verdict refused: %q", ps)
	}
	rerun := v
	rerun.Inputs = []inputRecord{{Role: roleFixedOnOff, SHA256: strings.Repeat("c", 64)}, v.Inputs[1]}
	wantRefusal(t, "verdict over a rerun", verdictLedgerProblems("w", "v.json", rerun, good), "is over another run")
	missing := v
	missing.Inputs = v.Inputs[:1]
	wantRefusal(t, "verdict without the A/A", verdictLedgerProblems("w", "v.json", missing, good), "has no "+roleFixedAA+" input")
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
	}{
		{"recursion misses", func(a *armResult) { a.Agent.Recursion.MissesStateChange = 2 }, "agent-caused"},
		{"metadata insert failures", func(a *armResult) { a.Agent.Loss.MetadataInsertFailDelta = 1 }, "agent-caused"},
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
			wantRefusal(t, c.name, x.f.refusals(), codeLossGateFailed)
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
	on := complete(ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil))
	aa := complete(ohrReport(overheadAA, "fixed:1000", aaDeltas, nil))

	lrep := ohrLossReport()
	x.onSetup(&lrep.Provenance.Host)
	lrun := x.book.begin(lossStart(lrep))
	ohrPatchRef(&lrep.LedgerRef, lrun)
	lraw := mustJSON(t, lrep)
	lpath := x.writeReport(lraw)
	if err := lrun.finish(endComplete, lpath, ledgerCounts{Points: intPtr(len(lrep.Points)), Runs: intPtr(6)}, nil); err != nil {
		t.Fatal(err)
	}
	loss, err := loadLossRunBytes(lpath, lraw)
	if err != nil {
		t.Fatal(err)
	}

	led := x.book.load()
	v, err := buildOverheadVerdict(on, aa, nil, nil, nil, &loss, led, 3, true)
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
