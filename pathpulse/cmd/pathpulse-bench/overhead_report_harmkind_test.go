package main

import (
	"slices"
	"testing"
)

// A counted-harm row's kind is the one regateBlock recorded on the block, not one
// derived again from the block's reasons.
func TestHarmRowKindIsWhatTheRegateRecorded(t *testing.T) {
	for _, c := range []struct {
		name, load, role, want string
		deltas                 []float64
	}{
		{"fixed rate", "fixed:1000", roleFixedOnOff, kindFixedBlock, nil},
		{"closed load", "closed:64", roleClosedOnOff, kindClosedBlock, make([]float64, 10)},
	} {
		rep := ohrReport(overheadOnOff, c.load, ohrOnDeltas, c.deltas)
		res := regateInput(ohrWrite(t, rep, nil), c.role)
		b := res.Input.Rep.Blocks[3]
		if b.agentKind != c.want || blockKindForHarm(b) != c.want {
			t.Errorf("%s: recorded kind %q, harm kind %q, want %q", c.name, b.agentKind, blockKindForHarm(b), c.want)
		}
		// Whatever the block's reasons say now, the row follows the recorded kind.
		res.Input.Rep.Blocks[3].agentKind = kindExcludedBlock
		rows := agentHarmFor([]roleInput{{c.role, res.Input}}, nil)
		var got string
		for _, r := range rows {
			if r.Where == "block 3 arm on" {
				got = r.Kind
			}
		}
		if got != kindExcludedBlock {
			t.Errorf("%s: row kind %q after the block was recorded excluded", c.name, got)
		}
	}
	// A block that was never re-gated has no recorded kind; it is read as excluded.
	if got := blockKindForHarm(overheadBlock{Status: blockValid}); got != kindExcludedBlock {
		t.Errorf("unrecorded kind read as %q", got)
	}
}

// A block excluded for the environment is judged as excluded, and its rows say so.
func TestExcludedBlockRecordsExcludedKind(t *testing.T) {
	rep := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
	ohrArmByLabel(&rep, 3, "on").InvalidReasons = []invalidReason{{Code: codeSystemCPU, Arm: "on", AgentPresent: true, Cause: reasonCause(codeSystemCPU, true), Detail: "x"}}
	rep.Blocks[3].Status = blockInvalid
	rep.tally()
	res := regateInput(ohrWrite(t, rep, nil), roleFixedOnOff)
	if got := res.Input.Rep.Blocks[3].agentKind; got != kindExcludedBlock {
		t.Errorf("an invalid block was judged as %q", got)
	}
}

// An arm with no measured window is not checked by the agent rules, which is only
// sound if the block says why the arm has no window. A reason that names the
// other arm leaves it unexplained.
func TestArmWithoutWindowNeedsItsOwnReason(t *testing.T) {
	failuresFor := func(mut func(on, off *armResult)) []blockFailure {
		rep := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
		on, off := ohrArmByLabel(&rep, 3, "on"), ohrArmByLabel(&rep, 3, "off")
		on.WindowSeconds = 0
		mut(on, off)
		rep.Blocks[3].Status = blockInvalid
		rep.tally()
		return regateInput(ohrWrite(t, rep, nil), roleFixedOnOff).Failures
	}
	has := func(fs []blockFailure, arm, code string) bool {
		return slices.ContainsFunc(fs, func(f blockFailure) bool { return f.Arm == arm && f.Code == code })
	}

	// No reason at all.
	if fs := failuresFor(func(on, off *armResult) { on.InvalidReasons = nil }); !has(fs, "on", codeGateInputsMissing) {
		t.Errorf("no reason: %+v", fs)
	}
	// A reason in the arm's list that names the other arm.
	other := func(on, off *armResult) {
		on.InvalidReasons = []invalidReason{{Code: codeSystemCPU, Arm: "off", AgentPresent: false, Cause: reasonCause(codeSystemCPU, false), Detail: "x"}}
	}
	if fs := failuresFor(other); !has(fs, "on", codeGateInputsMissing) {
		t.Errorf("a reason for the other arm: %+v", fs)
	}
	// Its own reason explains it: nothing is added.
	own := func(on, off *armResult) {
		on.InvalidReasons = []invalidReason{{Code: codeSystemCPU, Arm: "on", AgentPresent: true, Cause: reasonCause(codeSystemCPU, true), Detail: "x"}}
	}
	if fs := failuresFor(own); has(fs, "on", codeGateInputsMissing) {
		t.Errorf("an explained arm was blamed again: %+v", fs)
	}
}
