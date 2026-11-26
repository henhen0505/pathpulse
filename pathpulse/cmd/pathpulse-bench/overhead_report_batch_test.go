package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// Tests for the report-side checks that bind the inputs to one regime and one
// complete set: identical TCP settings, one block per index, the ledger's blocks
// and seed, unreported claim roles, pinned protocol constants, on-arm recursion
// misses, and an analysis with too few valid blocks.

// --- TCP sysctls across inputs ---

func TestSysctlStartMustMatchAcrossEveryInput(t *testing.T) {
	type sysctl struct {
		name  string
		set   func(*hostInfo, string)
		other string
	}
	sysctls := []sysctl{
		{"tcp_max_tw_buckets", func(h *hostInfo, v string) { h.TCPMaxTWBuckets, h.TCPMaxTWBucketsEnd = v, v }, "262144"},
		{"tcp_tw_reuse", func(h *hostInfo, v string) { h.TCPTWReuse, h.TCPTWReuseEnd = v, v }, "1"},
		{"ip_local_port_range", func(h *hostInfo, v string) { h.IPLocalPortRange, h.IPLocalPortRangeEnd = v, v }, "1024\t65000"},
	}
	inputs := []struct {
		name string
		host func(s *ohrScenario) *hostInfo
	}{
		{"fixed on-off", func(s *ohrScenario) *hostInfo { return &s.fo.Rep.Provenance.Host }},
		{"fixed aa", func(s *ohrScenario) *hostInfo { return &s.fa.Rep.Provenance.Host }},
		{"closed on-off", func(s *ohrScenario) *hostInfo { return &s.co.Rep.Provenance.Host }},
		{"closed aa", func(s *ohrScenario) *hostInfo { return &s.ca.Rep.Provenance.Host }},
		{"calibration", func(s *ohrScenario) *hostInfo { return &s.cal.Rep.Provenance.Host }},
		{"loss run", func(s *ohrScenario) *hostInfo { return &s.loss.Rep.Provenance.Host }},
	}
	for _, sc := range sysctls {
		for _, in := range inputs {
			s := newOhrScenario(t, true)
			s.recordAll()
			if _, err := s.verdict(); err != nil {
				t.Fatalf("%s/%s: the unmodified scenario refuses: %v", sc.name, in.name, err)
			}
			sc.set(in.host(s), sc.other)
			_, err := s.verdict()
			if err == nil || !strings.Contains(err.Error(), "provenance.host."+sc.name) || !strings.Contains(err.Error(), "different TCP settings") {
				t.Errorf("%s changed in the %s input: error = %v", sc.name, in.name, err)
			}
		}
	}
}

// --- block index uniqueness and completeness ---

func TestBlockIndicesMustBeExactlyOneEach(t *testing.T) {
	for _, c := range []struct {
		name string
		mut  func(*overheadReport)
		want []string
	}{
		{"a duplicated block", func(r *overheadReport) { r.Blocks[3].Index = 2 }, []string{"block index 2 appears more than once", "block index 3 is missing"}},
		{"a missing block", func(r *overheadReport) { r.Blocks = r.Blocks[:9] }, []string{"report has 9 blocks, 10 were requested", "block index 9 is missing"}},
		{"an extra block", func(r *overheadReport) { r.Blocks = append(r.Blocks, r.Blocks[0]) }, []string{"report has 11 blocks, 10 were requested", "appears more than once"}},
		{"an index outside the range", func(r *overheadReport) { r.Blocks[9].Index = 12 }, []string{"block index 12 is outside 0 to 9", "block index 9 is missing"}},
	} {
		for _, which := range []string{"on-off", "aa"} {
			var mutOn, mutAA func(*overheadReport)
			if which == "on-off" {
				mutOn = c.mut
			} else {
				mutAA = c.mut
			}
			_, err := ohrVerdict(t, mutOn, mutAA, false)
			if err == nil {
				t.Errorf("%s/%s: analyzed", c.name, which)
				continue
			}
			for _, w := range c.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("%s/%s: error %q lacks %q", c.name, which, err, w)
				}
			}
		}
	}
}

func TestAABlocksMustEqualOnOffBlocks(t *testing.T) {
	_, err := ohrVerdict(t, nil, func(r *overheadReport) { *r = ohrAAReport(8) }, false)
	if err == nil || !strings.Contains(err.Error(), "blocks requested differs: 10 vs 8") {
		t.Errorf("error = %v", err)
	}
	// The closed pair is held to the same rule.
	fo, fa := ohrFixedPair(t, nil, nil)
	co := ohrWrite(t, ohrReport(overheadOnOff, "closed:64", ohrOnDeltas, make([]float64, 10)), nil)
	ca := ohrWrite(t, ohrReport(overheadAA, "closed:64", ohrAADeltas[:8], make([]float64, 8)), nil)
	if _, err := ohrBuild(t, fo, fa, &co, &ca, ohrCal(t, 64), 3, false); err == nil || !strings.Contains(err.Error(), "blocks requested differs: 10 vs 8") {
		t.Errorf("closed pair: error = %v", err)
	}
}

func TestLedgerStartMustAgreeOnBlocksAndSeed(t *testing.T) {
	s := newOhrScenario(t, false)
	s.recordAll()
	led := s.book.load()
	fresh := func() ledgerSubject { return ledgerSubjectFor(roleFixedOnOff, s.fo) }
	if f := checkLedger(*led, []ledgerSubject{fresh()}); len(f.Refusals) != 0 {
		t.Fatalf("the report's own blocks and seed are refused: %v", f.Refusals)
	}
	wrongBlocks := fresh()
	wrongBlocks.Blocks = intPtr(12)
	if f := checkLedger(*led, []ledgerSubject{wrongBlocks}); !hasReason(f.Refusals, "started with blocks 10, the report requested 12") {
		t.Errorf("blocks: %v", f.Refusals)
	}
	wrongSeed := fresh()
	seed := *wrongSeed.Seed + 1
	wrongSeed.Seed = &seed
	if f := checkLedger(*led, []ledgerSubject{wrongSeed}); !hasReason(f.Refusals, "started with seed") || !hasReason(f.Refusals, "the report's seed is") {
		t.Errorf("seed: %v", f.Refusals)
	}
	// A start line that records neither is a mismatch too.
	bare := *led.Runs[0].Start
	bare.Blocks, bare.Seed = nil, nil
	led.Runs[0].Start = &bare
	if f := checkLedger(*led, []ledgerSubject{fresh()}); !hasReason(f.Refusals, "started with blocks none") {
		t.Errorf("no blocks on the start line: %v", f.Refusals)
	}
	// Through the whole report, an edited request count is refused.
	s2 := newOhrScenario(t, false)
	s2.recordAll()
	s2.fo.Rep.Seed++
	if _, err := s2.verdict(); err == nil || !strings.Contains(err.Error(), "started with seed") {
		t.Errorf("edited seed: %v", err)
	}
}

// --- claim roles missing from the verdict ---

func TestRoleNotReported(t *testing.T) {
	closedStart := func(mode, load string) ledgerStart { return ohrRoleStart(mode, load) }
	t.Run("a closed on-off run the verdict leaves out", func(t *testing.T) {
		s := newOhrScenario(t, false)
		left := s.book.ended(closedStart(overheadOnOff, "closed:64"), endComplete, 10)
		s.recordAll()
		rs := s.reasons()
		ohrWantReason(t, rs, codeRoleNotReported)
		if !hasReason(rs, left.runID) || !hasReason(rs, roleClosedOnOff) {
			t.Errorf("the reason does not name the run and its role: %v", rs)
		}
	})
	t.Run("a closed A/A at another W", func(t *testing.T) {
		s := newOhrScenario(t, true)
		left := s.book.ended(closedStart(overheadAA, "closed:128"), endComplete, 10)
		s.recordAll()
		rs := s.reasons()
		ohrWantReason(t, rs, codeRoleNotReported)
		if !hasReason(rs, left.runID) || !hasReason(rs, roleClosedAA) {
			t.Errorf("%v", rs)
		}
	})
	t.Run("a closed on-off at another W", func(t *testing.T) {
		s := newOhrScenario(t, true)
		s.recordAll()
		left := s.book.ended(closedStart(overheadOnOff, "closed:128"), endComplete, 10)
		rs := s.reasons()
		ohrWantReason(t, rs, codeRoleNotReported)
		if !hasReason(rs, left.runID) {
			t.Errorf("%v", rs)
		}
	})
	t.Run("a closed run with no end line", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.recordAll()
		left := s.book.crashed(closedStart(overheadOnOff, "closed:128"))
		rs := s.reasons()
		ohrWantReason(t, rs, codeRoleNotReported)
		if !hasReason(rs, left.runID) || !hasReason(rs, "no end line") {
			t.Errorf("%v", rs)
		}
	})
	t.Run("a loss run the verdict leaves out", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.loss = nil
		sweep := ledgerStart{Subcommand: "rate-sweep", Mode: "rate-sweep", Rates: []int{1000}, BootID: ohrBootID, MachineID: ohrMachineID, LossTolerance: ptr(int64(ohrLossTol))}
		left := s.book.begin(sweep)
		if err := left.finish(endComplete, "", ledgerCounts{Points: intPtr(1), Runs: intPtr(3)}, nil); err != nil {
			t.Fatal(err)
		}
		s.recordAll()
		rs := s.reasons()
		ohrWantReason(t, rs, codeRoleNotReported)
		if !hasReason(rs, left.runID) || !hasReason(rs, roleLossRun) {
			t.Errorf("%v", rs)
		}
	})
	t.Run("calibrate is exempt", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.book.ended(ohrCalStartFor(ohrCalDefault(64)), endComplete, 3)
		s.recordAll()
		ohrNoReasonWith(t, s.reasons(), codeRoleNotReported)
	})
	t.Run("a run that recorded no progress is not a result", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.book.ended(closedStart(overheadOnOff, "closed:64"), endError, 0)
		s.recordAll()
		ohrNoReasonWith(t, s.reasons(), codeRoleNotReported)
	})
	t.Run("a given role is not reported twice", func(t *testing.T) {
		// A second run of a given input's role is role_spent, not an unreported role.
		s := newOhrScenario(t, true)
		s.recordAll()
		s.book.ended(ohrStartFor(s.fo.Rep), endPartial, 1)
		s.book.ended(ohrStartFor(s.co.Rep), endPartial, 1)
		rs := s.reasons()
		ohrWantReason(t, rs, codeRoleSpent)
		ohrNoReasonWith(t, rs, codeRoleNotReported)
	})
	t.Run("everything given", func(t *testing.T) {
		s := newOhrScenario(t, true)
		s.recordAll()
		if rs := s.reasons(); len(rs) != 0 {
			t.Errorf("%v", rs)
		}
	})
}

// --- protocol constants still at their placeholders ---

func TestProtocolNotPinned(t *testing.T) {
	build := func(t *testing.T, tol int64, pinned bool) overheadVerdict {
		t.Helper()
		s := newOhrScenario(t, false)
		s.recordAll()
		ohrPinProtocol(t, tol, pinned)
		v, err := s.verdict()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	pinned := func(v overheadVerdict) []string {
		var out []string
		for _, r := range v.Unpublishable {
			if strings.HasPrefix(r, codeProtocolNotPinned+": ") {
				out = append(out, r)
			}
		}
		return out
	}
	t.Run("both pinned", func(t *testing.T) {
		v := build(t, ohrLossTol, true)
		if rs := pinned(v); len(rs) != 0 || !v.Publishable {
			t.Errorf("publishable %v reasons %v", v.Publishable, v.Unpublishable)
		}
	})
	t.Run("the steal limit alone", func(t *testing.T) {
		v := build(t, ohrLossTol, false)
		rs := pinned(v)
		if len(rs) != 1 || !strings.Contains(rs[0], "protocolStealLimitPct") || v.Publishable {
			t.Errorf("publishable %v reasons %v", v.Publishable, v.Unpublishable)
		}
		if !v.Loss.Publishable {
			t.Errorf("the loss section has its own tolerance: %v", v.Loss.Unpublishable)
		}
	})
	t.Run("the loss tolerance alone", func(t *testing.T) {
		v := build(t, 0, true)
		rs := pinned(v)
		if len(rs) != 1 || !strings.Contains(rs[0], "protocolLossTolerance") || v.Publishable {
			t.Errorf("publishable %v reasons %v", v.Publishable, v.Unpublishable)
		}
		// The loss section keeps its own reason.
		wantLossCodes(t, "loss placeholder", v, codeLossToleranceNotSet)
	})
	t.Run("both", func(t *testing.T) {
		v := build(t, -1, false)
		if len(pinned(v)) != 2 || v.Publishable {
			t.Errorf("publishable %v reasons %v", v.Publishable, v.Unpublishable)
		}
	})
	t.Run("the shipped values are placeholders", func(t *testing.T) {
		if protocolStealLimitPinned || protocolLossTolerance > 0 {
			t.Errorf("pinned %v, loss tolerance %d: the bench protocol has not set them yet", protocolStealLimitPinned, protocolLossTolerance)
		}
		if len(protocolNotPinnedReasons()) != 2 {
			t.Errorf("%v", protocolNotPinnedReasons())
		}
	})
}

// --- on-arm recursion misses ---

// A skipped connect_entry or connect_exit run is zero-gated: the connect is lost
// or its metadata left behind. state_change and retransmit misses are reported
// at the fixed rate (see TestStateChangeAndRetransmitMissesAreReportedAtTheFixedRate).
func TestOnArmRecursionMissesFailTheLossGate(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(*recursionResult)
		want string
	}{
		{"connect entry", func(r *recursionResult) { r.MissesConnectEntry = 1 }, "recursion_misses_connect_entry: 1 != 0"},
		{"connect exit", func(r *recursionResult) { r.MissesConnectExit = 4 }, "recursion_misses_connect_exit: 4 != 0"},
	} {
		v, err := ohrVerdict(t, func(r *overheadReport) {
			g := ohrOnArm(r, 3)
			g.Recursion.Available = true
			c.set(&g.Recursion)
		}, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		a := v.CPUDelta.OnOff
		if v.Publishable || a.Invalid != 1 || !hasReason(v.Unpublishable, agentFailure(a.Path, 3, "on", codeAgentHarmUnlisted, causeAgent)) {
			t.Errorf("%s: publishable %v invalid %d reasons %v", c.name, v.Publishable, a.Invalid, v.Unpublishable)
		}
		if len(a.Excluded) == 0 || !strings.Contains(a.Excluded[0].Reason, c.want) {
			t.Errorf("%s: excluded blocks %+v lack %q", c.name, a.Excluded, c.want)
		}
	}
	// Counters that were not available record no misses, and zeros pass.
	v, err := ohrVerdict(t, func(r *overheadReport) { ohrOnArm(r, 3).Recursion = recursionResult{Available: true} }, nil, false)
	if err != nil || !v.Publishable {
		t.Errorf("zero misses: %v %v", err, v.Unpublishable)
	}
	// The loss gate over a used block lists them too.
	rep := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas[:2], nil)
	ohrOnArm(&rep, 0).Recursion = recursionResult{Available: true, MissesConnectEntry: 2}
	if fails := lossGateFailures(rep.Blocks[0], kindFixedBlock); !hasReason(fails, "block 0: agent_harm_unlisted: recursion_misses_connect_entry: 2 != 0") {
		t.Errorf("loss gate failures %v", fails)
	}
}

// --- the loss section's /top poll rate ---

func TestLossRepeatsShowTopPollsPerSecond(t *testing.T) {
	v := ohrLossVerdict(t, func(r *rateSweepReport) {
		pt := ohrLossPoint(r)
		pt.Runs[1].TopPolls = 150 // a stalled observer: 5 polls a second over 30 s
	})
	if len(v.Loss.Repeats) != 3 {
		t.Fatalf("%d repeats", len(v.Loss.Repeats))
	}
	want := []float64{10, 5, 10}
	for i, r := range v.Loss.Repeats {
		if r.TopPollsPerSec == nil || *r.TopPollsPerSec != want[i] {
			t.Errorf("repeat %d top polls per second = %v, want %v", i, r.TopPollsPerSec, want[i])
		}
	}
	// A diagnostic, never a gate.
	wantLossCodes(t, "stalled observer", v)
	text := v.summary()
	if !strings.Contains(text, "repeat 1: /top polls per steady second 5.00") {
		t.Errorf("the summary does not show the poll rate:\n%s", text)
	}

	// A report from before the poll count was recorded has no top_polls key.
	old := ohrLossVerdictRaw(t, func(m map[string]any) {
		for run := 0; run < 3; run++ {
			delete(ohrLossRunJSON(m, run), "top_polls")
		}
	})
	for i, r := range old.Loss.Repeats {
		if r.TopPollsPerSec != nil {
			t.Errorf("repeat %d: a missing top_polls shows as %v", i, *r.TopPollsPerSec)
		}
	}
	if !strings.Contains(old.summary(), "/top polls per steady second not recorded") {
		t.Error("the summary does not say the poll count was not recorded")
	}
	wantLossCodes(t, "old file", old)
}

// --- steal and busy keys, and a missing system record ---

func TestMissingStealOrBusyKeyIsGateInputsMissing(t *testing.T) {
	for _, key := range []string{"steal_pct_of_total", "busy_pct_of_one_cpu"} {
		on := ohrWrite(t, ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil), func(m map[string]any) {
			arm := m["blocks"].([]any)[2].(map[string]any)["arms"].([]any)[1].(map[string]any)
			delete(arm["system_cpu"].(map[string]any), key)
		})
		aa := ohrWrite(t, ohrAAReport(10), nil)
		v, err := ohrBuild(t, on, aa, nil, nil, nil, 3, false)
		if err != nil {
			t.Fatal(err)
		}
		if v.Publishable || !hasReason(v.Unpublishable, codeGateInputsMissing+" (harness)") || !hasReason(v.Unpublishable, "block 2") {
			t.Errorf("%s: %v", key, v.Unpublishable)
		}
		if v.CPUDelta.OnOff.Invalid != 1 {
			t.Errorf("%s: invalid %d", key, v.CPUDelta.OnOff.Invalid)
		}
	}
}

// An arm that lost its system record but measured a window is still gated on
// the rate, dial errors and TIME_WAIT, which do not need it.
func TestNilSystemRecordStillGetsRateGates(t *testing.T) {
	rep := ohrExtendedOnOff(2)
	off := ohrArmByLabel(&rep, 4, "off")
	off.System, off.Process, off.CPUMicrosPerSuccess = nil, nil, nil
	off.AttemptsPerSec = 500
	off.InvalidReasons = []invalidReason{{Code: codeWindowReadSystem, Arm: "off", Cause: causeEnvironment, Detail: "read /proc/stat"}}
	rep.Blocks[4].Status = blockExcludedEnvironment
	rep.tally()
	on, aa := ohrWrite(t, rep, nil), ohrWrite(t, ohrAAReport(12), nil)
	v, err := ohrBuild(t, on, aa, nil, nil, nil, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	if !hasExclusion(v.CPUDelta.OnOff.ExclusionCounts, blockExcludedEnvironment, codeRateOffTarget, "off", 1) ||
		!hasExclusion(v.CPUDelta.OnOff.ExclusionCounts, blockExcludedEnvironment, codeWindowReadSystem, "off", 1) {
		t.Errorf("exclusion counts %+v", v.CPUDelta.OnOff.ExclusionCounts)
	}
	// The same through blockGates, with the other two gates.
	arms := []armResult{ohrArm("off", 0, false, 10, 1000, 0.2)}
	arms[0].System = nil
	arms[0].AttemptsPerSec = 900
	arms[0].ConnectErrors = 3
	arms[0].TWOverflowDelta = ptr(uint64(5))
	arms[0].InvalidReasons = []invalidReason{{Code: codeWindowReadSystem, Arm: "off", Cause: causeEnvironment}}
	got := map[string]bool{}
	for _, r := range blockGates(arms, loadSpec{Kind: loadFixed, Rate: 1000}, protocolGateConstants()) {
		got[r.Code] = true
	}
	for _, want := range []string{codeRateOffTarget, codeDialErrors, codeTWOverflow} {
		if !got[want] {
			t.Errorf("a nil system record skipped %s: %v", want, got)
		}
	}
	// With no recorded reason the missing record is itself reported.
	arms[0].InvalidReasons = nil
	got = map[string]bool{}
	for _, r := range blockGates(arms, loadSpec{Kind: loadFixed, Rate: 1000}, protocolGateConstants()) {
		got[r.Code] = true
	}
	if !got[codeGateInputsMissing] || !got[codeRateOffTarget] {
		t.Errorf("a nil system record with no reason: %v", got)
	}
	// A closed arm without a system record has no idle to judge, and no panic.
	closed := []armResult{ohrArm("off", 0, false, 10, 1000, 0.2)}
	closed[0].System = nil
	closed[0].InvalidReasons = []invalidReason{{Code: codeWindowReadSystem, Arm: "off", Cause: causeEnvironment}}
	if rs := blockGates(closed, loadSpec{Kind: loadClosed, Workers: 4}, protocolGateConstants()); len(rs) != 0 {
		t.Errorf("closed arm: %v", rs)
	}
}

// --- sign-flip error JSON ---

func TestSignFlipErrorOmitsBounds(t *testing.T) {
	fail := &signFlipCI{Method: signFlipMethodExact, GateApplied: true, Error: "too few differences for a bounded 95% sign-flip interval"}
	data, err := json.Marshal(fail)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"low", "high", "adjusted_high"} {
		if _, ok := m[k]; ok {
			t.Errorf("%s is written next to an error: %s", k, data)
		}
	}
	if m["error"] == nil || m["gate_applied"] != true || m["method"] != signFlipMethodExact {
		t.Errorf("error record %s", data)
	}
	// A computed interval writes its bounds, zero or not.
	data, err = json.Marshal(&signFlipCI{Method: signFlipMethodExact, Low: 0, High: 0, AdjustedHigh: 0})
	if err != nil {
		t.Fatal(err)
	}
	m = nil
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"low", "high", "adjusted_high"} {
		if _, ok := m[k]; !ok {
			t.Errorf("%s is missing from a computed interval: %s", k, data)
		}
	}
	// Through the evaluation: one difference has no interval.
	sf, _ := evaluateSignFlip(verdictWithin, pairedStats{N: 1, Mean: 0.5, CIHigh: 0.6, Differences: []float64{0.5}}, 0, 0, 3, 1)
	data, err = json.Marshal(sf)
	if err != nil || strings.Contains(string(data), `"low"`) || !strings.Contains(string(data), `"error"`) {
		t.Errorf("%s %v", data, err)
	}
}

// --- fewer than 2 valid blocks ---

func ohrFewValid(rep *overheadReport, valid int) {
	for i := valid; i < len(rep.Blocks); i++ {
		ohrExcludeEnv(rep, i)
	}
}

func TestAnalysisWithTooFewValidBlocksIsAnUnpublishableSection(t *testing.T) {
	for _, valid := range []int{0, 1} {
		v, err := ohrVerdict(t, func(r *overheadReport) { ohrFewValid(r, valid) }, nil, false)
		if err != nil {
			t.Fatalf("%d valid: %v", valid, err)
		}
		c := v.CPUDelta
		if v.Publishable || c.Publishable || c.VerdictCode != verdictInsufficient || !hasReason(c.Unpublishable, codeTooFewValidBlocks+": ") {
			t.Errorf("%d valid: publishable %v/%v code %s reasons %v", valid, v.Publishable, c.Publishable, c.VerdictCode, c.Unpublishable)
		}
		a := c.OnOff
		if a.hasStats() || a.Valid != valid || len(a.Pairs) != valid || a.ExcludedEnv != 10-valid {
			t.Errorf("%d valid: analysis %+v", valid, a)
		}
		if c.CIHigh != nil || c.AdjustedCIHigh != nil || c.SignFlipCI != nil || c.WithinBudget != nil {
			t.Errorf("%d valid: bounds are set without statistics: %+v", valid, c)
		}
		if c.RateShortfallAdjustmentPct == nil {
			t.Errorf("%d valid: no rate adjustment", valid)
		}
		// The verdict is written and read back whole.
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("%d valid: %v", valid, err)
		}
		var back overheadVerdict
		if err := json.Unmarshal(data, &back); err != nil || back.Publishable {
			t.Errorf("%d valid: read back %v publishable %v", valid, err, back.Publishable)
		}
		text := v.summary()
		for _, want := range []string{"PUBLISHABLE: false", "no statistics", codeTooFewValidBlocks} {
			if !strings.Contains(text, want) {
				t.Errorf("%d valid: the summary lacks %q", valid, want)
			}
		}
		// The overhead-summary refuses it, whatever the rest says.
		f := newSumFixture(t, false)
		f.ins[0].V = v
		wantRefusal(t, "summary", f.refusals(), "publishable is false")
	}
	// The same for the A/A report: no interval is not "includes 0".
	v, err := ohrVerdict(t, nil, func(r *overheadReport) { ohrFewValid(r, 1) }, false)
	if err != nil {
		t.Fatal(err)
	}
	c := v.CPUDelta
	if v.Publishable || c.AAIncludesZero || c.AA.hasStats() || c.AAPrecision != nil || !hasReason(c.Unpublishable, codeTooFewValidBlocks+": ") {
		t.Errorf("aa with one valid block: publishable %v includes0 %v reasons %v", v.Publishable, c.AAIncludesZero, c.Unpublishable)
	}
	if hasReason(c.Unpublishable, "excludes 0") || strings.Contains(v.summary(), "EXCLUDES 0") {
		t.Errorf("an A/A with no interval is reported as excluding 0: %v", c.Unpublishable)
	}
	// And for the closed-load pair.
	fo, fa := ohrFixedPair(t, nil, nil)
	closedOn := ohrReport(overheadOnOff, "closed:64", ohrOnDeltas, make([]float64, 10))
	ohrFewValid(&closedOn, 1)
	co := ohrWrite(t, closedOn, nil)
	ca := ohrWrite(t, ohrReport(overheadAA, "closed:64", ohrAADeltas, make([]float64, 10)), nil)
	v, err = ohrBuild(t, fo, fa, &co, &ca, ohrCal(t, 64), 3, false)
	if err != nil {
		t.Fatal(err)
	}
	tp := v.Throughput
	if tp == nil || v.Publishable || tp.Publishable || tp.VerdictCode != verdictInsufficient || !hasReason(tp.Unpublishable, codeTooFewValidBlocks+": ") {
		t.Fatalf("closed on-off with one valid block: %+v", tp)
	}
	if !v.CPUDelta.Publishable {
		t.Errorf("the fixed-load section is unaffected: %v", v.CPUDelta.Unpublishable)
	}
	if !strings.Contains(v.summary(), "no statistics") {
		t.Error("the summary does not say the closed analysis has no statistics")
	}
}

// With many exclusions in a report the block count itself is not the problem:
// an odd valid count still gets an interval.
func TestAnalysisStatsFromTwoValidBlocks(t *testing.T) {
	v, err := ohrVerdict(t, func(r *overheadReport) { ohrFewValid(r, 2) }, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if !v.CPUDelta.OnOff.hasStats() || v.CPUDelta.OnOff.Headline.Stats.N != 2 || v.Publishable {
		t.Errorf("two valid blocks: stats %v n %d publishable %v", v.CPUDelta.OnOff.hasStats(), v.CPUDelta.OnOff.Headline.Stats.N, v.Publishable)
	}
	if !hasReason(v.Unpublishable, codeTooFewValidBlocks+": ") {
		t.Errorf("fewer than %d valid blocks is still unpublishable: %v", minPublishBlocks, v.Unpublishable)
	}
}
