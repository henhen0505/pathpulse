package main

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

// ohrOnArm returns the agent record of a block's on arm.
func ohrOnArm(r *overheadReport, block int) *onArmResult {
	for i := range r.Blocks[block].Arms {
		if g := r.Blocks[block].Arms[i].Agent; g != nil {
			return g
		}
	}
	panic("no on arm")
}

func ohrArmByLabel(r *overheadReport, block int, label string) *armResult {
	for i := range r.Blocks[block].Arms {
		if r.Blocks[block].Arms[i].Label == label {
			return &r.Blocks[block].Arms[i]
		}
	}
	panic("no arm " + label)
}

// ohrAAReport is a fixed-load A/A report of n blocks, to pair with an on-off
// report of n blocks: the two must request the same number.
func ohrAAReport(n int) overheadReport {
	d := make([]float64, n)
	for i := range d {
		switch {
		case i < len(ohrAADeltas):
			d[i] = ohrAADeltas[i]
		case i%2 == 0:
			d[i] = 0.05
		default:
			d[i] = -0.05
		}
	}
	return ohrReport(overheadAA, "fixed:1000", d, nil)
}

// ohrExcludeEnv marks the given blocks as environmental exclusions: the second
// arm failed its settle wait.
func ohrExcludeEnv(rep *overheadReport, blocks ...int) {
	ref := armLabels(rep.OverheadMode)[1]
	for _, i := range blocks {
		a := ohrArmByLabel(rep, i, ref)
		a.InvalidReasons = []invalidReason{{Code: codeSettleLimit, Arm: ref, Cause: causeEnvironment, Detail: "tw 900"}}
		rep.Blocks[i].Status, rep.Blocks[i].Reason = blockExcludedEnvironment, "settle_limit"
	}
	rep.tally()
}

// ohrExtendedOnOff is the fixture's on-off report with extra valid blocks, so
// a few can be spoiled without dropping under the minimum.
func ohrExtendedOnOff(extra int) overheadReport {
	d := append([]float64{}, ohrOnDeltas...)
	for i := 0; i < extra; i++ {
		d = append(d, 0.5)
	}
	return ohrReport(overheadOnOff, "fixed:1000", d, nil)
}

func hasExclusion(cs []exclusionCount, status, code, arm string, n int) bool {
	for _, c := range cs {
		if c.Status == status && c.Code == code && c.Arm == arm && c.Count == n {
			return true
		}
	}
	return false
}

func TestPairingCountsEnvironmentalExclusions(t *testing.T) {
	rep := ohrExtendedOnOff(2)
	for _, i := range []int{2, 5} {
		ohrArmByLabel(&rep, i, "on").System.StealPctOfTotal = 9
		rep.Blocks[i].Status, rep.Blocks[i].Reason = blockExcludedSteal, "steal"
	}
	// Block 7 lost its on arm to an environmental failure before the window.
	b7 := &rep.Blocks[7]
	b7.Arms = b7.Arms[:1]
	b7.Arms[0].System, b7.Arms[0].Process = nil, nil
	b7.Arms[0].InvalidReasons = []invalidReason{{Code: codeSettleLimit, Arm: b7.Arms[0].Label, AgentPresent: b7.Arms[0].AgentPresent, Cause: causeEnvironment, Detail: "tw 900"}}
	b7.Status = blockExcludedEnvironment
	rep.tally()

	on, aa := ohrWrite(t, rep, nil), ohrWrite(t, ohrAAReport(12), nil)
	v, err := ohrBuild(t, on, aa, nil, nil, nil, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	a := v.CPUDelta.OnOff
	if a.Valid != 9 || a.ExcludedSteal != 2 || a.ExcludedEnv != 1 || a.Invalid != 0 || len(a.Pairs) != 9 || len(a.Excluded) != 3 {
		t.Fatalf("counts valid %d steal %d env %d inv %d pairs %d listed %d", a.Valid, a.ExcludedSteal, a.ExcludedEnv, a.Invalid, len(a.Pairs), len(a.Excluded))
	}
	if !v.Publishable {
		t.Errorf("environmental exclusions at n=9 must stay publishable: %v %v", v.Unpublishable, v.CPUDelta.Unpublishable)
	}
	for _, p := range a.Pairs {
		switch p.Block {
		case 2, 5, 7:
			t.Errorf("block %d must not be paired", p.Block)
		}
	}
	if !hasExclusion(a.ExclusionCounts, blockExcludedSteal, codeStealOverLimit, "on", 2) ||
		!hasExclusion(a.ExclusionCounts, blockExcludedEnvironment, codeSettleLimit, b7.Arms[0].Label, 1) {
		t.Errorf("exclusion counts %+v", a.ExclusionCounts)
	}
	for _, c := range a.ExclusionCounts {
		if c.Input != on.Path {
			t.Errorf("count %+v is not keyed by its input", c)
		}
	}
	// Pairing is by label, whatever order the arms ran in: blocks alternate order.
	if !near(a.Pairs[0].BusyPctDelta, ohrOnDeltas[0], 1e-9) || !near(a.Pairs[1].BusyPctDelta, ohrOnDeltas[1], 1e-9) {
		t.Errorf("pairs %+v", a.Pairs[:2])
	}
}

func TestPairingAgentCausedInvalidIsUnpublishable(t *testing.T) {
	rep := ohrExtendedOnOff(2)
	onArm := ohrArmByLabel(&rep, 10, "on")
	onArm.InvalidReasons = []invalidReason{{Code: codeDaemonStart, Arm: "on", AgentPresent: true, Cause: causeAgent, Detail: "exec failed"}}
	rep.Blocks[10].Status = blockInvalid
	offArm := ohrArmByLabel(&rep, 11, "off")
	offArm.InvalidReasons = []invalidReason{{Code: codeAgentAppeared, Arm: "off", Cause: causeAgent, Detail: "pathpulse running"}}
	rep.Blocks[11].Status = blockInvalid
	rep.tally()
	on, aa := ohrWrite(t, rep, nil), ohrWrite(t, ohrAAReport(12), nil)
	v, err := ohrBuild(t, on, aa, nil, nil, nil, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	a := v.CPUDelta.OnOff
	if a.Valid != 10 || a.Invalid != 2 || len(a.Pairs) != 10 {
		t.Errorf("valid %d invalid %d pairs %d", a.Valid, a.Invalid, len(a.Pairs))
	}
	if v.Publishable {
		t.Fatal("an agent-caused invalid block must make the result unpublishable")
	}
	for _, want := range []string{
		agentFailure(on.Path, 10, "on", codeDaemonStart, causeAgent),
		agentFailure(on.Path, 11, "off", codeAgentAppeared, causeAgent),
	} {
		if !hasReason(v.Unpublishable, want) {
			t.Errorf("reasons %v lack %q", v.Unpublishable, want)
		}
	}
}

func agentFailure(path string, block int, arm, code, cause string) string {
	return fmt.Sprintf("%s: %s block %d arm %s: %s (%s)", codeAgentOrHarnessFailure, path, block, arm, code, cause)
}

func TestRawFieldDefenseOverridesRecordedValid(t *testing.T) {
	for _, c := range []struct {
		name string
		mut  func(*onArmResult)
		code string
	}{
		{"exit_clean", func(g *onArmResult) { g.ExitClean = false }, codeDaemonUncleanExit},
		{"treatment", func(g *onArmResult) { g.Treatment.Pass = false }, codeTreatmentCheckFailed},
		{"treatment missing", func(g *onArmResult) { g.Treatment = nil }, codeTreatmentCheckFailed},
		{"drain", func(g *onArmResult) { g.DrainStable = false }, codeDrainUnstable},
		{"loss missing", func(g *onArmResult) { g.Loss = nil }, codeLossGateFailed},
		{"pipeline residual", func(g *onArmResult) { g.Loss.PipelineResidual = 2 }, codeAgentImpossible},
		{"hook gap", func(g *onArmResult) { g.Loss.HookGap = 1 }, codeAgentHarmUnlisted},
		{"insert fail", func(g *onArmResult) {
			g.CensusPost = cleanCensus(statsWith(1000, map[string]uint64{statInsertFailOther: 3}))
		}, codeAgentHarmUnlisted},
		{"decode", func(g *onArmResult) { g.Loss.DecodeErrorsDelta = 1 }, codeAgentImpossible},
		{"ring read", func(g *onArmResult) { g.Loss.RingReadErrorsDelta = 1 }, codeAgentImpossible},
	} {
		v, err := ohrVerdict(t, func(r *overheadReport) { c.mut(ohrOnArm(r, 3)) }, nil, false)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if v.Publishable || !hasReason(v.Unpublishable, "block 3 arm on: "+c.code+" (agent)") {
			t.Errorf("%s: publishable %v reasons %v", c.name, v.Publishable, v.Unpublishable)
		}
		a := v.CPUDelta.OnOff
		if a.Valid != 9 || a.Invalid != 1 {
			t.Errorf("%s: block must be re-gated to invalid: valid %d invalid %d", c.name, a.Valid, a.Invalid)
		}
	}
	// A recorded reason for the same failure stands in for the raw one.
	rep := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
	on3 := ohrArmByLabel(&rep, 3, "on")
	on3.Agent.ExitClean = false
	on3.InvalidReasons = []invalidReason{{Code: codeDaemonUncleanExit, Arm: "on", AgentPresent: true, Cause: causeAgent, Detail: "killed"}}
	rep.Blocks[3].Status = blockInvalid
	res := regateInput(ohrWrite(t, rep, nil), roleFixedOnOff)
	n := 0
	for _, r := range res.Input.Rep.Blocks[3].InvalidReasons {
		if r.Code == codeDaemonUncleanExit {
			n++
		}
	}
	if n != 1 {
		t.Errorf("recorded and raw reason for one failure must not duplicate: %d", n)
	}
}

func TestRecordedCauseDriftRefuses(t *testing.T) {
	_, err := ohrVerdict(t, func(r *overheadReport) {
		g := ohrArmByLabel(r, 2, "on")
		g.InvalidReasons = []invalidReason{{Code: codeDaemonUncleanExit, Arm: "on", AgentPresent: true, Cause: causeEnvironment, Detail: "x"}}
		r.Blocks[2].Status = blockExcludedEnvironment
	}, nil, false)
	if err == nil || !strings.Contains(err.Error(), "collector and report have drifted") || !strings.Contains(err.Error(), codeDaemonUncleanExit) {
		t.Errorf("tampered cause: %v", err)
	}
	// A block-level reason is checked too.
	_, err = ohrVerdict(t, func(r *overheadReport) {
		r.Blocks[2].InvalidReasons = []invalidReason{{Code: codeDrainError, Arm: "on", AgentPresent: true, Cause: causeEnvironment}}
	}, nil, false)
	if err == nil || !strings.Contains(err.Error(), "collector and report have drifted") {
		t.Errorf("tampered block cause: %v", err)
	}
	// agent_present on a reason that does not match its arm.
	_, err = ohrVerdict(t, func(r *overheadReport) {
		r.Blocks[2].InvalidReasons = []invalidReason{{Code: codeDialErrors, Arm: "off", AgentPresent: true, Cause: causeAgent}}
	}, nil, false)
	if err == nil || !strings.Contains(err.Error(), "agent_present") {
		t.Errorf("agent_present mismatch: %v", err)
	}
}

func TestUnknownCodeIsHarnessAndUnpublishable(t *testing.T) {
	v, err := ohrVerdict(t, func(r *overheadReport) {
		a := ohrArmByLabel(r, 4, "off")
		a.InvalidReasons = []invalidReason{{Code: "mystery_code", Arm: "off", Cause: causeHarness}}
		r.Blocks[4].Status = blockInvalid
	}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if v.Publishable || !hasReason(v.Unpublishable, "block 4 arm off: mystery_code (harness)") {
		t.Errorf("publishable %v reasons %v", v.Publishable, v.Unpublishable)
	}
	// Recorded as environment, the cause is wrong for the code: drift.
	_, err = ohrVerdict(t, func(r *overheadReport) {
		ohrArmByLabel(r, 4, "off").InvalidReasons = []invalidReason{{Code: "mystery_code", Arm: "off", Cause: causeEnvironment}}
	}, nil, false)
	if err == nil {
		t.Error("an unknown code recorded as environment must refuse")
	}
}

func TestRecordedValidRateOffTargetIsRegated(t *testing.T) {
	// 0.98R on the off arm: environmental exclusion, still publishable at n=9.
	v, err := ohrVerdict(t, func(r *overheadReport) { ohrArmByLabel(r, 6, "off").AttemptsPerSec = 980 }, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	a := v.CPUDelta.OnOff
	if a.ExcludedEnv != 1 || a.Valid != 9 || !hasExclusion(a.ExclusionCounts, blockExcludedEnvironment, codeRateOffTarget, "off", 1) {
		t.Errorf("off-arm shortfall: env %d valid %d counts %+v", a.ExcludedEnv, a.Valid, a.ExclusionCounts)
	}
	if !v.Publishable {
		t.Errorf("off-arm shortfall is environmental: %v", v.Unpublishable)
	}
	// The same on the on arm is the agent's.
	v, err = ohrVerdict(t, func(r *overheadReport) { ohrArmByLabel(r, 6, "on").AttemptsPerSec = 980 }, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if v.Publishable || !hasReason(v.Unpublishable, "block 6 arm on: "+codeRateOffTarget+" (agent)") || v.CPUDelta.OnOff.Invalid != 1 {
		t.Errorf("on-arm shortfall: %v invalid %d", v.Unpublishable, v.CPUDelta.OnOff.Invalid)
	}
	// 0.99R is inside the tolerance.
	v, err = ohrVerdict(t, func(r *overheadReport) { ohrArmByLabel(r, 6, "on").AttemptsPerSec = 990 }, nil, false)
	if err != nil || !v.Publishable {
		t.Errorf("0.99R: %v %v", err, v.Unpublishable)
	}
}

func TestMissingGateFieldIsHarness(t *testing.T) {
	for _, key := range []string{"attempts_per_sec", "window_dial_errors_preconnect", "window_dial_errors_connect", "arm_total_preconnect_errors", "system_cpu.idle_pct_of_total", "system_cpu.steal_pct_of_total", "system_cpu.busy_pct_of_one_cpu"} {
		onRep := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
		aaRep := ohrReport(overheadAA, "fixed:1000", ohrAADeltas, nil)
		on := ohrWrite(t, onRep, func(m map[string]any) {
			arm := m["blocks"].([]any)[4].(map[string]any)["arms"].([]any)[0].(map[string]any)
			if k, ok := strings.CutPrefix(key, "system_cpu."); ok {
				delete(arm["system_cpu"].(map[string]any), k)
			} else {
				delete(arm, key)
			}
		})
		v, err := ohrBuild(t, on, ohrWrite(t, aaRep, nil), nil, nil, nil, 3, false)
		if err != nil {
			t.Fatal(err)
		}
		if v.Publishable || !hasReason(v.Unpublishable, codeGateInputsMissing+" (harness)") || v.CPUDelta.OnOff.Invalid != 1 {
			t.Errorf("%s: %v invalid %d", key, v.Unpublishable, v.CPUDelta.OnOff.Invalid)
		}
	}
}

func TestGateConstantsMustBeProtocol(t *testing.T) {
	for _, c := range []struct {
		name  string
		mut   func(*gateConstants)
		field string // "" means publishable
	}{
		{"as collected", func(g *gateConstants) {}, ""},
		{"rate looser", func(g *gateConstants) { g.FixedRateTolerance = 0.02 }, "fixed_rate_tolerance"},
		{"rate stricter", func(g *gateConstants) { g.FixedRateTolerance = 0.005 }, "fixed_rate_tolerance"},
		{"dial errors looser", func(g *gateConstants) { g.FixedMaxDialErrors = 3 }, "fixed_max_dial_errors"},
		{"steal looser", func(g *gateConstants) { g.StealLimitPct = 5 }, "steal_limit_pct"},
		{"settle_tw looser", func(g *gateConstants) { g.SettleTW = 5000 }, "settle_tw"},
		{"settle_tw stricter", func(g *gateConstants) { g.SettleTW = 50 }, "settle_tw"},
		{"settle_max 300 is fine", func(g *gateConstants) { g.SettleMaxSeconds = 300 }, ""},
		{"settle_max 90 is fine", func(g *gateConstants) { g.SettleMaxSeconds = 90 }, ""},
		{"settle_max 60 is not", func(g *gateConstants) { g.SettleMaxSeconds = 60 }, "settle_max_seconds"},
		{"closed fields are ignored", func(g *gateConstants) { g.ClosedMaxIdlePct, g.ClosedMaxConnectErrFrac = 77, 0.5 }, ""},
	} {
		// Both reports change together: the pair check refuses gates that differ.
		mut := func(r *overheadReport) { c.mut(&r.Gates) }
		v, err := ohrVerdict(t, mut, mut, false)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if c.field == "" {
			if !v.Publishable {
				t.Errorf("%s: %v", c.name, v.Unpublishable)
			}
			continue
		}
		if v.Publishable || !hasReason(v.Unpublishable, codeGateConstantsNotProtocol+": ") || !hasReason(v.Unpublishable, "gates."+c.field) {
			t.Errorf("%s: publishable %v reasons %v", c.name, v.Publishable, v.Unpublishable)
		}
	}
}

func ohrClosedVerdict(t *testing.T, mutOn, mutAA func(*overheadReport)) (overheadVerdict, error) {
	t.Helper()
	fo, fa := ohrFixedPair(t, nil, nil)
	on := ohrReport(overheadOnOff, "closed:64", ohrOnDeltas, make([]float64, 10))
	aa := ohrReport(overheadAA, "closed:64", ohrAADeltas, make([]float64, 10))
	if mutOn != nil {
		mutOn(&on)
	}
	if mutAA != nil {
		mutAA(&aa)
	}
	co, ca := ohrWrite(t, on, nil), ohrWrite(t, aa, nil)
	return ohrBuild(t, fo, fa, &co, &ca, ohrCal(t, 64), 3, false)
}

func TestClosedGateConstantsMustBeProtocol(t *testing.T) {
	for _, c := range []struct {
		name  string
		mut   func(*gateConstants)
		field string
	}{
		{"as collected", func(g *gateConstants) {}, ""},
		{"fixed fields are ignored", func(g *gateConstants) { g.FixedRateTolerance, g.FixedMaxDialErrors = 0.5, 9 }, ""},
		{"idle looser", func(g *gateConstants) { g.ClosedMaxIdlePct = 5 }, "closed_max_idle_pct"},
		{"idle stricter", func(g *gateConstants) { g.ClosedMaxIdlePct = 0.5 }, "closed_max_idle_pct"},
		{"connect errors looser", func(g *gateConstants) { g.ClosedMaxConnectErrFrac = 0.01 }, "closed_max_connect_error_frac"},
		{"steal looser", func(g *gateConstants) { g.StealLimitPct = 5 }, "steal_limit_pct"},
		{"settle_tw", func(g *gateConstants) { g.SettleTW = 5000 }, "settle_tw"},
		{"settle_max 60", func(g *gateConstants) { g.SettleMaxSeconds = 60 }, "settle_max_seconds"},
		{"settle_max 300", func(g *gateConstants) { g.SettleMaxSeconds = 300 }, ""},
	} {
		mut := func(r *overheadReport) { c.mut(&r.Gates) }
		v, err := ohrClosedVerdict(t, mut, mut)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if c.field == "" {
			if !v.Publishable {
				t.Errorf("%s: %v", c.name, v.Unpublishable)
			}
			continue
		}
		if v.Publishable || !hasReason(v.Unpublishable, "gates."+c.field) {
			t.Errorf("%s: publishable %v reasons %v", c.name, v.Publishable, v.Unpublishable)
		}
	}
}

func TestRecordedProtocolGatesDriftRefuses(t *testing.T) {
	for _, mut := range []func(*gateConstants){
		func(g *gateConstants) { g.FixedRateTolerance = 0.02 },
		func(g *gateConstants) { g.SettleMaxSeconds = 300 },
		func(g *gateConstants) { g.SettleTW = 1 },
	} {
		_, err := ohrVerdict(t, func(r *overheadReport) { mut(&r.ProtocolGates) }, nil, false)
		if err == nil || !strings.Contains(err.Error(), "have drifted") {
			t.Errorf("fixed: %v", err)
		}
	}
	if _, err := ohrClosedVerdict(t, nil, func(r *overheadReport) { r.ProtocolGates.ClosedMaxIdlePct = 2 }); err == nil || !strings.Contains(err.Error(), "have drifted") {
		t.Errorf("closed aa: %v", err)
	}
}

// ohrVerdictHosts builds a fixed-load verdict with its loss run, applying mut
// to the host record of every input (on-off, A/A, loss run and cost calibration). The TCP sysctls
// must be equal across inputs, so a start value is changed everywhere.
func ohrVerdictHosts(t *testing.T, mut func(*hostInfo)) (overheadVerdict, error) {
	t.Helper()
	onMut := func(r *overheadReport) { mut(&r.Provenance.Host) }
	fo, fa := ohrFixedPair(t, onMut, onMut)
	loss := ohrLossWith(t, func(r *rateSweepReport) { mut(&r.Provenance.Host) })
	cost := ohrCostWith(t, func(r *rateSweepReport) { mut(&r.Provenance.Host) })
	return ohrBuildLossCost(t, fo, fa, nil, nil, nil, loss, cost, 3, false)
}

func TestSysctlsMustBeUnchanged(t *testing.T) {
	type sysctl struct {
		name       string
		start, end func(*hostInfo) *string
	}
	sysctls := []sysctl{
		{"tcp_max_tw_buckets", func(h *hostInfo) *string { return &h.TCPMaxTWBuckets }, func(h *hostInfo) *string { return &h.TCPMaxTWBucketsEnd }},
		{"tcp_tw_reuse", func(h *hostInfo) *string { return &h.TCPTWReuse }, func(h *hostInfo) *string { return &h.TCPTWReuseEnd }},
		{"ip_local_port_range", func(h *hostInfo) *string { return &h.IPLocalPortRange }, func(h *hostInfo) *string { return &h.IPLocalPortRangeEnd }},
	}
	for _, s := range sysctls {
		for _, c := range []struct{ name, end string }{
			{"missing", ""},
			{"unavailable", "unavailable: read failed"},
			{"changed", "7"},
		} {
			for _, which := range []string{"onoff", "aa"} {
				mut := func(r *overheadReport) { *s.end(&r.Provenance.Host) = c.end }
				var mutOn, mutAA func(*overheadReport)
				if which == "onoff" {
					mutOn = mut
				} else {
					mutAA = mut
				}
				v, err := ohrVerdict(t, mutOn, mutAA, false)
				if err != nil {
					t.Errorf("%s/%s/%s: %v", s.name, c.name, which, err)
					continue
				}
				if v.Publishable || !hasReason(v.Unpublishable, codeSysctlChanged+": ") || !hasReason(v.Unpublishable, s.name+" was") {
					t.Errorf("%s/%s/%s: publishable %v reasons %v", s.name, c.name, which, v.Publishable, v.Unpublishable)
				}
			}
		}
		// An unavailable start value is as bad, even when the end matches it.
		v, err := ohrVerdictHosts(t, func(h *hostInfo) {
			*s.start(h) = "unavailable: x"
			*s.end(h) = "unavailable: x"
		})
		if err != nil || v.Publishable || !hasReason(v.Unpublishable, codeSysctlChanged+": ") {
			t.Errorf("%s unavailable at both ends: %v %v", s.name, err, v.Unpublishable)
		}
	}
}

func TestTWBucketsBelowProtocolFixedOnly(t *testing.T) {
	below := func(start, end string) func(*hostInfo) {
		return func(h *hostInfo) { h.TCPMaxTWBuckets, h.TCPMaxTWBucketsEnd = start, end }
	}
	// 2 * 1000 * 60 = 120000.
	for _, c := range []struct {
		name       string
		start, end string
		below      bool
	}{
		{"at the minimum", "120000", "120000", false},
		{"below at both", "119999", "119999", true},
		{"below at start only", "119999", "200000", true},
		{"below at end only", "200000", "119999", true},
		{"not a number", "lots", "lots", true},
	} {
		v, err := ohrVerdictHosts(t, below(c.start, c.end))
		if err != nil {
			t.Fatal(err)
		}
		if got := hasReason(v.Unpublishable, codeTWBucketsBelowProtocol+": "); got != c.below {
			t.Errorf("%s: below reason %v, want %v (%v)", c.name, got, c.below, v.Unpublishable)
		}
		if !c.below && !v.Publishable {
			t.Errorf("%s: %v", c.name, v.Unpublishable)
		}
	}
	// The floor is a fixed-load rule; a closed load only needs the value unchanged.
	h := hostInfo{TCPMaxTWBuckets: "100", TCPMaxTWBucketsEnd: "100", TCPTWReuse: "2", TCPTWReuseEnd: "2", IPLocalPortRange: "32768\t60999", IPLocalPortRangeEnd: "32768\t60999"}
	if rs := sysctlProblems("closed.json", h, loadSpec{Kind: loadClosed, Workers: 64}); len(rs) != 0 {
		t.Errorf("closed load with a small cap: %v", rs)
	}
	if rs := sysctlProblems("fixed.json", h, loadSpec{Kind: loadFixed, Rate: 1000}); !hasReason(rs, codeTWBucketsBelowProtocol+": ") {
		t.Errorf("fixed load with a small cap: %v", rs)
	}
}

func TestMinimumValidBlocksPerInput(t *testing.T) {
	// Each report requests the same number of blocks as the one it is paired with.
	trim := func(n int) func(*overheadReport) {
		return func(r *overheadReport) {
			r.Blocks = r.Blocks[:n]
			r.Requested = n
			if n%2 == 0 {
				ohrSetSeed(r, r.Seed) // keep the recorded orders the seed's
			}
			r.tally()
		}
	}
	aaN := func(n int) func(*overheadReport) {
		return func(r *overheadReport) { *r = ohrAAReport(n) }
	}
	// An A/A of 10 requested blocks with only valid of them valid.
	aaValid := func(valid int) func(*overheadReport) {
		return func(r *overheadReport) {
			*r = ohrAAReport(10)
			for i := valid; i < 10; i++ {
				ohrExcludeEnv(r, i)
			}
		}
	}
	for _, c := range []struct {
		name  string
		mutOn func(*overheadReport)
		mutAA func(*overheadReport)
		ok    bool
	}{
		{"on-off 6", trim(6), aaN(6), false},
		{"on-off 8", trim(8), aaN(8), true},
		{"aa 6", nil, aaValid(6), false},
		{"aa 8", nil, aaValid(8), true},
	} {
		v, err := ohrVerdict(t, c.mutOn, c.mutAA, false)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if v.Publishable != c.ok || hasReason(v.Unpublishable, codeTooFewValidBlocks+": ") == c.ok {
			t.Errorf("%s: publishable %v reasons %v", c.name, v.Publishable, v.Unpublishable)
		}
	}
	// Valid means valid after re-gating: a recorded-valid block that re-gates out does not count.
	v, err := ohrVerdict(t, func(r *overheadReport) {
		trim(8)(r)
		ohrArmByLabel(r, 0, "off").AttemptsPerSec = 500
	}, aaN(8), false)
	if err != nil || v.Publishable || !hasReason(v.Unpublishable, codeTooFewValidBlocks+": ") {
		t.Errorf("recorded 8, re-gated 7: %v %v", err, v.Unpublishable)
	}
}

func TestStatusImprovedIsUnpublishable(t *testing.T) {
	// A recorded exclusion with nothing to back it re-gates to valid.
	v, err := ohrVerdict(t, func(r *overheadReport) { r.Blocks[2].Status = blockInvalid }, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if v.Publishable || !hasReason(v.Unpublishable, codeBlockStatusImproved+": ") {
		t.Errorf("%v %v", v.Publishable, v.Unpublishable)
	}
}

func rankOf(s string) int { return statusRank(s) }

// TestRegateIsMonotone: for blocks collected under any constants no stricter
// than the protocol's, re-gating keeps every recorded reason, adds only
// reasons, and never gives a better status than the recorded one.
func TestRegateIsMonotone(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	codes := []string{codeSettleLimit, codeTWEndRead, codeNotSaturated, codeDaemonStart, codeDrainUnstable, codeSystemCPU, codeRateOffTarget, codeDialErrors, codeLoadNotDrained, "unknown_code"}
	proto := protocolGateConstants()
	for iter := 0; iter < 2000; iter++ {
		load := loadSpec{Kind: loadFixed, Rate: 1000}
		kind, mode := "fixed:1000", overheadOnOff
		if rng.Intn(2) == 0 {
			load = loadSpec{Kind: loadClosed, Workers: 64}
			kind = "closed:64"
		}
		if rng.Intn(2) == 0 {
			mode = overheadAA
		}
		rep := ohrReport(mode, kind, []float64{0.5, 0.5}, nil)
		b := rep.Blocks[0]
		b.Arms = append([]armResult{}, b.Arms...)
		for i := range b.Arms {
			a := &b.Arms[i]
			a.System.StealPctOfTotal = float64(rng.Intn(3)) * rng.Float64() * 6
			a.System.IdlePctOfTotal = rng.Float64() * 3
			a.AttemptsPerSec = 1000 * (0.95 + 0.1*rng.Float64())
			a.PreconnectErrors = uint64(rng.Intn(2))
			a.WindowAttempts = 1000
			a.ConnectErrors = uint64(rng.Intn(2))
			a.TotalPreconnectErrors = uint64(rng.Intn(2))
			if rng.Intn(4) == 0 {
				d := uint64(rng.Intn(3))
				a.TWOverflowDelta = &d
			}
			if rng.Intn(5) == 0 && a.Agent != nil {
				a.Agent.Loss.HookGap = int64(rng.Intn(3))
				a.Agent.ExitClean = rng.Intn(3) != 0
				a.Agent.DrainStable = rng.Intn(3) != 0
			}
			a.InvalidReasons = nil
			if rng.Intn(3) == 0 {
				code := codes[rng.Intn(len(codes))]
				a.InvalidReasons = []invalidReason{{Code: code, Arm: a.Label, AgentPresent: a.AgentPresent, Cause: reasonCause(code, a.AgentPresent)}}
			}
		}
		// Collected under constants no stricter than the protocol's.
		g := proto
		g.FixedRateTolerance += 0.04 * rng.Float64()
		g.ClosedMaxIdlePct += 3 * rng.Float64()
		g.ClosedMaxConnectErrFrac += 0.01 * rng.Float64()
		g.StealLimitPct += float64(rng.Intn(6))
		b.InvalidReasons = append(armReasons(b.Arms), blockGates(b.Arms, load, g)...)
		b.Status, b.Reason = classifyReasons(b.InvalidReasons, b.Arms, g.StealLimitPct)

		got, _ := regateBlock(b, nil, load, proto)
		if rankOf(got.Status) < rankOf(b.Status) {
			t.Fatalf("iter %d: status improved from %s to %s\nrecorded %+v\nrecomputed %+v", iter, b.Status, got.Status, b.InvalidReasons, got.InvalidReasons)
		}
		have := map[string]bool{}
		for _, r := range got.InvalidReasons {
			have[r.Code+"|"+r.Arm] = true
		}
		for _, r := range b.InvalidReasons {
			if !have[r.Code+"|"+r.Arm] {
				t.Fatalf("iter %d: recorded reason %s/%s dropped", iter, r.Code, r.Arm)
			}
		}
	}
}
