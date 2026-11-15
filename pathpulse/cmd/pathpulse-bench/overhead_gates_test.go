package main

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"testing"
)

// gateArm is a measured arm at the given attempts per second.
func gateArm(label string, agent bool, rate float64) armResult {
	noOverflow := uint64(0)
	return armResult{
		Label:          label,
		AgentPresent:   agent,
		InvalidReasons: []invalidReason{},
		System:         &sysCPU{BusyPct: 10, IdlePctOfTotal: 50},
		WindowSeconds:  30,
		WindowAttempts: uint64(rate * 30),
		AttemptsPerSec: rate,
		twDeltas:       twDeltas{TWOverflowDelta: &noOverflow},
	}
}

var fixed1000 = loadSpec{Kind: loadFixed, Rate: 1000}

func TestFixedRateToleranceEdges(t *testing.T) {
	g := protocolGateConstants()
	for _, tt := range []struct {
		rate float64
		trip bool
	}{{990, false}, {1000, false}, {1010, false}, {1010.1, true}, {989.9, true}, {0, true}} {
		got := blockGates([]armResult{gateArm("off", false, tt.rate)}, fixed1000, g)
		if tripped := hasCoded(got, codeRateOffTarget, causeEnvironment); tripped != tt.trip {
			t.Errorf("rate %v: rate_off_target = %v, want %v (%v)", tt.rate, tripped, tt.trip, got)
		}
	}
}

func TestFixedDialErrors(t *testing.T) {
	g := protocolGateConstants()
	window := gateArm("off", false, 1000)
	window.ConnectErrors = 1
	if got := blockGates([]armResult{window}, fixed1000, g); !hasCoded(got, codeDialErrors, causeEnvironment) {
		t.Errorf("window connect error: %v", got)
	}
	window = gateArm("off", false, 1000)
	window.PreconnectErrors = 1
	if got := blockGates([]armResult{window}, fixed1000, g); !hasCoded(got, codeDialErrors, causeEnvironment) {
		t.Errorf("window pre-connect error: %v", got)
	}
	whole := gateArm("on", true, 1000)
	whole.TotalPreconnectErrors = 1
	if got := blockGates([]armResult{whole}, fixed1000, g); !hasCoded(got, codeDialErrors, causeAgent) {
		t.Errorf("whole-arm pre-connect error on an on arm: %v", got)
	}
	if got := blockGates([]armResult{gateArm("on", true, 1000)}, fixed1000, g); len(got) != 0 {
		t.Errorf("clean arm: %v", got)
	}
}

func TestClosedGates(t *testing.T) {
	g := protocolGateConstants()
	g.ClosedMaxIdlePct, g.ClosedMaxConnectErrFrac = 5, 0.1
	closed := loadSpec{Kind: loadClosed, Workers: 4}

	idle := gateArm("off", false, 500)
	idle.System.IdlePctOfTotal = 5
	if got := blockGates([]armResult{idle}, closed, g); !hasCoded(got, codeNotSaturated, causeEnvironment) {
		t.Errorf("idle at the limit: %v", got)
	}
	idle.System.IdlePctOfTotal = 4.9
	if got := blockGates([]armResult{idle}, closed, g); len(got) != 0 {
		t.Errorf("idle under the limit: %v", got)
	}
	onIdle := gateArm("on", true, 500)
	onIdle.System.IdlePctOfTotal = 90
	if got := blockGates([]armResult{onIdle}, closed, g); len(got) != 0 {
		t.Errorf("on arm idle is not checked: %v", got)
	}

	errs := gateArm("off", false, 500)
	errs.System.IdlePctOfTotal = 1
	errs.ConnectErrors = errs.WindowAttempts / 10
	if got := blockGates([]armResult{errs}, closed, g); len(got) != 0 {
		t.Errorf("errors exactly at the fraction: %v", got)
	}
	errs.ConnectErrors++
	if got := blockGates([]armResult{errs}, closed, g); !hasCoded(got, codeDialErrors, causeEnvironment) {
		t.Errorf("errors over the fraction: %v", got)
	}

	whole := gateArm("on", true, 500)
	whole.TotalPreconnectErrors = 1
	if got := blockGates([]armResult{whole}, closed, g); !hasCoded(got, codeDialErrors, causeAgent) {
		t.Errorf("whole-arm pre-connect error, closed: %v", got)
	}
	// A fixed-load rate is not checked against a closed load.
	lowRate := gateArm("off", false, 1)
	lowRate.System.IdlePctOfTotal = 1
	if got := blockGates([]armResult{lowRate}, closed, g); len(got) != 0 {
		t.Errorf("closed load rate-gated: %v", got)
	}
}

func TestGatesOnRateShortfallByArm(t *testing.T) {
	g := protocolGateConstants()
	on, off := gateArm("on", true, 900), gateArm("off", false, 1000)
	reasons := blockGates([]armResult{on, off}, fixed1000, g)
	if status, _ := classifyReasons(reasons, []armResult{on, off}, 5); status != blockInvalid || !hasCoded(reasons, codeRateOffTarget, causeAgent) {
		t.Errorf("on arm short: %s %v", status, reasons)
	}
	on, off = gateArm("on", true, 1000), gateArm("off", false, 900)
	reasons = blockGates([]armResult{on, off}, fixed1000, g)
	if status, _ := classifyReasons(reasons, []armResult{on, off}, 5); status != blockExcludedEnvironment || !hasCoded(reasons, codeRateOffTarget, causeEnvironment) {
		t.Errorf("off arm short: %s %v", status, reasons)
	}
	a, b := gateArm("a", false, 1000), gateArm("b", false, 900)
	reasons = blockGates([]armResult{a, b}, fixed1000, g)
	if status, _ := classifyReasons(reasons, []armResult{a, b}, 5); status != blockExcludedEnvironment || !hasCoded(reasons, codeRateOffTarget, causeEnvironment) {
		t.Errorf("A/A arm short: %s %v", status, reasons)
	}
}

func TestGateInputsMissingAndSkippedArms(t *testing.T) {
	g := protocolGateConstants()
	missing := armResult{Label: "off", InvalidReasons: []invalidReason{}}
	got := blockGates([]armResult{missing}, fixed1000, g)
	if len(got) != 1 || !hasCoded(got, codeGateInputsMissing, causeHarness) {
		t.Errorf("no window: %v", got)
	}
	noSystem := gateArm("on", true, 1000)
	noSystem.System = nil
	if got := blockGates([]armResult{noSystem}, loadSpec{Kind: loadClosed, Workers: 2}, g); !hasCoded(got, codeGateInputsMissing, causeHarness) {
		t.Errorf("closed, no system: %v", got)
	}
	if got := blockGates([]armResult{gateArm("on", true, 1000)}, loadSpec{Kind: loadFixed}, g); !hasCoded(got, codeGateInputsMissing, causeHarness) {
		t.Errorf("fixed, no rate: %v", got)
	}

	// An arm that failed before its window is skipped, so an environmental
	// block stays excluded_environment and is not flipped to invalid.
	failed := armResult{Label: "off", InvalidReasons: []invalidReason{}}
	failed.invalidate(codeSettleLimit, "tw high")
	if got := blockGates([]armResult{failed}, fixed1000, g); len(got) != 0 {
		t.Errorf("arm with a reason was gated: %v", got)
	}
	reasons := append(armReasons([]armResult{failed}), blockGates([]armResult{failed}, fixed1000, g)...)
	if status, _ := classifyReasons(reasons, []armResult{failed}, 5); status != blockExcludedEnvironment {
		t.Errorf("status = %s, want excluded_environment", status)
	}

	// An arm whose window ran is gated even with an environmental reason from
	// after the window, so the reason cannot hide an agent-caused shortfall.
	late := gateArm("on", true, 980)
	late.invalidate(codeTWEndRead, "read failed")
	got = blockGates([]armResult{late}, fixed1000, g)
	if !hasCoded(got, codeRateOffTarget, causeAgent) {
		t.Fatalf("measured arm with a prior reason not gated: %v", got)
	}
	reasons = append(armReasons([]armResult{late}), got...)
	if status, _ := classifyReasons(reasons, []armResult{late}, 5); status != blockInvalid {
		t.Errorf("status = %s, want invalid", status)
	}
}

func TestStealTriggeredBy(t *testing.T) {
	arms := []armResult{gateArm("a", false, 1000), gateArm("b", false, 1000)}
	arms[0].System.StealPctOfTotal = 6
	if got := stealArms(arms, 5); len(got) != 1 || got[0] != "a" {
		t.Errorf("steal arms = %v", got)
	}
	arms[1].System.StealPctOfTotal = 5.5
	if got := stealArms(arms, 5); len(got) != 2 {
		t.Errorf("steal arms = %v", got)
	}
	arms[0].System.StealPctOfTotal = 5
	if got := stealArms(arms, 5); len(got) != 1 || got[0] != "b" {
		t.Errorf("at the limit is not over: %v", got)
	}
}

func TestRunBlockRecordsStealTriggeredBy(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.sysScript = []cpuTimes{
		cpuWith(100, 50, 100, 0), cpuWith(200, 100, 200, 50),
		cpuWith(100, 50, 100, 0), cpuWith(200, 100, 200, 0),
	}
	b, err := runBlock(context.Background(), h.env(), testOverheadConfig(t, overheadAA), 0, [2]string{"a", "b"})
	if err != nil {
		t.Fatal(err)
	}
	if b.Status != blockExcludedSteal || len(b.StealTriggeredBy) != 1 || b.StealTriggeredBy[0] != "a" {
		t.Errorf("status %s steal_triggered_by %v (%s)", b.Status, b.StealTriggeredBy, b.Reason)
	}
}

func TestRateParityArithmetic(t *testing.T) {
	near := func(got *float64, want float64) bool { return got != nil && math.Abs(*got-want) < 1e-12 }
	on, off := gateArm("on", true, 990), gateArm("off", false, 1005)
	off.System.BusyPct = 20
	p := blockRateParity([]armResult{on, off}, fixed1000)
	// delta -15 attempts/s; 15/1000 x 20 = 0.3; the shortfall is the same.
	if !near(p.OnMinusOff, -15) || !near(p.RateBiasBoundPct, 0.3) || !near(p.OnRateShortfallPct, 0.3) || p.BMinusA != nil {
		t.Errorf("on slower: %+v", p)
	}
	on.AttemptsPerSec = 1010
	p = blockRateParity([]armResult{off, on}, fixed1000)
	// on is faster by 5: the bias bound is 5/1000 x 20 = 0.1 and the shortfall is 0.
	if !near(p.OnMinusOff, 5) || !near(p.RateBiasBoundPct, 0.1) || !near(p.OnRateShortfallPct, 0) {
		t.Errorf("on faster: %+v", p)
	}
	a, b := gateArm("a", false, 1000), gateArm("b", false, 980)
	a.System.BusyPct = 12
	p = blockRateParity([]armResult{b, a}, fixed1000)
	// A/A: b minus a = -20; the reference is arm a's busy, 20/1000 x 12 = 0.24.
	if !near(p.BMinusA, -20) || !near(p.RateBiasBoundPct, 0.24) || !near(p.OnRateShortfallPct, 0) || p.OnMinusOff != nil {
		t.Errorf("A/A: %+v", p)
	}
	if p := blockRateParity([]armResult{on, off}, loadSpec{Kind: loadClosed, Workers: 2}); p != (rateParity{}) {
		t.Errorf("closed load: %+v", p)
	}
	off.System = nil
	if p := blockRateParity([]armResult{on, off}, fixed1000); p != (rateParity{}) {
		t.Errorf("unmeasured arm: %+v", p)
	}
}

func TestReportRecordsGates(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	cfg := testOverheadConfig(t, overheadAA)
	cfg.StealLimitPct = 7
	if _, err := runOverhead(context.Background(), h.env(), cfg); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(cfg.Out)
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Gates         gateConstants    `json:"gates"`
		ProtocolGates gateConstants    `json:"protocol_gates"`
		Blocks        []map[string]any `json:"blocks"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	want := protocolGateConstants()
	// A fixed load leaves the closed-loop flags at their zero values.
	want.StealLimitPct, want.ClosedMaxIdlePct = 7, 0
	want.SettleTW, want.SettleMaxSeconds = cfg.SettleTW, cfg.SettleMax.Seconds()
	if raw.Gates != want {
		t.Errorf("gates = %+v, want %+v", raw.Gates, want)
	}
	if raw.ProtocolGates != protocolGateConstants() {
		t.Errorf("protocol_gates = %+v", raw.ProtocolGates)
	}
	if p := protocolGateConstants(); p.FixedRateTolerance != 0.01 || p.FixedMaxDialErrors != 0 || p.ClosedMaxIdlePct != 1.0 {
		t.Errorf("protocol constants = %+v", p)
	}
	if len(raw.Blocks) != 2 {
		t.Fatalf("blocks = %d", len(raw.Blocks))
	}
	blk := raw.Blocks[0]
	if blk["status"] != blockValid || blk["attempts_per_sec_b_minus_a"] != float64(0) || blk["rate_bias_bound_pct"] != float64(0) || blk["on_rate_shortfall_pct"] != float64(0) {
		t.Errorf("block = %v", blk)
	}
	if _, ok := blk["attempts_per_sec_on_minus_off"]; ok {
		t.Error("A/A block has an on-minus-off field")
	}
}

func TestCollectionGatesUseFlagsForClosedAndSteal(t *testing.T) {
	cfg := overheadConfig{MaxIdlePct: 9, MaxConnectErrFrac: 0.3, StealLimitPct: 4}
	g := cfg.gates()
	p := protocolGateConstants()
	if g.FixedRateTolerance != p.FixedRateTolerance || g.FixedMaxDialErrors != p.FixedMaxDialErrors {
		t.Errorf("fixed constants are not the protocol's: %+v", g)
	}
	if g.ClosedMaxIdlePct != 9 || g.ClosedMaxConnectErrFrac != 0.3 || g.StealLimitPct != 4 {
		t.Errorf("flag constants = %+v", g)
	}
}

func TestCalibrateKeepsIdleAndErrorsMeasurable(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.loadErr = 1
	h.sysScript = armScript(500)
	cfg := closedCfg(t)
	cfg.Mode = overheadCalibrate
	cfg.Workers = []int{2}
	cfg.Blocks = 1
	rep, err := runCalibrate(context.Background(), h.env(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Runs) != 1 || rep.Runs[0].Status != blockValid {
		t.Errorf("run = %+v, want valid with high idle and connect errors", rep.Runs)
	}
	if rep.ProtocolGates != protocolGateConstants() {
		t.Errorf("protocol gates = %+v", rep.ProtocolGates)
	}
}
