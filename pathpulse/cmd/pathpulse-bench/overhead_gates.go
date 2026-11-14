package main

// Block gates: checks that every arm of a block really ran the load it was
// meant to. A fixed-load arm that did not reach the target rate, or that had
// dial errors, and a closed-loop arm that was not saturated or lost dials,
// does not show what the agent costs. The gate is a pure function of the
// recorded arm fields, so the report can run it again over a written file.

import "math"

// Protocol gate values. Published runs use these; see docs/PROJECT_SCOPE.md
// "Performance" and the bench protocol (docs/benchmark-protocol.md, to be
// written).
const (
	// protocolFixedRateTolerance is how far a fixed-load arm's attempts per
	// second may be from the target rate, as a fraction of it.
	protocolFixedRateTolerance = 0.01
	// protocolFixedMaxDialErrors is the dial errors a fixed-load window may have.
	protocolFixedMaxDialErrors = 0
	// protocolClosedMaxIdlePct is the system idle, percent of total CPU, at or
	// above which a closed-loop arm without the agent is not saturated.
	protocolClosedMaxIdlePct = 1.0
	// protocolClosedMaxConnectErrFrac is the dial errors a closed-loop window
	// may have as a fraction of its attempts: none, as for a fixed load.
	protocolClosedMaxConnectErrFrac = 0.0
	// protocolStealLimitPct is the steal, percent of total CPU, over which a
	// block is excluded. Placeholder: the bench protocol fixes it from the VM
	// pilot before any published run.
	protocolStealLimitPct = 0.0
)

// gateConstants are the limits the gates apply, recorded in the report.
type gateConstants struct {
	FixedRateTolerance      float64 `json:"fixed_rate_tolerance"`
	FixedMaxDialErrors      uint64  `json:"fixed_max_dial_errors"`
	ClosedMaxIdlePct        float64 `json:"closed_max_idle_pct"`
	ClosedMaxConnectErrFrac float64 `json:"closed_max_connect_error_frac"`
	StealLimitPct           float64 `json:"steal_limit_pct"`
}

// protocolGateConstants returns the protocol values.
func protocolGateConstants() gateConstants {
	return gateConstants{
		FixedRateTolerance:      protocolFixedRateTolerance,
		FixedMaxDialErrors:      protocolFixedMaxDialErrors,
		ClosedMaxIdlePct:        protocolClosedMaxIdlePct,
		ClosedMaxConnectErrFrac: protocolClosedMaxConnectErrFrac,
		StealLimitPct:           protocolStealLimitPct,
	}
}

// gates returns the constants a collection run applies: the fixed-load limits
// are always the protocol's; the closed-loop and steal limits come from the
// flags, so plumbing runs on a host that cannot meet the protocol still work.
// The report records them next to the protocol values.
func (cfg overheadConfig) gates() gateConstants {
	g := protocolGateConstants()
	g.ClosedMaxIdlePct = cfg.MaxIdlePct
	g.ClosedMaxConnectErrFrac = cfg.MaxConnectErrFrac
	g.StealLimitPct = cfg.StealLimitPct
	return g
}

// calibrateGates are the gates a calibrate run applies. Idle and connect
// errors are what calibration measures, so those two limits are set beyond
// anything reachable; the arm's other checks and the steal limit still apply.
func (cfg overheadConfig) calibrateGates() gateConstants {
	g := cfg.gates()
	g.ClosedMaxIdlePct = 101
	g.ClosedMaxConnectErrFrac = 1
	return g
}

// blockGates returns the gate reasons for a block's arms under load. Every arm
// with a measured window is gated, even if it already has reasons, so an
// environmental failure after the window cannot hide an agent-caused one. An
// arm without a window is skipped if it already has reasons (it failed before
// its window, and its block's status should not change because the window
// never ran); with no reasons it gets gate_inputs_missing.
func blockGates(arms []armResult, load loadSpec, g gateConstants) []invalidReason {
	var out []invalidReason
	for i := range arms {
		a := &arms[i]
		if a.System == nil || a.WindowSeconds <= 0 {
			if len(a.InvalidReasons) == 0 {
				out = append(out, newInvalidReason(codeGateInputsMissing, a, "arm %s has no measured window to gate", a.Label))
			}
			continue
		}
		if load.Kind == loadClosed {
			out = append(out, closedGates(a, g)...)
		} else {
			out = append(out, fixedGates(a, load, g)...)
		}
	}
	return out
}

func fixedGates(a *armResult, load loadSpec, g gateConstants) []invalidReason {
	if load.Rate <= 0 {
		return []invalidReason{newInvalidReason(codeGateInputsMissing, a, "fixed load has no target rate")}
	}
	var out []invalidReason
	rate := float64(load.Rate)
	if math.Abs(a.AttemptsPerSec-rate) > g.FixedRateTolerance*rate {
		out = append(out, newInvalidReason(codeRateOffTarget, a, "arm %s made %.2f attempts/s against a target of %v, outside %.2f%%", a.Label, a.AttemptsPerSec, load.Rate, 100*g.FixedRateTolerance))
	}
	if n := a.PreconnectErrors + a.ConnectErrors; n > g.FixedMaxDialErrors {
		out = append(out, newInvalidReason(codeDialErrors, a, "arm %s had %d dial errors in the window (%d pre-connect), more than %d", a.Label, n, a.PreconnectErrors, g.FixedMaxDialErrors))
	}
	if a.TotalPreconnectErrors > 0 {
		out = append(out, newInvalidReason(codeDialErrors, a, "arm %s had %d pre-connect errors over the whole arm", a.Label, a.TotalPreconnectErrors))
	}
	return out
}

// closedGates checks a closed-loop arm's saturation: an arm without the agent
// must have system idle below the limit, and in every arm the window's dial
// errors must be at most the limit's fraction of its attempts. A load that
// left the CPU idle, or ran out of ports, does not show what the agent costs
// at saturation. Any pre-connect error over the whole arm is also a failure,
// as the treatment check subtracts them.
func closedGates(a *armResult, g gateConstants) []invalidReason {
	var out []invalidReason
	if !a.AgentPresent && a.System.IdlePctOfTotal >= g.ClosedMaxIdlePct {
		out = append(out, newInvalidReason(codeNotSaturated, a, "%s-arm idle %.1f%% is not below the limit %v", a.Label, a.System.IdlePctOfTotal, g.ClosedMaxIdlePct))
	}
	if f := a.errorFraction(); f > g.ClosedMaxConnectErrFrac {
		out = append(out, newInvalidReason(codeDialErrors, a, "connect errors %.1f%% in arm %s exceed the limit %v (port exhaustion?)", 100*f, a.Label, g.ClosedMaxConnectErrFrac))
	}
	if a.TotalPreconnectErrors > 0 {
		out = append(out, newInvalidReason(codeDialErrors, a, "arm %s had %d pre-connect errors over the whole arm", a.Label, a.TotalPreconnectErrors))
	}
	return out
}

// stealArms returns the labels of the arms whose steal is over limitPct.
func stealArms(arms []armResult, limitPct float64) []string {
	var out []string
	for _, a := range arms {
		if a.System != nil && a.System.StealPctOfTotal > limitPct {
			out = append(out, a.Label)
		}
	}
	return out
}

// rateParity is a fixed-load block's rate difference between its arms and the
// CPU bias it could cause. Both bounds are in % of one CPU, the unit of the
// busy delta, from the reference arm's system busy: the off arm, or arm a in
// an A/A block.
type rateParity struct {
	// OnMinusOff is the attempts per second of the on arm minus the off arm.
	OnMinusOff *float64 `json:"attempts_per_sec_on_minus_off,omitempty"`
	// BMinusA is the same for an A/A block, arm b minus arm a.
	BMinusA *float64 `json:"attempts_per_sec_b_minus_a,omitempty"`
	// RateBiasBoundPct is |difference| / R * reference busy: the most a
	// rate mismatch could move the CPU delta.
	RateBiasBoundPct *float64 `json:"rate_bias_bound_pct,omitempty"`
	// OnRateShortfallPct is max(0, (off - on) / R) * reference busy: the
	// part of the bias that flatters the agent. It is 0 for an A/A block.
	OnRateShortfallPct *float64 `json:"on_rate_shortfall_pct,omitempty"`
}

// blockRateParity computes the rate parity of a fixed-load block. It returns
// the zero value when the load is not fixed or either arm lacks a window.
func blockRateParity(arms []armResult, load loadSpec) rateParity {
	if load.Kind == loadClosed || load.Rate <= 0 {
		return rateParity{}
	}
	find := func(label string) *armResult {
		for i := range arms {
			if arms[i].Label == label {
				return &arms[i]
			}
		}
		return nil
	}
	measured := func(a *armResult) bool { return a != nil && a.System != nil && a.WindowSeconds > 0 }
	rate := float64(load.Rate)

	if on, off := find("on"), find("off"); measured(on) && measured(off) {
		d := on.AttemptsPerSec - off.AttemptsPerSec
		bias := math.Abs(d) / rate * off.System.BusyPct
		short := math.Max(0, (off.AttemptsPerSec-on.AttemptsPerSec)/rate) * off.System.BusyPct
		return rateParity{OnMinusOff: &d, RateBiasBoundPct: &bias, OnRateShortfallPct: &short}
	}
	if a, b := find("a"), find("b"); measured(a) && measured(b) {
		d := b.AttemptsPerSec - a.AttemptsPerSec
		bias := math.Abs(d) / rate * a.System.BusyPct
		short := 0.0
		return rateParity{BMinusA: &d, RateBiasBoundPct: &bias, OnRateShortfallPct: &short}
	}
	return rateParity{}
}
