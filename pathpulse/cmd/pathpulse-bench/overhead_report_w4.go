package main

// The W4 bound. At the fixed rate the claim rule lets some agent work go
// undone and says only that it is reported: state_change recursion misses (a
// close the agent never saw), skipped retransmit runs, ring and queue drops,
// lost outcomes. Work that was not done flatters the agent's CPU cost, so each
// such event is priced and the total is added to the upper bound the budget
// decision uses:
//
//	w4_bound_pct = 100 x (sum over programs p of misses_p x c_p  +  L x c_e) / T_window_ns
//
//	misses_p  the kernel's recursion misses of program p over the on arm's outer
//	          bracket (daemon start to drained), which is longer than the CPU
//	          window and so conservative
//	c_p       run_time_ns / run_cnt of program p, from a calibration run
//	L         events the agent never processed: stale_outcome_lost + ring drops
//	          (started and retransmit reservations, outcome_dropped) +
//	          go_queue_overflow + skipped retransmit runs
//	c_e       agent CPU ns per processed event, from the same calibration (it
//	          includes the daemon's fixed costs, so it is conservative)
//	T_window  the arm's CPU window, in ns
//
// The unit is "percent of one CPU summed across CPUs", the unit of the CPU
// headline. The bound is the mean over the valid blocks, as the rate shortfall
// adjustment is, and the crossover weights its two order groups equally, as it
// does the rate adjustment. It is a separate recorded term: adjusted = ci_high +
// rate_shortfall_adjustment_pct + w4_bound_pct, and it is never folded into the
// rate adjustment.
//
// The costs come from --bpf-cost-calibration: a complete rate-sweep report
// taken with kernel.bpf_stats_enabled=1, on the same host and boot, at the
// fixed on-off rate, with the shipped daemon. bpf_stats_enabled adds cost to
// every program run, which can only raise c_p. A result without that report
// has no W4 bound and is unpublishable.

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
)

// roleBPFCost is the cost calibration's role in inputs[].
const roleBPFCost = "bpf-cost-calibration"

// Unpublishable reason codes owned by this file.
const (
	// codeW4CalibrationMissing is a fixed-load result with no --bpf-cost-calibration.
	codeW4CalibrationMissing = "w4_calibration_missing"
	// codeW4CalibrationInvalid is a cost calibration that cannot price the work
	// the result left undone.
	codeW4CalibrationInvalid = "w4_calibration_invalid"
)

// w4Programs are the agent's BPF programs, in the names /metrics uses.
var w4Programs = []string{"connect_entry", "connect_exit", "state_change", "state_change_b", "retransmit"}

// bpfCostInput is a loaded complete rate-sweep report used as the cost
// calibration.
type bpfCostInput struct {
	Path string
	Raw  []byte
	Rep  rateSweepReport
}

// loadBPFCostInput reads a rate-sweep report of the current schema.
func loadBPFCostInput(path string) (bpfCostInput, error) {
	r, err := loadReport(path)
	if err != nil {
		return bpfCostInput{}, err
	}
	if r.Mode != "rate-sweep" {
		return bpfCostInput{}, fmt.Errorf("%s: mode %q is not a rate-sweep report", path, r.Mode)
	}
	if err := probeSchemaVersion(path, r.Raw, rateSweepSchemaVersion); err != nil {
		return bpfCostInput{}, err
	}
	c := bpfCostInput{Path: path, Raw: r.Raw}
	if err := json.Unmarshal(r.Raw, &c.Rep); err != nil {
		return bpfCostInput{}, fmt.Errorf("decode rate-sweep report %s: %w", path, err)
	}
	return c, nil
}

// asOverheadInput presents the calibration's identity fields to the checks
// written for overhead inputs.
func (c bpfCostInput) asOverheadInput() overheadInput {
	return overheadInput{Path: c.Path, Raw: c.Raw, Rep: overheadReport{reportHeader: c.Rep.reportHeader, Mode: c.Rep.Mode}}
}

// bpfCostRefusals lists why the cost calibration cannot be used with this
// fixed on-off report: it is not a complete, non-quick rate-sweep, or it ran on
// another kernel or preempt mode.
func bpfCostRefusals(c bpfCostInput, fixed overheadInput) []string {
	var out []string
	if !c.Rep.Complete {
		out = append(out, c.Path+": the cost calibration report is not complete")
	}
	if c.Rep.Mode != "rate-sweep" {
		out = append(out, fmt.Sprintf("%s: mode is %q, want \"rate-sweep\"", c.Path, c.Rep.Mode))
	}
	if c.Rep.Quick {
		out = append(out, c.Path+": the cost calibration was taken with --quick, which is a correctness check and never a result")
	}
	a, b := c.Rep.Provenance.Host, fixed.Rep.Provenance.Host
	if a.KernelRelease != b.KernelRelease {
		out = append(out, fmt.Sprintf("%s: kernel release %q differs from the on-off report's %q: a program's cost is the kernel's", c.Path, a.KernelRelease, b.KernelRelease))
	}
	if a.PreemptMode != b.PreemptMode {
		out = append(out, fmt.Sprintf("%s: preempt mode %q differs from the on-off report's %q", c.Path, a.PreemptMode, b.PreemptMode))
	}
	return out
}

// bpfCosts are the per-unit costs the calibration measured.
type bpfCosts struct {
	RatePerSec int `json:"rate_per_sec"`
	Repeats    int `json:"repeats"`
	// ProgramNS is c_p by program: run_time_ns / run_cnt, nil for a program
	// that recorded no runs (its cost is unknown).
	ProgramNS   map[string]*float64 `json:"program_ns_per_run"`
	ProgramRuns map[string]uint64   `json:"program_runs"`
	// EventNS is c_e: agent CPU ns per processed event.
	EventNS    float64 `json:"agent_ns_per_event"`
	Events     uint64  `json:"events_processed"`
	AgentCPUNS float64 `json:"agent_cpu_ns"`
}

// bpfCostsFor derives the costs from the report's point at rate, over every
// repeat's steady phase. A non-empty reason says the report cannot price.
func bpfCostsFor(c bpfCostInput, rate int) (bpfCosts, string) {
	out := bpfCosts{RatePerSec: rate, ProgramNS: map[string]*float64{}, ProgramRuns: map[string]uint64{}}
	if v := c.Rep.Provenance.Host.BPFStatsEnabled; v != "1" {
		return out, fmt.Sprintf("bpf_stats_enabled is %q, not \"1\": the run times were not collected", v)
	}
	var idx []int
	for i, p := range c.Rep.Points {
		if p.TargetRatePerSec == rate {
			idx = append(idx, i)
		}
	}
	switch {
	case len(idx) == 0:
		return out, fmt.Sprintf("the calibration has no point at the fixed rate %d/s", rate)
	case len(idx) > 1:
		return out, fmt.Sprintf("the calibration has %d points at %d/s, want one", len(idx), rate)
	}
	runs := c.Rep.Points[idx[0]].Runs
	if len(runs) == 0 {
		return out, fmt.Sprintf("the calibration's point at %d/s has no repeats", rate)
	}
	out.Repeats = len(runs)
	timeNS := map[string]uint64{}
	for _, r := range runs {
		who := fmt.Sprintf("repeat %d", r.RunIndex)
		if r.MetricsInnerPre == nil || r.MetricsInnerPost == nil {
			return out, who + " has no inner /metrics snapshots"
		}
		if en, ok := r.MetricsInnerPost["bpf_stats_enabled"]; !ok || en != 1 {
			return out, who + " recorded no bpf_stats_enabled=1 in its /metrics"
		}
		for _, p := range w4Programs {
			t, err := counterDelta(r.MetricsInnerPre, r.MetricsInnerPost, "bpf_run_time_ns_"+p)
			if err != nil {
				return out, fmt.Sprintf("%s: %v", who, err)
			}
			n, err := counterDelta(r.MetricsInnerPre, r.MetricsInnerPost, "bpf_run_cnt_"+p)
			if err != nil {
				return out, fmt.Sprintf("%s: %v", who, err)
			}
			timeNS[p] += uint64(t)
			out.ProgramRuns[p] += uint64(n)
		}
		ev, err := counterDelta(r.MetricsInnerPre, r.MetricsInnerPost, "go_events_processed")
		if err != nil {
			return out, fmt.Sprintf("%s: %v", who, err)
		}
		secs := r.SteadyMeasuredSeconds
		pct := r.AgentProcessCPUPctMean
		if !(secs > 0) || math.IsInf(secs, 0) || math.IsNaN(pct) || math.IsInf(pct, 0) || pct < 0 {
			return out, fmt.Sprintf("%s has steady_measured_seconds %v and agent_process_cpu_pct_mean %v", who, secs, pct)
		}
		out.Events += uint64(ev)
		out.AgentCPUNS += pct / 100 * secs * 1e9
	}
	for _, p := range w4Programs {
		if n := out.ProgramRuns[p]; n > 0 {
			v := float64(timeNS[p]) / float64(n)
			out.ProgramNS[p] = &v
		} else {
			out.ProgramNS[p] = nil
		}
	}
	for _, p := range []string{"connect_entry", "connect_exit"} {
		if out.ProgramNS[p] == nil {
			return out, fmt.Sprintf("the calibration recorded no %s runs, so its load did not exercise the agent", p)
		}
	}
	if out.Events == 0 {
		return out, "the calibration's agent processed no events, so the cost per event is undefined"
	}
	out.EventNS = out.AgentCPUNS / float64(out.Events)
	if math.IsNaN(out.EventNS) || math.IsInf(out.EventNS, 0) {
		return out, "the cost per event is not finite"
	}
	return out, ""
}

// w4Block is one valid block's bound with its terms.
type w4Block struct {
	Block         int      `json:"block"`
	Order         []string `json:"order"`
	WindowSeconds float64  `json:"window_seconds"`
	// MissesByProgram are the recursion misses over the outer bracket.
	MissesByProgram map[string]int64 `json:"recursion_misses_by_program"`
	MissCostNS      float64          `json:"misses_cost_ns"`
	// LostEvents is L and its parts.
	LostEvents  int64            `json:"lost_events"`
	LostByKind  map[string]int64 `json:"lost_events_by_kind"`
	LostCostNS  float64          `json:"lost_events_cost_ns"`
	BoundPct    float64          `json:"bound_pct"`
	NotComputed string           `json:"not_computed,omitempty"`
}

// W4 statuses.
const (
	w4Computed = "computed"
	// w4NoCalibration: no --bpf-cost-calibration was given.
	w4NoCalibration = "calibration_missing"
	// w4BadCalibration: the calibration cannot price this result.
	w4BadCalibration = "calibration_invalid"
	// w4NoInputs: a valid block lacks a measure the bound reads.
	w4NoInputs = "inputs_missing"
)

// w4Result is the W4 bound of a fixed on-off input. BoundPct is 0 unless the
// status is computed; every other status is unpublishable.
type w4Result struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	// BoundPct is the mean over the valid blocks.
	BoundPct float64      `json:"bound_pct"`
	Formula  string       `json:"formula"`
	Costs    *bpfCosts    `json:"costs,omitempty"`
	Input    *inputRecord `json:"calibration_input,omitempty"`
	Blocks   []w4Block    `json:"blocks"`
	// The per-order-group sums and counts, as rateAdjustment keeps them: the
	// crossover weights the two groups equally.
	SumTestFirst  float64 `json:"sum_test_first"`
	SumTestSecond float64 `json:"sum_test_second"`
	NTestFirst    int     `json:"n_test_first"`
	NTestSecond   int     `json:"n_test_second"`
}

const w4Formula = "100 x (sum_p misses_p x c_p + L x c_e) / T_window_ns; misses over the outer bracket, L = stale_outcome_lost + ring drops + go_queue_overflow + retransmit recursion misses"

// reason is the unpublishable reason this result raises, or "".
func (w w4Result) reason() string {
	switch w.Status {
	case w4Computed:
		return ""
	case w4NoCalibration:
		return fmt.Sprintf("%s: no --bpf-cost-calibration was given: the work the agent left undone cannot be priced, so the CPU bound has no W4 term", codeW4CalibrationMissing)
	case w4NoInputs:
		return fmt.Sprintf("%s: %s", codeAgentInputsMissing, w.Reason)
	}
	return fmt.Sprintf("%s: %s", codeW4CalibrationInvalid, w.Reason)
}

// w4BoundFor computes the bound of a re-gated fixed on-off input from its valid
// blocks. costs is nil when no calibration was given; costReason, when set,
// says the calibration cannot price (it wins over costs).
func w4BoundFor(in overheadInput, costs *bpfCosts, costReason string, calIn *inputRecord) w4Result {
	res := w4Result{Formula: w4Formula, Blocks: []w4Block{}, Input: calIn}
	switch {
	case costs == nil && costReason == "":
		res.Status = w4NoCalibration
		return res
	case costReason != "":
		res.Status, res.Reason = w4BadCalibration, costReason
		return res
	}
	res.Costs = costs
	var sum float64
	n := 0
	for _, b := range in.Rep.Blocks {
		if b.Status != blockValid {
			continue
		}
		blk, why := w4BlockBound(b, costs)
		if why != "" {
			res.Status, res.Reason = w4NoInputs, fmt.Sprintf("%s block %d: %s", in.Path, b.Index, why)
			res.Blocks = nil
			return res
		}
		res.Blocks = append(res.Blocks, blk)
		sum += blk.BoundPct
		n++
		switch first, ok := orderTestFirst(b.Order); {
		case !ok:
			// A bad order is the rate adjustment's refusal; here the block is in
			// neither group.
		case first:
			res.SumTestFirst += blk.BoundPct
			res.NTestFirst++
		default:
			res.SumTestSecond += blk.BoundPct
			res.NTestSecond++
		}
	}
	res.Status = w4Computed
	if n > 0 {
		res.BoundPct = sum / float64(n)
	}
	return res
}

// w4BlockBound prices one valid block's on arm. why is non-empty when the arm
// lacks a measure.
func w4BlockBound(b overheadBlock, costs *bpfCosts) (w4Block, string) {
	var on *armResult
	for i := range b.Arms {
		if b.Arms[i].AgentPresent && b.Arms[i].Agent != nil {
			on = &b.Arms[i]
		}
	}
	if on == nil {
		return w4Block{}, "no on arm agent record"
	}
	if !(on.WindowSeconds > 0) {
		return w4Block{}, "no measured window"
	}
	g := agentGateReasons(kindFixedBlock, agentRecordForArm(on.Agent, on.GroundTruthCPU))
	blk := w4Block{
		Block: b.Index, Order: b.Order, WindowSeconds: on.WindowSeconds,
		MissesByProgram: map[string]int64{}, LostByKind: map[string]int64{},
	}
	if !on.Agent.Recursion.Available {
		return w4Block{}, "no recursion counters"
	}
	r := on.Agent.Recursion
	for p, m := range map[string]int64{
		"connect_entry": r.MissesConnectEntry, "connect_exit": r.MissesConnectExit, "state_change": r.MissesStateChange,
		"state_change_b": r.MissesStateChangeB, "retransmit": r.MissesRetransmit,
	} {
		blk.MissesByProgram[p] = m
	}
	var need []string
	for _, p := range w4Programs {
		m := blk.MissesByProgram[p]
		if m < 0 {
			return w4Block{}, fmt.Sprintf("recursion misses of %s are %d", p, m)
		}
		if m == 0 {
			continue
		}
		c := costs.ProgramNS[p]
		if c == nil {
			need = append(need, p)
			continue
		}
		blk.MissCostNS += float64(m) * *c
	}
	if len(need) > 0 {
		return w4Block{}, fmt.Sprintf("the arm missed %s, and the calibration recorded no runs of it to price them", strings.Join(need, ", "))
	}
	for _, item := range []struct{ kind, key string }{
		{"stale_outcome_lost", statStaleOutcomeLost}, {"ring_drops", itemRingDrops}, {"go_queue_overflow", itemQueueOverflow},
	} {
		v, ok := g.Measures[item.key]
		if !ok {
			return w4Block{}, fmt.Sprintf("the arm's record lacks %s", item.key)
		}
		if v < 0 {
			return w4Block{}, fmt.Sprintf("%s is %d", item.key, v)
		}
		blk.LostByKind[item.kind] = v
		blk.LostEvents += v
	}
	blk.LostByKind["retransmit_recursion_misses"] = r.MissesRetransmit
	blk.LostEvents += r.MissesRetransmit
	blk.LostCostNS = float64(blk.LostEvents) * costs.EventNS
	blk.BoundPct = 100 * (blk.MissCostNS + blk.LostCostNS) / (on.WindowSeconds * 1e9)
	if math.IsNaN(blk.BoundPct) || math.IsInf(blk.BoundPct, 0) || blk.BoundPct < 0 {
		return w4Block{}, fmt.Sprintf("the bound is %v", blk.BoundPct)
	}
	return blk, ""
}

// noW4 is a zero bound for the summary's re-derivation of a replaced
// instance's raw report, which carries no cost calibration. It can only lower
// a bound, and a favorable result of that path is never carried, so it never
// promotes one.
func noW4(rate rateAdjustment) w4Result {
	return w4Result{Status: w4Computed, Formula: w4Formula, Blocks: []w4Block{}, NTestFirst: rate.NTestFirst, NTestSecond: rate.NTestSecond}
}
