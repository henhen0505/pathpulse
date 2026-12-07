package main

// The skipped-work bound. At the fixed rate the claim rule lets some agent work
// go undone and says only that it is reported: state_change recursion misses (a
// close the agent never saw), skipped retransmit runs, ring and queue drops,
// lost outcomes. Work that was not done flatters the agent's CPU cost, so each
// such event is priced and the total is added to the upper bound the budget
// decision uses:
//
//	skipped_work_bound_pct = 100 x (sum over programs p of misses_p x c_p  +  L x c_e) / T_window_ns
//
//	misses_p  the kernel's recursion misses of program p over the on arm's outer
//	          bracket (daemon start to drained), which is longer than the CPU
//	          window and so conservative
//	c_p       run_time_ns / run_cnt of program p, from a calibration run
//	L         events the agent never processed: stale_outcome_lost + ring drops
//	          (started and retransmit reservations, outcome_dropped) +
//	          go_queue_overflow + go_edge_cardinality_overflow + skipped retransmit
//	          runs
//	c_e       agent CPU ns per processed event, from the same calibration (it
//	          includes the daemon's fixed costs, so it is conservative)
//	T_window  the arm's CPU window, in ns
//
// The unit is "percent of one CPU summed across CPUs", the unit of the CPU
// headline. The bound is the mean over the valid blocks, as the rate shortfall
// adjustment is, and the crossover weights its two order groups equally, as it
// does the rate adjustment. It is a separate recorded term: adjusted = ci_high +
// rate_shortfall_adjustment_pct + skipped_work_bound_pct, and it is never
// folded into the rate adjustment.
//
// The costs come from --bpf-cost-calibration: a complete rate-sweep report
// taken with kernel.bpf_stats_enabled=1, on the same host and boot, at the
// fixed on-off rate, with the shipped daemon. bpf_stats_enabled adds cost to
// every program run, which can only raise c_p. A result without that report
// has no skipped-work bound and is unpublishable. The calibration is the ledger
// claim role bpf-cost-calibration (rate-sweep --cost-calibration), pinned in
// shape and run after the on-off and A/A runs.

import (
	"fmt"
	"math"
	"slices"
	"strings"
)

// roleBPFCost is the cost calibration's role in inputs[].
const roleBPFCost = "bpf-cost-calibration"

// Unpublishable reason codes owned by this file.
const (
	// codeBPFCostCalibrationMissing is a fixed-load result with no
	// --bpf-cost-calibration.
	codeBPFCostCalibrationMissing = "bpf_cost_calibration_missing"
	// codeBPFCostCalibrationInvalid is a cost calibration that cannot price the
	// work the result left undone.
	codeBPFCostCalibrationInvalid = "bpf_cost_calibration_invalid"
)

// skippedWorkPrograms are the agent's BPF programs, in the names /metrics uses.
var skippedWorkPrograms = []string{"connect_entry", "connect_exit", "state_change", "state_change_b", "retransmit"}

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
	return parseBPFCostBytes(path, r.Raw)
}

// parseBPFCostBytes parses a rate-sweep report's bytes as the cost calibration.
func parseBPFCostBytes(path string, raw []byte) (bpfCostInput, error) {
	rep, err := parseRateSweepBytes(path, raw)
	if err != nil {
		return bpfCostInput{}, err
	}
	return bpfCostInput{Path: path, Raw: raw, Rep: rep}, nil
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
	out = append(out, costShapeRefusals(c, fixed)...)
	out = append(out, costDaemonRefusals(c, fixed)...)
	return out
}

// benchConfigValue reads one key of a report's recorded bench_config.
func benchConfigValue(cfg any, key string) (any, bool) {
	m, ok := cfg.(map[string]any)
	if !ok {
		return nil, false
	}
	v, ok := m[key]
	return v, ok
}

// costShapeRefusals checks the run-time pins of the calibration again from its
// report: the fixed on-off rate only, three repeats of the pinned phases, the
// self-target and the 10 Hz observer, and no loss tolerance.
func costShapeRefusals(c bpfCostInput, fixed overheadInput) []string {
	var out []string
	add := func(format string, args ...any) { out = append(out, c.Path+": "+fmt.Sprintf(format, args...)) }
	load, err := parseLoadSpec(fixed.Rep.Load)
	if err != nil || load.Rate <= 0 {
		add("the on-off report's load %q has no rate to compare the calibration's with", fixed.Rep.Load)
		return out
	}
	rates := make([]int, 0, len(c.Rep.Points))
	for _, p := range c.Rep.Points {
		rates = append(rates, p.TargetRatePerSec)
	}
	if len(rates) != 1 || rates[0] != load.Rate {
		add("the calibration's rate points are %v, want only the fixed on-off rate %d", rates, load.Rate)
	}
	for _, p := range c.Rep.Points {
		if len(p.Runs) != costCalRepeats {
			add("the calibration's point at %d/s has %d repeats, want %d", p.TargetRatePerSec, len(p.Runs), costCalRepeats)
		}
		for _, r := range p.Runs {
			if r.Warmup != costCalWarmup.Seconds() || r.Steady != costCalSteady.Seconds() || r.Cooldown != costCalCooldown.Seconds() {
				add("repeat %d ran warmup %vs, steady %vs and cooldown %vs, want %v, %v and %v", r.RunIndex, r.Warmup, r.Steady, r.Cooldown, costCalWarmup, costCalSteady, costCalCooldown)
			}
		}
	}
	if c.Rep.LossTolerance != nil {
		add("the calibration has a loss tolerance: a loss run is not a cost calibration")
	}
	cfg := c.Rep.Provenance.BenchConfig
	for _, key := range []string{"cost_calibration", "self_target"} {
		if v, ok := benchConfigValue(cfg, key); !ok || v != true {
			add("bench_config.%s is %v: the calibration was not taken as the pinned cost calibration run", key, v)
		}
	}
	if v, ok := benchConfigValue(cfg, "top_poll_interval_ms"); !ok || v != float64(topSamplerPollInterval.Milliseconds()) {
		add("bench_config.top_poll_interval_ms is %v, want the default observer's %d", v, topSamplerPollInterval.Milliseconds())
	}
	return out
}

// daemonTuning is the part of a daemon's configuration that changes what it
// does: the window, the ring poll interval and the collector.
type daemonTuning struct {
	Window, RingPoll, CollectorURL string
	CollectorEnabled               bool
	RingPollGaugeMS                string
}

func tuningOf(c daemonConfig) daemonTuning {
	t := daemonTuning{
		Window: flagArg(c.Flags, "window"), RingPoll: flagArg(c.Flags, "ring-poll-interval"),
		CollectorURL: flagArg(c.Flags, "collector-url"), CollectorEnabled: c.CollectorEnabled, RingPollGaugeMS: "not recorded",
	}
	if c.RingPollIntervalMS != nil {
		t.RingPollGaugeMS = fmt.Sprint(*c.RingPollIntervalMS)
	}
	return t
}

func (t daemonTuning) String() string {
	return fmt.Sprintf("window %q, ring-poll-interval %q, collector-url %q (enabled %v), ring_poll_interval_ms %s", t.Window, t.RingPoll, t.CollectorURL, t.CollectorEnabled, t.RingPollGaugeMS)
}

// flagArg is the value of the daemon flag name given as "--name value" or
// "--name=value", or "" when the flag is absent.
func flagArg(args []string, name string) string {
	for i, a := range args {
		if !strings.HasPrefix(a, "-") {
			continue
		}
		n, v, hasValue := strings.Cut(strings.TrimLeft(a, "-"), "=")
		switch {
		case n != name:
		case hasValue:
			return v
		case i+1 < len(args):
			return args[i+1]
		default:
			return ""
		}
	}
	return ""
}

// costDaemonRefusals compares the calibration daemon's recorded configuration
// (its /proc/<pid>/cmdline and its ring_poll_interval_ms gauge) with that of
// every on arm of the on-off report. The calibration runs against a daemon
// started outside the bench, so what it ran with is known only from there. A
// configuration that cannot be read at all is rateSweepDirty's finding, not a
// mismatch.
func costDaemonRefusals(c bpfCostInput, fixed overheadInput) []string {
	want := tuningOf(c.Rep.Provenance.DaemonConfig)
	var out []string
	seen := false
	for _, b := range fixed.Rep.Blocks {
		for _, a := range b.Arms {
			if !a.AgentPresent || a.Agent == nil {
				continue
			}
			seen = true
			if got := tuningOf(a.Agent.Config); got != want {
				m := fmt.Sprintf("%s: the calibration's daemon ran with %s, an on-off on arm with %s", c.Path, want, got)
				if !slices.Contains(out, m) {
					out = append(out, m)
				}
			}
		}
	}
	if !seen {
		out = append(out, c.Path+": the on-off report has no on arm daemon configuration to compare the calibration's with")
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
	// EventNS is c_e: agent CPU ns per processed event. The CPU and the events
	// are over the same span: each repeat's event count is scaled by the share
	// of the event bracket the CPU sampler covered (EventsInCPUBracket).
	EventNS            float64 `json:"agent_ns_per_event"`
	Events             uint64  `json:"events_processed"`
	EventsInCPUBracket float64 `json:"events_in_cpu_bracket"`
	AgentCPUNS         float64 `json:"agent_cpu_ns"`
}

// bpfCostsFor derives the costs from the report's point at rate, over every
// repeat's steady phase. A non-empty reason says the report cannot price: the
// run times were not collected for the whole repeat, a program that ran has no
// run time, a subscriber was attached, the CPU and event brackets do not line
// up, or the cost per event is not a positive number.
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
		for _, s := range []struct {
			when string
			m    map[string]uint64
		}{{"pre", r.MetricsInnerPre}, {"post", r.MetricsInnerPost}} {
			if en, ok := s.m["bpf_stats_enabled"]; !ok || en != 1 {
				return out, fmt.Sprintf("%s recorded no bpf_stats_enabled=1 in its inner %s /metrics", who, s.when)
			}
			if err := requireNoSubscribers(s.m); err != nil {
				return out, fmt.Sprintf("%s, inner %s /metrics: %v", who, s.when, err)
			}
		}
		for _, p := range skippedWorkPrograms {
			t, err := counterDelta(r.MetricsInnerPre, r.MetricsInnerPost, "bpf_run_time_ns_"+p)
			if err != nil {
				return out, fmt.Sprintf("%s: %v", who, err)
			}
			n, err := counterDelta(r.MetricsInnerPre, r.MetricsInnerPost, "bpf_run_cnt_"+p)
			if err != nil {
				return out, fmt.Sprintf("%s: %v", who, err)
			}
			if n > 0 && t == 0 {
				return out, fmt.Sprintf("%s: %s ran %d times and recorded no run time", who, p, n)
			}
			timeNS[p] += uint64(t)
			out.ProgramRuns[p] += uint64(n)
		}
		ev, err := counterDelta(r.MetricsInnerPre, r.MetricsInnerPost, "go_events_processed")
		if err != nil {
			return out, fmt.Sprintf("%s: %v", who, err)
		}
		inner, span, pct := r.InnerBracketSeconds, r.CPUBracketSeconds, r.AgentProcessCPUPctMean
		switch {
		case !(span > 0) || math.IsInf(span, 0) || !(inner >= span) || math.IsInf(inner, 0):
			return out, fmt.Sprintf("%s has cpu_bracket_seconds %v and inner_bracket_seconds %v: the CPU span must be positive and inside the event bracket", who, span, inner)
		case math.IsNaN(pct) || math.IsInf(pct, 0) || pct < 0:
			return out, fmt.Sprintf("%s has agent_process_cpu_pct_mean %v", who, pct)
		}
		out.Events += uint64(ev)
		out.EventsInCPUBracket += float64(ev) * span / inner
		out.AgentCPUNS += pct / 100 * span * 1e9
	}
	for _, p := range skippedWorkPrograms {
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
	out.EventNS = out.AgentCPUNS / out.EventsInCPUBracket
	if !(out.EventNS > 0) || math.IsInf(out.EventNS, 0) {
		return out, fmt.Sprintf("the cost per event is %v, not a positive finite number", out.EventNS)
	}
	return out, ""
}

// skippedWorkBlock is one valid block's bound with its terms.
type skippedWorkBlock struct {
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

// Skipped-work bound statuses.
const (
	skippedWorkStatusComputed = "computed"
	// skippedWorkStatusNoCalibration: no --bpf-cost-calibration was given.
	skippedWorkStatusNoCalibration = "calibration_missing"
	// skippedWorkStatusBadCalibration: the calibration cannot price this
	// result.
	skippedWorkStatusBadCalibration = "calibration_invalid"
	// skippedWorkStatusNoInputs: a valid block lacks a measure the bound reads.
	skippedWorkStatusNoInputs = "inputs_missing"
)

// skippedWorkResult is the skipped-work bound of a fixed on-off input. BoundPct
// is 0 unless the status is computed; every other status is unpublishable.
type skippedWorkResult struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	// BoundPct is the mean over the valid blocks.
	BoundPct float64            `json:"bound_pct"`
	Formula  string             `json:"formula"`
	Costs    *bpfCosts          `json:"costs,omitempty"`
	Input    *inputRecord       `json:"calibration_input,omitempty"`
	Blocks   []skippedWorkBlock `json:"blocks"`
	// BoundOverHalfWidth is BoundPct divided by the half-width of the CPU
	// headline's 95% CI: how large the priced work is against the interval's own
	// uncertainty. It is null when the ratio is not a finite number (a zero or
	// non-finite half-width, no interval, or a bound that was not computed), and
	// BoundOverHalfWidthNote says why. encoding/json cannot write Inf or NaN.
	BoundOverHalfWidth     *float64 `json:"bound_over_ci_half_width"`
	BoundOverHalfWidthNote string   `json:"bound_over_ci_half_width_note,omitempty"`
	// The per-order-group sums and counts, as rateAdjustment keeps them: the
	// crossover weights the two groups equally.
	SumTestFirst  float64 `json:"sum_test_first"`
	SumTestSecond float64 `json:"sum_test_second"`
	NTestFirst    int     `json:"n_test_first"`
	NTestSecond   int     `json:"n_test_second"`
}

const skippedWorkFormula = "100 x (sum_p misses_p x c_p + L x c_e) / T_window_ns; misses over the outer bracket, L = stale_outcome_lost + ring drops + go_queue_overflow + go_edge_cardinality_overflow + retransmit recursion misses"

// reason is the unpublishable reason this result raises, or "".
func (w skippedWorkResult) reason() string {
	switch w.Status {
	case skippedWorkStatusComputed:
		return ""
	case skippedWorkStatusNoCalibration:
		return fmt.Sprintf("%s: no --bpf-cost-calibration was given: the work the agent left undone cannot be priced, so the CPU bound has no skipped-work term", codeBPFCostCalibrationMissing)
	case skippedWorkStatusNoInputs:
		return fmt.Sprintf("%s: %s", codeAgentInputsMissing, w.Reason)
	}
	return fmt.Sprintf("%s: %s", codeBPFCostCalibrationInvalid, w.Reason)
}

// skippedWorkBoundFor computes the bound of a re-gated fixed on-off input from
// its valid blocks. costs is nil when no calibration was given; costReason,
// when set, says the calibration cannot price (it wins over costs).
func skippedWorkBoundFor(in overheadInput, costs *bpfCosts, costReason string, calIn *inputRecord) skippedWorkResult {
	res := skippedWorkResult{Formula: skippedWorkFormula, Blocks: []skippedWorkBlock{}, Input: calIn}
	switch {
	case costs == nil && costReason == "":
		res.Status = skippedWorkStatusNoCalibration
		return res
	case costReason != "":
		res.Status, res.Reason = skippedWorkStatusBadCalibration, costReason
		return res
	}
	res.Costs = costs
	var sum float64
	n := 0
	for _, b := range in.Rep.Blocks {
		if b.Status != blockValid {
			continue
		}
		blk, why := skippedWorkBlockBound(b, costs)
		if why != "" {
			res.Status, res.Reason = skippedWorkStatusNoInputs, fmt.Sprintf("%s block %d: %s", in.Path, b.Index, why)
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
	res.Status = skippedWorkStatusComputed
	if n > 0 {
		res.BoundPct = sum / float64(n)
	}
	return res
}

// skippedWorkBlockBound prices one valid block's on arm. why is non-empty when
// the arm lacks a measure.
func skippedWorkBlockBound(b overheadBlock, costs *bpfCosts) (skippedWorkBlock, string) {
	var on *armResult
	for i := range b.Arms {
		if b.Arms[i].AgentPresent && b.Arms[i].Agent != nil {
			on = &b.Arms[i]
		}
	}
	if on == nil {
		return skippedWorkBlock{}, "no on arm agent record"
	}
	if !(on.WindowSeconds > 0) {
		return skippedWorkBlock{}, "no measured window"
	}
	g := agentGateReasons(kindFixedBlock, agentRecordForArm(on.Agent, on.GroundTruthCPU))
	blk := skippedWorkBlock{
		Block: b.Index, Order: b.Order, WindowSeconds: on.WindowSeconds,
		MissesByProgram: map[string]int64{}, LostByKind: map[string]int64{},
	}
	if !on.Agent.Recursion.Available {
		return skippedWorkBlock{}, "no recursion counters"
	}
	r := on.Agent.Recursion
	for p, m := range map[string]int64{
		"connect_entry": r.MissesConnectEntry, "connect_exit": r.MissesConnectExit, "state_change": r.MissesStateChange,
		"state_change_b": r.MissesStateChangeB, "retransmit": r.MissesRetransmit,
	} {
		blk.MissesByProgram[p] = m
	}
	var need []string
	for _, p := range skippedWorkPrograms {
		m := blk.MissesByProgram[p]
		if m < 0 {
			return skippedWorkBlock{}, fmt.Sprintf("recursion misses of %s are %d", p, m)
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
		return skippedWorkBlock{}, fmt.Sprintf("the arm missed %s, and the calibration recorded no runs of it to price them", strings.Join(need, ", "))
	}
	for _, item := range []struct{ kind, key string }{
		{"stale_outcome_lost", statStaleOutcomeLost}, {"ring_drops", itemRingDrops}, {"go_queue_overflow", itemQueueOverflow},
		{"go_edge_cardinality_overflow", itemEdgeOverflow},
	} {
		v, ok := g.Measures[item.key]
		if !ok {
			return skippedWorkBlock{}, fmt.Sprintf("the arm's record lacks %s", item.key)
		}
		if v < 0 {
			return skippedWorkBlock{}, fmt.Sprintf("%s is %d", item.key, v)
		}
		blk.LostByKind[item.kind] = v
		blk.LostEvents += v
	}
	blk.LostByKind["retransmit_recursion_misses"] = r.MissesRetransmit
	blk.LostEvents += r.MissesRetransmit
	blk.LostCostNS = float64(blk.LostEvents) * costs.EventNS
	blk.BoundPct = 100 * (blk.MissCostNS + blk.LostCostNS) / (on.WindowSeconds * 1e9)
	if math.IsNaN(blk.BoundPct) || math.IsInf(blk.BoundPct, 0) || blk.BoundPct < 0 {
		return skippedWorkBlock{}, fmt.Sprintf("the bound is %v", blk.BoundPct)
	}
	return blk, ""
}

// noSkippedWork is a zero bound for a replaced instance's result whose bound
// cannot be computed (carryOnOffReport). It can only lower a bound, so that
// caller labels a non-favorable result as without the bound and never lets a
// favorable one count for "within".
func noSkippedWork(rate rateAdjustment) skippedWorkResult {
	return skippedWorkResult{Status: skippedWorkStatusComputed, Formula: skippedWorkFormula, Blocks: []skippedWorkBlock{}, NTestFirst: rate.NTestFirst, NTestSecond: rate.NTestSecond}
}

// setBoundOverHalfWidth records the bound as a multiple of the CPU headline's
// CI half-width, or null and the reason when that is not a finite number.
// hasStats says whether the headline has an interval at all.
func (w *skippedWorkResult) setBoundOverHalfWidth(hasStats bool, halfWidth float64) {
	w.BoundOverHalfWidth = nil
	switch {
	case w.Status != skippedWorkStatusComputed:
		w.BoundOverHalfWidthNote = fmt.Sprintf("the bound was not computed (%s)", w.Status)
	case !hasStats:
		w.BoundOverHalfWidthNote = "the CPU headline has no confidence interval"
	case !(halfWidth > 0) || math.IsInf(halfWidth, 0):
		w.BoundOverHalfWidthNote = fmt.Sprintf("the CI half-width is %v, so the ratio is undefined", halfWidth)
	default:
		if r := w.BoundPct / halfWidth; !math.IsNaN(r) && !math.IsInf(r, 0) {
			w.BoundOverHalfWidth, w.BoundOverHalfWidthNote = &r, ""
			return
		}
		w.BoundOverHalfWidthNote = fmt.Sprintf("the bound %v over half-width %v is not finite", w.BoundPct, halfWidth)
	}
}

// ledgerSubject describes the cost calibration to the ledger checks.
func (c bpfCostInput) ledgerSubject() ledgerSubject {
	return ledgerSubject{
		Role: roleBPFCost, Path: c.Path, Raw: c.Raw, Ref: c.Rep.LedgerRef,
		MachineID:  c.Rep.Provenance.Host.MachineID,
		Subcommand: "rate-sweep", Mode: "rate-sweep",
	}
}
