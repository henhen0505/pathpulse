package main

// overhead-report input handling: loading, refusal checks, and the per-report
// paired analysis that the verdict is built from.

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
)

// overheadInput is a loaded overhead report plus the fields whose absence
// matters and that the report type cannot show (a missing key reads as 0).
type overheadInput struct {
	Path string
	// Raw is the exact bytes that were parsed; the verdict hashes them.
	Raw   []byte
	Rep   overheadReport
	Extra inputExtras
}

// armGateFields are the recorded arm fields the block gates read. A missing
// key reads as 0 in armResult, which would pass a gate; here it is nil.
type armGateFields struct {
	System *struct {
		IdlePctOfTotal  *float64 `json:"idle_pct_of_total"`
		StealPctOfTotal *float64 `json:"steal_pct_of_total"`
		BusyPct         *float64 `json:"busy_pct_of_one_cpu"`
	} `json:"system_cpu"`
	AttemptsPerSec        *float64 `json:"attempts_per_sec"`
	PreconnectErrors      *uint64  `json:"window_dial_errors_preconnect"`
	ConnectErrors         *uint64  `json:"window_dial_errors_connect"`
	TotalPreconnectErrors *uint64  `json:"arm_total_preconnect_errors"`
}

type inputExtras struct {
	StealLimitPct *float64 `json:"steal_limit_pct"`
	// Blocks carries each arm's gate inputs as pointers, so an absent key shows.
	Blocks []struct {
		Arms []armGateFields `json:"arms"`
	} `json:"blocks"`
	Provenance struct {
		BenchConfig struct {
			Warmup    *string `json:"warmup"`
			Steady    *string `json:"steady"`
			SettleTW  *uint64 `json:"settle_tw"`
			SettleMax *string `json:"settle_max"`
		} `json:"bench_config"`
	} `json:"provenance"`
}

// loadOverheadInput reads a complete overhead report.
func loadOverheadInput(path string) (overheadInput, error) {
	r, err := loadReport(path)
	if err != nil {
		return overheadInput{}, err
	}
	if r.Mode != "overhead" {
		return overheadInput{}, fmt.Errorf("%s: mode %q is not an overhead report", path, r.Mode)
	}
	if err := probeSchemaVersion(path, r.Raw, overheadSchemaVersion); err != nil {
		return overheadInput{}, err
	}
	in := overheadInput{Path: path, Raw: r.Raw}
	if err := json.Unmarshal(r.Raw, &in.Rep); err != nil {
		return overheadInput{}, fmt.Errorf("decode overhead report %s: %w", path, err)
	}
	if err := json.Unmarshal(r.Raw, &in.Extra); err != nil {
		return overheadInput{}, fmt.Errorf("decode overhead report %s: %w", path, err)
	}
	return in, nil
}

func binaryProblems(who string, b binaryInfo) []string {
	var out []string
	if b.VCS.Revision == "" || b.VCS.Revision == "unknown" {
		out = append(out, who+": vcs revision is unknown")
	}
	if b.VCS.Modified != "false" {
		out = append(out, fmt.Sprintf("%s: vcs.modified is %q, not \"false\"", who, b.VCS.Modified))
	}
	return out
}

// inputRefusals returns the reasons the report cannot be analyzed. hard
// reasons always refuse; dirty reasons (build provenance) refuse unless
// --allow-dirty, which then marks the output unpublishable.
func inputRefusals(in overheadInput) (hard, dirty []string) {
	rep := in.Rep
	if !rep.Complete {
		hard = append(hard, "report is not complete")
	} else {
		hard = append(hard, blockIndexProblems(rep)...)
	}
	if in.Extra.StealLimitPct == nil || math.IsNaN(*in.Extra.StealLimitPct) {
		hard = append(hard, "no steal_limit_pct is set")
	}
	if v := rep.Provenance.Host.BPFStatsEnabled; v != "0" {
		hard = append(hard, fmt.Sprintf("bpf_stats_enabled is %q, not \"0\"", v))
	}
	dirty = append(dirty, binaryProblems("bench binary", rep.Provenance.BenchBinary)...)
	if rep.OverheadMode != overheadOnOff {
		return hard, dirty
	}
	dirty = append(dirty, binaryProblems("daemon binary", rep.Provenance.DaemonBinary)...)
	for _, b := range rep.Blocks {
		for _, a := range b.Arms {
			if !a.AgentPresent || a.Agent == nil {
				continue
			}
			who := fmt.Sprintf("block %d on arm daemon", b.Index)
			if a.Agent.Build.Unavailable != "" {
				dirty = append(dirty, who+": build info unavailable ("+a.Agent.Build.Unavailable+")")
			} else {
				dirty = append(dirty, binaryProblems(who, a.Agent.Build)...)
			}
			if a.Agent.Build.Race != raceFalse {
				dirty = append(dirty, fmt.Sprintf("%s: race is %q, not \"false\"", who, a.Agent.Build.Race))
			}
			dirty = append(dirty, daemonConfigProblems(who, a.Agent.Config)...)
			if a.Agent.BPFMemWarning != "" {
				hard = append(hard, fmt.Sprintf("block %d on arm: bpf_kernel_mem_warning: %s", b.Index, a.Agent.BPFMemWarning))
			}
		}
	}
	return hard, dirty
}

// blockIndexProblems checks that a complete report has exactly one block per
// requested index: as many blocks as requested, with the indices 0 to
// requested-1 each once. A duplicated block would be paired twice and a missing
// one dropped without being counted as excluded.
func blockIndexProblems(rep overheadReport) []string {
	var out []string
	if len(rep.Blocks) != rep.Requested {
		out = append(out, fmt.Sprintf("report has %d blocks, %d were requested", len(rep.Blocks), rep.Requested))
	}
	count := make(map[int]int, len(rep.Blocks))
	for _, b := range rep.Blocks {
		count[b.Index]++
	}
	var dup, outside, missing []string
	for i := 0; i < rep.Requested; i++ {
		switch count[i] {
		case 0:
			missing = append(missing, fmt.Sprint(i))
		case 1:
		default:
			dup = append(dup, fmt.Sprint(i))
		}
	}
	for _, b := range rep.Blocks {
		if b.Index < 0 || b.Index >= rep.Requested {
			outside = append(outside, fmt.Sprint(b.Index))
		}
	}
	if len(dup) > 0 {
		out = append(out, "block index "+strings.Join(dup, ", ")+" appears more than once")
	}
	if len(outside) > 0 {
		out = append(out, fmt.Sprintf("block index %s is outside 0 to %d", strings.Join(outside, ", "), rep.Requested-1))
	}
	if len(missing) > 0 {
		out = append(out, "block index "+strings.Join(missing, ", ")+" is missing")
	}
	return out
}

// pairMismatches lists the parameters on which an on-off report and its
// A/A report differ, which would make the A/A no control for the on-off.
func pairMismatches(a, b overheadInput) []string {
	var out []string
	diff := func(name, x, y string) {
		if x != y {
			out = append(out, fmt.Sprintf("%s differs: %q vs %q", name, x, y))
		}
	}
	diff("load", a.Rep.Load, b.Rep.Load)
	diff("kernel release", a.Rep.Provenance.Host.KernelRelease, b.Rep.Provenance.Host.KernelRelease)
	diff("preempt mode", a.Rep.Provenance.Host.PreemptMode, b.Rep.Provenance.Host.PreemptMode)
	diff("instance type", a.Rep.Provenance.InstanceType, b.Rep.Provenance.InstanceType)
	if a.Rep.Provenance.Host.VCPUs != b.Rep.Provenance.Host.VCPUs {
		out = append(out, fmt.Sprintf("vCPUs differ: %d vs %d", a.Rep.Provenance.Host.VCPUs, b.Rep.Provenance.Host.VCPUs))
	}
	if a.Rep.Requested != b.Rep.Requested {
		out = append(out, fmt.Sprintf("blocks requested differs: %d vs %d", a.Rep.Requested, b.Rep.Requested))
	}
	if a.Rep.NumIPs != b.Rep.NumIPs {
		out = append(out, fmt.Sprintf("num_ips differs: %d vs %d", a.Rep.NumIPs, b.Rep.NumIPs))
	}
	for _, f := range []struct {
		name string
		x, y *float64
	}{
		{"max_idle_pct", a.Rep.MaxIdlePct, b.Rep.MaxIdlePct},
		{"max_connect_error_frac", a.Rep.MaxConnectErrFrac, b.Rep.MaxConnectErrFrac},
	} {
		switch {
		case (f.x == nil) != (f.y == nil):
			out = append(out, fmt.Sprintf("%s is recorded in only one of the two reports", f.name))
		case f.x != nil && *f.x != *f.y:
			out = append(out, fmt.Sprintf("%s differs: %v vs %v", f.name, *f.x, *f.y))
		}
	}
	if a.Rep.Gates != b.Rep.Gates {
		out = append(out, fmt.Sprintf("gates differ: %+v vs %+v", a.Rep.Gates, b.Rep.Gates))
	}
	switch x, y := a.Extra.StealLimitPct, b.Extra.StealLimitPct; {
	case x == nil || y == nil:
		out = append(out, "steal limit missing, cannot compare")
	case *x != *y:
		out = append(out, fmt.Sprintf("steal limit differs: %v vs %v", *x, *y))
	}
	for _, f := range []struct {
		name string
		x, y *string
	}{
		{"warmup", a.Extra.Provenance.BenchConfig.Warmup, b.Extra.Provenance.BenchConfig.Warmup},
		{"steady", a.Extra.Provenance.BenchConfig.Steady, b.Extra.Provenance.BenchConfig.Steady},
	} {
		if f.x == nil || f.y == nil {
			out = append(out, f.name+" missing from bench_config, cannot compare")
		} else {
			diff(f.name, *f.x, *f.y)
		}
	}
	switch x, y := a.Extra.Provenance.BenchConfig.SettleTW, b.Extra.Provenance.BenchConfig.SettleTW; {
	case x == nil || y == nil:
		out = append(out, "settle-tw missing from bench_config, cannot compare")
	case *x != *y:
		out = append(out, fmt.Sprintf("settle-tw differs: %d vs %d", *x, *y))
	}
	return out
}

// blockExclusion is a block that was counted but not used.
type blockExclusion struct {
	Block  int    `json:"block"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}

// pairRow is one valid block. "test" is the first arm label (on, or a) and
// "ref" the second (off, or b); every difference is test - ref.
type pairRow struct {
	Block int      `json:"block"`
	Order []string `json:"order"`

	TestBusyPct     float64 `json:"test_busy_pct_of_one_cpu"`
	RefBusyPct      float64 `json:"ref_busy_pct_of_one_cpu"`
	BusyPctDelta    float64 `json:"busy_pct_delta"`
	TestSuccPerSec  float64 `json:"test_successes_per_sec"`
	RefSuccPerSec   float64 `json:"ref_successes_per_sec"`
	SuccPctChange   float64 `json:"successes_pct_change"`
	TestAgentPct    float64 `json:"test_agent_pct_of_one_cpu"`
	TestRemainder   float64 `json:"test_remainder_pct_of_one_cpu"`
	RefRemainder    float64 `json:"ref_remainder_pct_of_one_cpu"`
	RemainderDelta  float64 `json:"remainder_pct_delta"`
	WorkloadDelta   float64 `json:"workload_pct_delta"`
	AttemptsDelta   float64 `json:"attempts_per_sec_delta"`
	TestCPUUsPerOK  float64 `json:"test_cpu_us_per_success"`
	RefCPUUsPerOK   float64 `json:"ref_cpu_us_per_success"`
	CPUUsPerOKDelta float64 `json:"cpu_us_per_success_delta"`
	// The TIME_WAIT overflow deltas of the two arms; nil when the arm could not
	// read the counter.
	TestTWOverflow *uint64 `json:"test_tcp_tw_overflow_delta"`
	RefTWOverflow  *uint64 `json:"ref_tcp_tw_overflow_delta"`
}

// twOverflowDiag sums the TIME_WAIT overflow deltas of the test and ref arms
// over the valid blocks. It is a diagnostic: a closed load is not gated on it.
type twOverflowDiag struct {
	TestSum uint64 `json:"test_sum"`
	RefSum  uint64 `json:"ref_sum"`
	Blocks  int    `json:"valid_blocks"`
	// NoRecord counts arms (either side) whose delta is missing and so not in a sum.
	NoRecord int `json:"arms_without_a_record"`
}

func twOverflowFor(pairs []pairRow) *twOverflowDiag {
	d := &twOverflowDiag{Blocks: len(pairs)}
	for _, p := range pairs {
		if p.TestTWOverflow != nil {
			d.TestSum += *p.TestTWOverflow
		} else {
			d.NoRecord++
		}
		if p.RefTWOverflow != nil {
			d.RefSum += *p.RefTWOverflow
		} else {
			d.NoRecord++
		}
	}
	return d
}

// Labels for series whose meaning the raw number does not carry.
const (
	remainderNote  = "unattributed, mixed accounting; not interpretable below ~1%"
	closedBusyNote = "≈0 by construction at saturation; not a CPU result"
)

type namedStats struct {
	Name  string      `json:"name"`
	Unit  string      `json:"unit"`
	Kind  string      `json:"kind"` // "difference" or "level"
	Stats pairedStats `json:"stats"`
}

type blockMemory struct {
	Block        int    `json:"block"`
	VmHWMBytes   uint64 `json:"vm_hwm_bytes"`
	VmRSSBytes   uint64 `json:"vm_rss_bytes"`
	BPFMemBytes  uint64 `json:"bpf_kernel_mem_bytes"`
	BPFMemSource string `json:"bpf_kernel_mem_source"`
}

// memoryTargetBytes is the PROJECT_SCOPE agent memory budget: a maximum VmHWM
// must be strictly below it.
const memoryTargetBytes = scopeMemoryMiB << 20

// memorySummary is the maximum over the used blocks' fresh daemons; the
// target is judged on the maximum VmHWM, never a median.
type memorySummary struct {
	Blocks          int           `json:"blocks"`
	MaxVmHWMBytes   uint64        `json:"max_vm_hwm_bytes"`
	MaxVmRSSBytes   uint64        `json:"max_vm_rss_bytes"`
	MaxBPFMemBytes  uint64        `json:"max_bpf_kernel_mem_bytes"`
	BPFMemSources   []string      `json:"bpf_kernel_mem_sources"`
	TargetBytes     uint64        `json:"target_bytes"`
	HWMWithinTarget bool          `json:"max_vm_hwm_within_target"`
	PerBlock        []blockMemory `json:"per_block"`
}

// reportAnalysis is one input report through the paired analysis.
type reportAnalysis struct {
	Path          string           `json:"path"`
	OverheadMode  string           `json:"overhead_mode"`
	Load          string           `json:"load"`
	TestLabel     string           `json:"test_arm"`
	RefLabel      string           `json:"ref_arm"`
	Requested     int              `json:"blocks_requested"`
	Valid         int              `json:"blocks_valid"`
	ExcludedSteal int              `json:"blocks_excluded_steal"`
	ExcludedEnv   int              `json:"blocks_excluded_environment"`
	Invalid       int              `json:"blocks_invalid"`
	Excluded      []blockExclusion `json:"excluded_blocks"`
	// ExclusionCounts tallies the environmental exclusions by code and arm.
	ExclusionCounts []exclusionCount `json:"exclusion_counts"`
	Pairs           []pairRow        `json:"pairs"`
	Headline        namedStats       `json:"headline_series"`
	Components      []namedStats     `json:"components"`
	Memory          *memorySummary   `json:"memory,omitempty"`
	TWOverflow      *twOverflowDiag  `json:"tcp_tw_overflow_diagnostic,omitempty"` // closed loads only
	LossFailures    []string         `json:"loss_gate_failures"`
	Warnings        []string         `json:"warnings"`
	StealLimitPct   float64          `json:"steal_limit_pct"`
	// Position is a diagnostic only; see positionDiagnostic.
	Position *positionDiagnostic `json:"position_diagnostic"`
	// StatsUnavailable is set when fewer than 2 blocks were valid: there is no
	// interval, so Headline carries a name and unit and zero statistics, and the
	// section is unpublishable (too_few_valid_blocks). Everything that reads the
	// statistics checks hasStats first.
	StatsUnavailable string `json:"stats_unavailable,omitempty"`
}

// minStatsBlocks is the fewest valid blocks an interval can be computed from.
const minStatsBlocks = 2

// hasStats reports whether the headline and component statistics were computed.
func (a reportAnalysis) hasStats() bool { return a.StatsUnavailable == "" }

// tooFewValidReason is the unpublishable reason of an analysis without
// statistics, or "" when it has them.
func (a reportAnalysis) tooFewValidReason() string {
	if a.hasStats() {
		return ""
	}
	return fmt.Sprintf("%s: %s: %s", codeTooFewValidBlocks, a.Path, a.StatsUnavailable)
}

// pValueText formats a sign-flip p-value, or says there is none.
func pValueText(p *float64) string {
	if p == nil {
		return "n/a"
	}
	return fmt.Sprintf("%.4g", *p)
}

// Headline series keys.
const (
	seriesBusyDelta     = "busy_pct_delta"
	seriesSuccessChange = "successes_pct_change"
)

func finite(name string, v float64) error {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return fmt.Errorf("%s is %v", name, v)
	}
	return nil
}

// buildPair makes the row of one valid block, or errors when a valid block
// is missing a measurement.
func buildPair(b overheadBlock, labels [2]string) (pairRow, error) {
	var test, ref *armResult
	for i := range b.Arms {
		switch b.Arms[i].Label {
		case labels[0]:
			test = &b.Arms[i]
		case labels[1]:
			ref = &b.Arms[i]
		}
	}
	if test == nil || ref == nil {
		return pairRow{}, fmt.Errorf("block %d is valid but lacks arm %s or %s", b.Index, labels[0], labels[1])
	}
	for _, a := range []*armResult{test, ref} {
		if a.System == nil || a.Process == nil || a.CPUMicrosPerSuccess == nil {
			return pairRow{}, fmt.Errorf("block %d arm %s is valid but lacks system, process or per-connection CPU", b.Index, a.Label)
		}
	}
	if ref.SuccessesPerSec <= 0 {
		return pairRow{}, fmt.Errorf("block %d arm %s has no successful connections per second", b.Index, ref.Label)
	}
	r := pairRow{
		Block: b.Index, Order: b.Order,
		TestBusyPct:     test.System.BusyPct,
		RefBusyPct:      ref.System.BusyPct,
		BusyPctDelta:    test.System.BusyPct - ref.System.BusyPct,
		TestSuccPerSec:  test.SuccessesPerSec,
		RefSuccPerSec:   ref.SuccessesPerSec,
		SuccPctChange:   (test.SuccessesPerSec - ref.SuccessesPerSec) / ref.SuccessesPerSec * 100,
		AttemptsDelta:   test.AttemptsPerSec - ref.AttemptsPerSec,
		TestAgentPct:    test.Process.AgentPct,
		TestRemainder:   test.Process.RemainderPct,
		RefRemainder:    ref.Process.RemainderPct,
		RemainderDelta:  test.Process.RemainderPct - ref.Process.RemainderPct,
		WorkloadDelta:   test.Process.WorkloadPct - ref.Process.WorkloadPct,
		TestCPUUsPerOK:  *test.CPUMicrosPerSuccess,
		RefCPUUsPerOK:   *ref.CPUMicrosPerSuccess,
		CPUUsPerOKDelta: *test.CPUMicrosPerSuccess - *ref.CPUMicrosPerSuccess,
		TestTWOverflow:  test.TWOverflowDelta,
		RefTWOverflow:   ref.TWOverflowDelta,
	}
	for _, c := range []struct {
		name string
		v    float64
	}{
		{"busy delta", r.BusyPctDelta}, {"success change", r.SuccPctChange}, {"attempts delta", r.AttemptsDelta}, {"remainder delta", r.RemainderDelta},
		{"workload delta", r.WorkloadDelta}, {"cpu us per success delta", r.CPUUsPerOKDelta}, {"agent pct", r.TestAgentPct},
	} {
		if err := finite(fmt.Sprintf("block %d %s", b.Index, c.name), c.v); err != nil {
			return pairRow{}, err
		}
	}
	return r, nil
}

// lossGateFailures lists the on-arm gates a used block fails.
func lossGateFailures(b overheadBlock) []string {
	var on *armResult
	for i := range b.Arms {
		if b.Arms[i].AgentPresent {
			on = &b.Arms[i]
		}
	}
	pre := fmt.Sprintf("block %d: ", b.Index)
	if on == nil || on.Agent == nil {
		return []string{pre + "no on arm agent record"}
	}
	var out []string
	a := on.Agent
	if a.Treatment == nil || !a.Treatment.Pass {
		out = append(out, pre+"treatment check did not pass")
	}
	if !a.DrainStable {
		out = append(out, pre+"drain not stable")
	}
	out = append(out, recursionFailures(pre, a.Recursion)...)
	return append(out, lossRecordFailures(pre, a.Loss)...)
}

// recursionFailures lists the BPF recursion-guard misses an on arm recorded.
// A missed run means the agent did less work than it would have, which flatters
// its CPU cost, so any miss on an on arm fails the loss gate. An arm whose
// counters were not available has no misses to list.
func recursionFailures(pre string, r recursionResult) []string {
	if !r.Available {
		return nil
	}
	var out []string
	for _, m := range []struct {
		name string
		n    int64
	}{
		{"connect_entry", r.MissesConnectEntry}, {"connect_exit", r.MissesConnectExit},
		{"state_change", r.MissesStateChange}, {"state_change_b", r.MissesStateChangeB},
		{"retransmit", r.MissesRetransmit},
	} {
		if m.n != 0 {
			out = append(out, fmt.Sprintf("%srecursion_misses_%s %d != 0", pre, m.name, m.n))
		}
	}
	return out
}

// lossRecordFailures lists the loss-record gates an on arm fails; a missing
// record is itself a failure.
func lossRecordFailures(pre string, l *armLoss) []string {
	if l == nil {
		return []string{pre + "no loss record"}
	}
	var out []string
	if l.PipelineResidual != 0 {
		out = append(out, fmt.Sprintf("%spipeline_residual %d != 0", pre, l.PipelineResidual))
	}
	if l.HookGap > 0 {
		out = append(out, fmt.Sprintf("%shook_gap %d > 0", pre, l.HookGap))
	}
	if l.MetadataInsertFailDelta != 0 {
		out = append(out, fmt.Sprintf("%smetadata_insert_fail_delta %d != 0", pre, l.MetadataInsertFailDelta))
	}
	if l.DecodeErrorsDelta != 0 {
		out = append(out, fmt.Sprintf("%sdecode_errors_delta %d != 0", pre, l.DecodeErrorsDelta))
	}
	if l.RingReadErrorsDelta != 0 {
		out = append(out, fmt.Sprintf("%sring_read_errors_delta %d != 0", pre, l.RingReadErrorsDelta))
	}
	return out
}

func memoryFor(blocks []overheadBlock) *memorySummary {
	m := &memorySummary{TargetBytes: memoryTargetBytes, BPFMemSources: []string{}, PerBlock: []blockMemory{}}
	for _, b := range blocks {
		for _, a := range b.Arms {
			if !a.AgentPresent || a.Agent == nil {
				continue
			}
			g := a.Agent
			m.PerBlock = append(m.PerBlock, blockMemory{b.Index, g.VmHWMBytes, g.VmRSSBytes, g.BPFMemBytes, g.BPFMemSource})
			m.MaxVmHWMBytes = max(m.MaxVmHWMBytes, g.VmHWMBytes)
			m.MaxVmRSSBytes = max(m.MaxVmRSSBytes, g.VmRSSBytes)
			m.MaxBPFMemBytes = max(m.MaxBPFMemBytes, g.BPFMemBytes)
			if !slices.Contains(m.BPFMemSources, g.BPFMemSource) {
				m.BPFMemSources = append(m.BPFMemSources, g.BPFMemSource)
			}
		}
	}
	slices.Sort(m.BPFMemSources)
	m.Blocks = len(m.PerBlock)
	m.HWMWithinTarget = m.MaxVmHWMBytes < memoryTargetBytes
	return m
}

// analyzeOverheadReport pairs the two arms within each valid block and
// computes the statistics. headline is seriesBusyDelta or seriesSuccessChange.
func analyzeOverheadReport(in overheadInput, headline string) (reportAnalysis, error) {
	rep := in.Rep
	if rep.OverheadMode != overheadOnOff && rep.OverheadMode != overheadAA {
		return reportAnalysis{}, fmt.Errorf("%s: overhead_mode %q is not on-off or aa", in.Path, rep.OverheadMode)
	}
	labels := armLabels(rep.OverheadMode)
	a := reportAnalysis{
		Path: in.Path, OverheadMode: rep.OverheadMode, Load: rep.Load,
		TestLabel: labels[0], RefLabel: labels[1], Requested: rep.Requested,
		Excluded: []blockExclusion{}, Pairs: []pairRow{}, Components: []namedStats{},
		LossFailures: []string{}, Warnings: []string{},
	}
	if in.Extra.StealLimitPct != nil {
		a.StealLimitPct = *in.Extra.StealLimitPct
	}
	var used []overheadBlock
	for _, b := range rep.Blocks {
		a.ExclusionCounts = addExclusionCounts(a.ExclusionCounts, in.Path, b)
		switch b.Status {
		case blockValid:
			a.Valid++
			row, err := buildPair(b, labels)
			if err != nil {
				return reportAnalysis{}, fmt.Errorf("%s: %w", in.Path, err)
			}
			a.Pairs = append(a.Pairs, row)
			used = append(used, b)
		case blockExcludedSteal:
			a.ExcludedSteal++
			a.Excluded = append(a.Excluded, blockExclusion{b.Index, b.Status, b.Reason})
		case blockExcludedEnvironment:
			a.ExcludedEnv++
			a.Excluded = append(a.Excluded, blockExclusion{b.Index, b.Status, b.Reason})
		default:
			a.Invalid++
			a.Excluded = append(a.Excluded, blockExclusion{b.Index, b.Status, b.Reason})
		}
	}

	pos, err := positionFor(a.Pairs, labels[0], rep.Blocks)
	if err != nil {
		return reportAnalysis{}, fmt.Errorf("%s: position diagnostic: %w", in.Path, err)
	}
	a.Position = pos

	col := func(f func(pairRow) float64) []float64 {
		out := make([]float64, len(a.Pairs))
		for i, p := range a.Pairs {
			out[i] = f(p)
		}
		return out
	}
	type spec struct {
		key, name, unit, kind string
		f                     func(pairRow) float64
	}
	tl, rl := labels[0], labels[1]
	specs := []spec{
		{seriesBusyDelta, "system busy CPU, " + tl + " minus " + rl, "% of one CPU", "difference", func(p pairRow) float64 { return p.BusyPctDelta }},
		{seriesSuccessChange, "successes per second, percent change " + tl + " vs " + rl, "%", "difference", func(p pairRow) float64 { return p.SuccPctChange }},
		{"agent", "agent process CPU, " + tl + " arm (component)", "% of one CPU", "level", func(p pairRow) float64 { return p.TestAgentPct }},
		{"rem_test", "remainder (system - workload - agent), " + tl + " arm, signed; " + remainderNote, "% of one CPU", "level", func(p pairRow) float64 { return p.TestRemainder }},
		{"rem_ref", "remainder (system - workload - agent), " + rl + " arm, signed; " + remainderNote, "% of one CPU", "level", func(p pairRow) float64 { return p.RefRemainder }},
		{"rem_delta", "remainder, " + tl + " minus " + rl + ", signed; " + remainderNote, "% of one CPU", "difference", func(p pairRow) float64 { return p.RemainderDelta }},
		{"wl_delta", "workload process CPU, " + tl + " minus " + rl, "% of one CPU", "difference", func(p pairRow) float64 { return p.WorkloadDelta }},
		{"us_test", "CPU per successful connection, " + tl + " arm", "us", "level", func(p pairRow) float64 { return p.TestCPUUsPerOK }},
		{"us_ref", "CPU per successful connection, " + rl + " arm", "us", "level", func(p pairRow) float64 { return p.RefCPUUsPerOK }},
		{"us_delta", "CPU per successful connection, " + tl + " minus " + rl, "us", "difference", func(p pairRow) float64 { return p.CPUUsPerOKDelta }},
	}
	if strings.HasPrefix(rep.Load, loadClosed+":") {
		// A closed load saturates the CPU, so the busy delta is pinned by the load.
		specs[0].name += ": " + closedBusyNote
		a.TWOverflow = twOverflowFor(a.Pairs)
	}
	if strings.HasPrefix(rep.Load, loadFixed+":") {
		// At a fixed load both arms are held to the same rate, so the successes
		// series is a rate-parity check and not a throughput result.
		specs[1].name = "rate parity: successes/s " + tl + " vs " + rl + " (≈0 by construction at fixed load; not a throughput result)"
		if rep.OverheadMode == overheadOnOff {
			specs = append(specs, spec{"attempts", "attempts/s, " + tl + " minus " + rl + " (rate parity)", "attempts/s", "difference", func(p pairRow) float64 { return p.AttemptsDelta }})
		}
	}
	if len(a.Pairs) < minStatsBlocks {
		// No interval can be computed. The analysis still counts the blocks and
		// reports memory and loss, and the report says why it has no statistics.
		a.StatsUnavailable = fmt.Sprintf("%d valid blocks, need at least %d to compute an interval", len(a.Pairs), minStatsBlocks)
		for _, s := range specs {
			if s.key == headline {
				a.Headline = namedStats{Name: s.name, Unit: s.unit, Kind: s.kind, Stats: pairedStats{N: len(a.Pairs), Differences: []float64{}}}
			}
		}
		specs = nil
	}
	for _, s := range specs {
		var st pairedStats
		var err error
		if s.kind == "level" {
			st, err = computeLevelStats(col(s.f))
		} else {
			st, err = computePairedStats(col(s.f))
		}
		if err != nil {
			return reportAnalysis{}, fmt.Errorf("%s: %s: %w", in.Path, s.name, err)
		}
		ns := namedStats{Name: s.name, Unit: s.unit, Kind: s.kind, Stats: st}
		switch {
		case s.key == headline:
			a.Headline = ns
		case s.key == "agent" && rep.OverheadMode != overheadOnOff:
		default:
			a.Components = append(a.Components, ns)
		}
	}

	if rep.OverheadMode == overheadOnOff {
		a.Memory = memoryFor(used)
		for _, b := range used {
			a.LossFailures = append(a.LossFailures, lossGateFailures(b)...)
		}
		// The warning covers every block, so one the loss gate has dropped still shows.
		for _, b := range rep.Blocks {
			for _, arm := range b.Arms {
				if arm.Agent != nil && arm.Agent.Loss != nil && arm.Agent.Loss.MetadataInsertFailDelta > 0 {
					a.Warnings = append(a.Warnings, fmt.Sprintf("block %d: on-arm metadata_insert_fail_delta %d > 0; investigate before quoting", b.Index, arm.Agent.Loss.MetadataInsertFailDelta))
				}
			}
		}
	}
	return a, nil
}
