package main

// overhead-report: turns complete `overhead` reports into the published
// overhead verdict.
//
// The CPU verdict is the upper 95% bound of the system-wide, paired
// agent-on minus agent-off difference in busy CPU from the fixed-load on-off
// report. The throughput headline is the per-block percent change in
// successes per second from the closed-load on-off report. Each on-off
// report is paired with an A/A report run through the identical analysis; an
// A/A interval that excludes 0 makes the result unpublishable.

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"
	"time"
)

// verdictSchemaVersion is the schema of the verdict JSON. Version 2 adds
// inputs[] and the host block. Version 3 adds the skipped-work bound to the CPU
// headline and to the crossover and sign-flip checks, the agent's counted harm,
// and the preempt kernel config on the host block. Version 4 follows the report
// schemas that record the census settle; the summary refuses version 3.
// Version 5 follows the rate-sweep schema that adds the failed dial windows to
// the ground truth. Version 6 follows the rate-sweep schema that makes the cost
// calibration a ledger role, and adds the bound's ratio to the CPU interval's
// half-width (bound_over_ci_half_width, null with a reason when it is not
// finite). Version 7 follows the report schemas whose loss fraction counts
// skipped retransmit runs, and adds the generator's connects and the other
// connects (F - C) to each counted-harm row. Version 8 names the bound's keys
// skipped_work_bound_pct and skipped_work, and its calibration reason codes
// bpf_cost_calibration_missing and bpf_cost_calibration_invalid.
const verdictSchemaVersion = 8

// minPublishBlocks is the fewest valid on-off blocks a publishable result
// may rest on.
const minPublishBlocks = 8

// Verdict codes.
const (
	verdictWithin       = "within_budget"
	verdictExceeds      = "exceeds_budget"
	verdictNoDiff       = "no_difference_resolved"
	verdictInconclusive = "inconclusive"
	verdictResolved     = "difference_resolved"
	// verdictInsufficient is a headline with fewer than 2 valid blocks: there is
	// no interval to judge. It is never publishable.
	verdictInsufficient = "insufficient_valid_blocks"
	// Anomalies: a resolved result in the direction no cost of the agent can
	// produce. They point at a harness or accounting problem and are never
	// publishable.
	verdictAnomalyNegative     = "anomaly_negative_delta"
	verdictAnomalyPositiveTput = "anomaly_positive_throughput"
)

// Unpublishable reason codes added by the verdict gates. Each reason reads
// "<code>: <detail>".
const (
	reasonAAHalfWidth        = "aa_half_width_exceeds"
	reasonSystemBelowAgent   = "system_delta_below_agent_cpu"
	reasonAnomalyNegativeCPU = verdictAnomalyNegative
	reasonAnomalyPositiveTP  = verdictAnomalyPositiveTput
)

// aaMaxHalfWidthFrac caps the A/A CPU half-width at this fraction of the
// budget before a favorable CPU verdict may be published: the A/A cannot see
// a harness bias smaller than its own half-width.
const aaMaxHalfWidthFrac = 1.0 / 3

// cpuVerdict words the CPU result against the budget. adj is the rate
// shortfall adjustment (>= 0, % of one CPU): the within-budget decisions use
// the adjusted upper bound CIHigh + adj, "exceeds" the raw lower bound. The CI
// (lo, hi) cases, in order:
//   - lo > budget: exceeds budget.
//   - hi < 0: the agent made the system use less CPU, resolved. That is an
//     anomaly (anomaly_negative_delta), not a result.
//   - the CI includes 0: "no difference resolved, at most hi", with "within
//     budget" appended when the adjusted bound is also below the budget. A
//     resolved zero never reads as "no overhead".
//   - adjusted hi < budget (the CI excludes 0): within budget.
//   - otherwise the CI straddles the budget: inconclusive.
func cpuVerdict(s pairedStats, adj, budget float64) (code, text string) {
	return cpuVerdictQuoted(s, adj, budget, s.CIHigh+adj)
}

// cpuVerdictQuoted is cpuVerdict with the upper bound the text quotes given
// separately: the decisions use the t bound CIHigh + adj, the text quotes
// quoted (the larger of the t and crossover adjusted bounds).
func cpuVerdictQuoted(s pairedStats, adj, budget, quoted float64) (code, text string) {
	adjHigh := s.CIHigh + adj
	ci := fmt.Sprintf("mean %+.3f%% of one CPU, 95%% CI %+.3f to %+.3f, rate-adjusted upper bound %+.3f", s.Mean, s.CILow, s.CIHigh, quoted)
	if quoted != adjHigh {
		ci += fmt.Sprintf(" (the crossover bound, larger than the t bound %+.3f)", adjHigh)
	}
	switch {
	case s.CILow > budget:
		return verdictExceeds, fmt.Sprintf("exceeds budget of %g%% of one CPU: %s", budget, ci)
	case s.CIHigh < 0:
		return verdictAnomalyNegative, fmt.Sprintf("anomaly: the agent-on arm used less CPU than the agent-off arm, resolved (upper bound %+.3f%% < 0); the accounting or harness is suspect: %s", s.CIHigh, ci)
	case s.includesZero():
		t := fmt.Sprintf("no difference resolved, at most %.3f%% of one CPU (upper 95%% bound, rate-adjusted %.3f%%; %s)", s.CIHigh, quoted, ci)
		if adjHigh < budget {
			t += fmt.Sprintf("; within budget of %g%%", budget)
		} else {
			t += fmt.Sprintf("; the rate-adjusted upper bound is not below the budget of %g%%, so within budget is not shown", budget)
		}
		return verdictNoDiff, t
	case adjHigh < budget:
		return verdictWithin, fmt.Sprintf("within budget of %g%% of one CPU: %s", budget, ci)
	default:
		return verdictInconclusive, fmt.Sprintf("inconclusive: the CI, after the rate adjustment, straddles the budget of %g%% of one CPU: %s", budget, ci)
	}
}

func throughputVerdict(s pairedStats) (code, text string) {
	t := fmt.Sprintf("mean %+.3f%%, 95%% CI %+.3f%% to %+.3f%%", s.Mean, s.CILow, s.CIHigh)
	if s.includesZero() {
		return verdictNoDiff, fmt.Sprintf("no difference resolved; the CI includes 0 and allows as low as %+.3f%%: %s", s.CILow, t)
	}
	if s.CILow > 0 {
		return verdictAnomalyPositiveTput, "anomaly: throughput at saturation is higher with the agent, resolved; the harness is suspect: " + t
	}
	return verdictResolved, "difference resolved: " + t
}

// headlineResult is one headline with its A/A control and publishability.
type headlineResult struct {
	Name         string   `json:"name"`
	Unit         string   `json:"unit"`
	Load         string   `json:"load"`
	VerdictCode  string   `json:"verdict_code"`
	VerdictText  string   `json:"verdict"`
	BudgetPct    *float64 `json:"budget_pct,omitempty"`
	WithinBudget *bool    `json:"upper_bound_below_budget,omitempty"`
	// CIHigh, RateShortfallAdjustmentPct and AdjustedCIHigh are set for the CPU
	// headline: the raw upper bound, the mean on-arm rate shortfall's CPU bias,
	// and their sum, the bound the budget decision uses.
	CIHigh                     *float64 `json:"ci_high,omitempty"`
	RateShortfallAdjustmentPct *float64 `json:"rate_shortfall_adjustment_pct,omitempty"`
	// SkippedWorkBoundPct is the priced work the agent left undone
	// (overhead_report_skipped.go), a separate term: AdjustedCIHigh = CIHigh +
	// RateShortfallAdjustmentPct + SkippedWorkBoundPct.
	SkippedWorkBoundPct *float64           `json:"skipped_work_bound_pct,omitempty"`
	SkippedWork         *skippedWorkResult `json:"skipped_work,omitempty"`
	AdjustedCIHigh      *float64           `json:"adjusted_ci_high,omitempty"`
	PacerDiagnostic     *pacerDiagnostic   `json:"pacer_histogram_diagnostic,omitempty"`
	// SignFlipCI is the distribution-free cross-check on the t bound (CPU only).
	SignFlipCI *signFlipCI `json:"signflip_ci,omitempty"`
	// CrossoverCI is the period-adjusted 2x2 crossover cross-check (CPU only).
	// QuotedAdjustedHigh is the upper bound the verdict text quotes: the larger of
	// the t and crossover adjusted bounds. The decision uses AdjustedCIHigh.
	CrossoverCI        *crossoverCI `json:"crossover_ci,omitempty"`
	QuotedAdjustedHigh *float64     `json:"quoted_adjusted_high,omitempty"`
	// AAPrecision is set for the CPU headline.
	AAPrecision         *aaPrecision `json:"aa_precision,omitempty"`
	AAIncludesZero      bool         `json:"aa_ci_includes_zero"`
	NoiseFloorHalfWidth float64      `json:"aa_noise_floor_ci95_half_width"`
	Publishable         bool         `json:"publishable"`
	Unpublishable       []string     `json:"unpublishable_reasons"`
	// UnpublishableCoded is Unpublishable as structured records, in the same order.
	UnpublishableCoded []codedReason  `json:"unpublishable_coded"`
	OnOff              reportAnalysis `json:"on_off"`
	AA                 reportAnalysis `json:"aa"`
}

// aaPrecision records the A/A precision gate: the A/A CPU half-width, its cap
// (aaMaxHalfWidthFrac of the budget), and whether the gate applied. It applies
// only to a favorable verdict; "exceeds" and "inconclusive" results stay
// publishable on a coarse A/A.
type aaPrecision struct {
	HalfWidth   float64 `json:"half_width"`
	Cap         float64 `json:"cap"`
	GateApplied bool    `json:"gate_applied"`
}

// favorableCPU reports whether a CPU verdict claims the agent fits the budget.
func favorableCPU(code string, adjHigh, budget float64) bool {
	return code == verdictWithin || (code == verdictNoDiff && adjHigh < budget)
}

// cpuResultFor is the fixed-load CPU headline of an on-off analysis, with the
// reasons that depend on its result (the A/A precision gate, the negative
// anomaly, the system-below-agent, sign-flip and crossover cross-checks). aa is
// nil when there is no A/A to judge the precision against. The verdict and the
// summary's report-derived carry both use it, so they cannot differ.
func cpuResultFor(on reportAnalysis, aa *reportAnalysis, rate rateAdjustment, skipped skippedWorkResult, budget float64, raw []byte) (headlineResult, reasonList, error) {
	cpu := headlineResult{
		Name: fmt.Sprintf("CPU delta at %s (fixed load)", on.Load), Unit: "% of one CPU, agent-on minus agent-off, system-wide",
		Load: on.Load, BudgetPct: &budget, OnOff: on,
	}
	if aa != nil {
		cpu.AA = *aa
	}
	cpu.RateShortfallAdjustmentPct = &rate.ShortfallPct
	skipped.setBoundOverHalfWidth(on.hasStats(), on.Headline.Stats.HalfWidth)
	skippedPct := skipped.BoundPct
	cpu.SkippedWorkBoundPct, cpu.SkippedWork = &skippedPct, &skipped
	cpu.PacerDiagnostic = &rate.Pacer
	var extra reasonList
	switch skipped.Status {
	case skippedWorkStatusNoInputs:
		extra.add(roleFixedOnOff, skipped.reason())
	default:
		extra.add(roleBPFCost, skipped.reason())
	}
	// Every decision bound is the t or crossover or sign-flip upper bound plus
	// the rate shortfall adjustment plus the skipped-work bound, as three
	// separate terms.
	adj := rate.ShortfallPct + skipped.BoundPct
	if !on.hasStats() {
		cpu.VerdictCode = verdictInsufficient
		cpu.VerdictText = "no verdict: " + on.StatsUnavailable
		return cpu, extra, nil
	}
	tAdjHigh := on.Headline.Stats.CIHigh + adj
	xo, err := crossoverFor(on.Pairs, rate)
	if err != nil {
		return headlineResult{}, reasonList{}, err
	}
	if err := xo.addSkippedWork(skipped); err != nil {
		return headlineResult{}, reasonList{}, err
	}
	quoted := quotedAdjustedHigh(tAdjHigh, &xo)
	cpu.VerdictCode, cpu.VerdictText = cpuVerdictQuoted(on.Headline.Stats, adj, budget, quoted)
	rawHigh := on.Headline.Stats.CIHigh
	adjHigh := tAdjHigh
	cpu.CIHigh, cpu.AdjustedCIHigh, cpu.QuotedAdjustedHigh = &rawHigh, &adjHigh, &quoted
	below := adjHigh < budget
	cpu.WithinBudget = &below
	if aa != nil && aa.hasStats() {
		prec, precReason := aaPrecisionFor(cpu.VerdictCode, aa.Headline.Stats.HalfWidth, adjHigh, budget)
		cpu.AAPrecision = &prec
		extra.add(roleFixedAA, precReason)
	}
	if cpu.VerdictCode == verdictAnomalyNegative {
		extra.add(roleFixedOnOff, fmt.Sprintf("%s: %s", reasonAnomalyNegativeCPU, cpu.VerdictText))
	}
	sum := sha256.Sum256(raw)
	sf, sfReason := evaluateSignFlip(cpu.VerdictCode, on.Headline.Stats, rate.ShortfallPct, skipped.BoundPct, budget, binary.BigEndian.Uint64(sum[:8]))
	cpu.SignFlipCI = sf
	xoReason := xo.applyGate(cpu.VerdictCode, on.Headline.Stats, adjHigh, budget)
	cpu.CrossoverCI = &xo
	extra.add(roleFixedOnOff, systemBelowAgentReason(rawHigh, meanAgentPct(on)))
	extra.add(roleFixedOnOff, sfReason)
	extra.add(roleFixedOnOff, xoReason)
	return cpu, extra, nil
}

// aaPrecisionFor evaluates the A/A precision gate for the CPU headline.
func aaPrecisionFor(code string, halfWidth, adjHigh, budget float64) (aaPrecision, string) {
	p := aaPrecision{HalfWidth: halfWidth, Cap: aaMaxHalfWidthFrac * budget, GateApplied: favorableCPU(code, adjHigh, budget)}
	if p.GateApplied && !(halfWidth <= p.Cap) {
		return p, fmt.Sprintf("%s: A/A CPU half-width %.4f exceeds the cap of %.4f (budget/3) for a favorable verdict", reasonAAHalfWidth, halfWidth, p.Cap)
	}
	return p, ""
}

// systemBelowAgentReason is the accounting check: the system-wide delta's
// upper bound cannot be below the CPU the agent process itself used.
func systemBelowAgentReason(ciHigh, agentMean float64) string {
	if ciHigh < agentMean {
		return fmt.Sprintf("%s: system-wide delta upper bound %+.4f is below the agent process mean %.4f; the system accounting is missing CPU the agent used", reasonSystemBelowAgent, ciHigh, agentMean)
	}
	return ""
}

// meanAgentPct is the mean agent-process CPU over the valid blocks' on arms.
func meanAgentPct(a reportAnalysis) float64 {
	if len(a.Pairs) == 0 {
		return 0
	}
	var sum float64
	for _, p := range a.Pairs {
		sum += p.TestAgentPct
	}
	return sum / float64(len(a.Pairs))
}

type statsMethods struct {
	TQuantile string `json:"t_quantile"`
	PValue    string `json:"p_value"`
	Pairing   string `json:"pairing"`
}

type overheadVerdict struct {
	SchemaVersion int      `json:"schema_version"`
	GeneratedAt   string   `json:"generated_at"`
	Publishable   bool     `json:"publishable"`
	Unpublishable []string `json:"unpublishable_reasons"`
	// UnpublishableCoded is Unpublishable as structured records, in the same
	// order; every section's reasons have one.
	UnpublishableCoded []codedReason `json:"unpublishable_coded"`
	// BlockFailures lists every agent- or harness-caused reason in a block of the
	// on-off and A/A inputs, with the input's role. It is always present, [] when
	// there is none.
	BlockFailures []blockFailure `json:"block_failures"`
	// Inputs hash exactly the bytes parsed; Ledger is the run ledger's record,
	// absent only when no ledger was given (which makes the result unpublishable).
	Inputs []inputRecord `json:"inputs"`
	Ledger *inputRecord  `json:"ledger,omitempty"`
	Host   verdictHost   `json:"host"`
	// AnalyzerBinary is the build of the overhead-report that wrote this verdict.
	AnalyzerBinary binaryInfo `json:"analyzer_binary"`
	// Calibration is the recomputed closed-W recommendation; set with closed reports.
	Calibration *calibrationVerdict `json:"calibration,omitempty"`
	Memory      memoryVerdict       `json:"memory"`
	// AgentHarm is the agent's counted harm and reported events for every on arm
	// of every on-off input and every loss repeat, with per-connection rates: the
	// saturation characterization the claim rule requires in the same document.
	AgentHarm     []agentHarmRow  `json:"agent_counted_harm"`
	Loss          lossAtFixedLoad `json:"loss_at_fixed_load"`
	AllowDirty    bool            `json:"allow_dirty"`
	DirtyFindings []string        `json:"dirty_findings_waived"`
	BudgetPct     float64         `json:"budget_pct"`
	Methods       statsMethods    `json:"statistics"`
	CPUDelta      headlineResult  `json:"cpu_delta_at_fixed_load"`
	Throughput    *headlineResult `json:"throughput_delta_at_saturation,omitempty"`
}

// gateReasons lists why a headline is not publishable, given the on-off and
// A/A analyses. The refusal checks have already passed.
func gateReasons(onoff, aa reportAnalysis, onoffRole, aaRole string) reasonList {
	var out reasonList
	switch {
	case !onoff.hasStats():
		out.add(onoffRole, onoff.tooFewValidReason())
	case onoff.Valid < minPublishBlocks:
		out.add(onoffRole, fmt.Sprintf("%s: only %d valid on-off blocks, need at least %d", codeTooFewValidBlocks, onoff.Valid, minPublishBlocks))
	}
	// An A/A with no interval says nothing about the harness, so its CI is not
	// read as "includes 0".
	switch {
	case !aa.hasStats():
		out.add(aaRole, aa.tooFewValidReason())
	case !aa.Headline.Stats.includesZero():
		out.add(aaRole, fmt.Sprintf("%s: A/A control CI %+.3f to %+.3f excludes 0: the harness shows a difference between identical arms", codeAAExcludesZero, aa.Headline.Stats.CILow, aa.Headline.Stats.CIHigh))
	}
	for _, f := range onoff.LossFailures {
		out.add(onoffRole, codeOnArmGateFailed+": "+f)
	}
	return out
}

func analyzePair(onoffIn, aaIn overheadInput, headline string) (reportAnalysis, reportAnalysis, error) {
	on, err := analyzeOverheadReport(onoffIn, headline)
	if err != nil {
		return on, reportAnalysis{}, err
	}
	aa, err := analyzeOverheadReport(aaIn, headline)
	return on, aa, err
}

// checkPair verifies the roles and load kind of an on-off/A-A pair.
func checkPair(onoff, aa overheadInput, kind string) error {
	if onoff.Rep.OverheadMode != overheadOnOff {
		return fmt.Errorf("%s: overhead_mode is %q, want %q", onoff.Path, onoff.Rep.OverheadMode, overheadOnOff)
	}
	if aa.Rep.OverheadMode != overheadAA {
		return fmt.Errorf("%s: overhead_mode is %q, want %q", aa.Path, aa.Rep.OverheadMode, overheadAA)
	}
	for _, in := range []overheadInput{onoff, aa} {
		if !strings.HasPrefix(in.Rep.Load, kind+":") {
			return fmt.Errorf("%s: load %q is not a %s load", in.Path, in.Rep.Load, kind)
		}
	}
	return nil
}

// buildOverheadVerdict refuses, analyzes and judges. closedOnOff and closedAA
// are both nil or both set. cal is the calibrate report; closed reports without
// one are unpublishable, and one without closed reports is refused. loss is the
// observer-on rate-sweep and led the run ledger; without either the result is
// unpublishable. cost is the bpf_stats_enabled rate-sweep that prices the
// skipped-work bound; without it the CPU result is unpublishable.
func buildOverheadVerdict(fixedOnOff, fixedAA overheadInput, closedOnOff, closedAA *overheadInput, cal *calibrationInput, loss *lossRunInput, cost *bpfCostInput, led *ledgerInput, budget float64, allowDirty bool) (overheadVerdict, error) {
	if math.IsNaN(budget) || math.IsInf(budget, 0) || budget <= 0 {
		return overheadVerdict{}, fmt.Errorf("--budget-pct %v must be positive", budget)
	}
	if (closedOnOff == nil) != (closedAA == nil) {
		return overheadVerdict{}, errors.New("--closed-onoff and --closed-aa must be given together")
	}
	if err := checkPair(fixedOnOff, fixedAA, loadFixed); err != nil {
		return overheadVerdict{}, err
	}
	if closedOnOff != nil {
		if err := checkPair(*closedOnOff, *closedAA, loadClosed); err != nil {
			return overheadVerdict{}, err
		}
	}
	if cal != nil && closedOnOff == nil {
		return overheadVerdict{}, errors.New("--calibration fixes the closed W and is only used with --closed-onoff and --closed-aa")
	}

	// Every block is gated again here, so the analysis pairs the recomputed
	// statuses and never the recorded ones.
	var regateRefusals []string
	var regateReasons reasonList
	blockFailures := []blockFailure{}
	regate := func(role string, in overheadInput) overheadInput {
		r := regateInput(in, role)
		regateRefusals = append(regateRefusals, r.Refusals...)
		regateReasons.addAll(role, r.Unpublishable)
		blockFailures = append(blockFailures, r.Failures...)
		return r.Input
	}
	fixedOnOff, fixedAA = regate(roleFixedOnOff, fixedOnOff), regate(roleFixedAA, fixedAA)
	if closedOnOff != nil {
		co, ca := regate(roleClosedOnOff, *closedOnOff), regate(roleClosedAA, *closedAA)
		closedOnOff, closedAA = &co, &ca
	}

	pairs := [][2]overheadInput{{fixedOnOff, fixedAA}}
	ins := []roleInput{{roleFixedOnOff, fixedOnOff}, {roleFixedAA, fixedAA}}
	if closedOnOff != nil {
		pairs = append(pairs, [2]overheadInput{*closedOnOff, *closedAA})
		ins = append(ins, roleInput{roleClosedOnOff, *closedOnOff}, roleInput{roleClosedAA, *closedAA})
	}

	// The calibration joins the identity, revision and machine checks as one more
	// input; its own gates are compared to nothing.
	all := ins
	var calDirty []string
	if cal != nil {
		all = append(slices.Clone(ins), roleInput{roleCalibration, cal.asOverheadInput()})
		calDirty = binaryProblems("bench binary", cal.Rep.Provenance.BenchBinary)
	}
	// The loss run joins them too: same boot and machine, same builds.
	if loss != nil {
		all = append(slices.Clone(all), roleInput{roleLossRun, loss.asOverheadInput()})
	}
	// So does the cost calibration. It is a rate-sweep of the shipped daemon, so
	// its builds are checked like the loss run's.
	if cost != nil {
		all = append(slices.Clone(all), roleInput{roleBPFCost, cost.asOverheadInput()})
	}

	refusals, dirty := regateRefusals, []string(nil)
	// This binary re-derives every gate, so its own build is checked like the
	// collectors': a modified or unknown build is dirty.
	analyzer := analyzerBinary()
	for _, r := range analyzerProblems(analyzer) {
		dirty = append(dirty, "overhead-report: "+r)
	}
	fixedRate, err := parseLoadSpec(fixedOnOff.Rep.Load)
	if err != nil {
		refusals = append(refusals, fixedOnOff.Path+": "+err.Error())
	}
	if loss != nil {
		refusals = append(refusals, lossRunRefusals(*loss)...)
		dirty = append(dirty, lossRunDirty(*loss)...)
	}
	if cost != nil {
		refusals = append(refusals, bpfCostRefusals(*cost, fixedOnOff)...)
		dirty = append(dirty, rateSweepDirty(cost.Path, cost.Rep, "cost calibration daemon")...)
	}
	if cal != nil {
		refusals = append(refusals, calibrationRefusals(*cal, []overheadInput{*closedOnOff, *closedAA})...)
		for _, r := range calDirty {
			dirty = append(dirty, cal.Path+": "+r)
		}
	}
	for _, p := range pairs {
		for _, in := range p {
			h, d := inputRefusals(in)
			for _, r := range h {
				refusals = append(refusals, in.Path+": "+r)
			}
			for _, r := range d {
				dirty = append(dirty, in.Path+": "+r)
			}
		}
		for _, r := range pairMismatches(p[0], p[1]) {
			refusals = append(refusals, fmt.Sprintf("%s vs %s: %s", p[0].Path, p[1].Path, r))
		}
	}
	rate, rateRefusals := rateAdjustmentFor(fixedOnOff)
	refusals = append(refusals, rateRefusals...)
	var seedReasons reasonList
	for _, r := range ins {
		sr, su := seedChecks(r.In)
		refusals = append(refusals, sr...)
		seedReasons.addAll(r.Role, su)
	}
	var ledgerFound ledgerFindings
	if led != nil {
		var subjects []ledgerSubject
		for _, r := range all {
			switch r.Role {
			case roleBPFCost:
				subjects = append(subjects, cost.ledgerSubject())
			case roleLossRun:
				subjects = append(subjects, loss.ledgerSubject())
			default:
				subjects = append(subjects, ledgerSubjectFor(r.Role, r.In))
			}
		}
		ledgerFound = checkLedger(*led, subjects)
		refusals = append(refusals, ledgerFound.Refusals...)
	}
	refusals = append(refusals, identityRefusals(all)...)
	refusals = append(refusals, revisionRefusals(all)...)
	if !allowDirty {
		refusals = append(refusals, dirty...)
	}
	if len(refusals) > 0 {
		return overheadVerdict{}, fmt.Errorf("refusing to analyze:\n  %s", strings.Join(refusals, "\n  "))
	}

	v := overheadVerdict{
		SchemaVersion: verdictSchemaVersion,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		AllowDirty:    allowDirty,
		DirtyFindings: []string{},
		BudgetPct:     budget,
		Methods: statsMethods{
			TQuantile: tMethod,
			PValue:    fmt.Sprintf("exact two-sided sign-flip randomization test on |sum of differences|, all 2^n sign patterns, n <= %d (more valid blocks is an error)", maxSignFlipN),
			Pairing:   "the two arms of each valid block; excluded and invalid blocks are counted and listed, never used",
		},
		Host: buildHost(fixedOnOff, closedOnOff, budget),
	}
	var vr reasonList
	for _, r := range all {
		vr.addAll(r.Role, machineIDUnpublishable([]roleInput{r}))
	}
	vr.addList(regateReasons)
	vr.addAll(roleVerdict, scopeUnpublishable(fixedOnOff.Rep.Load, budget))
	v.AnalyzerBinary = analyzer
	vr.add(roleVerdict, analyzerMismatchReason(analyzer, v.Host.BenchRevision))
	vr.addAll(roleVerdict, protocolNotPinnedReasons())
	vr.addList(seedReasons)
	if led != nil {
		rec := ledgerRecord(*led)
		v.Ledger = &rec
		v.Host.LedgerID = led.Header.LedgerID
		for i, t := range ledgerFound.Unpublishable {
			vr.add(ledgerFound.Roles[i], t)
		}
	} else {
		vr.add(roleVerdict, codeLedgerMissing+": no --ledger was given, so no input can be matched to a complete run and no other run of its role can be ruled out")
	}
	v.BlockFailures = blockFailures
	for _, r := range all {
		v.Inputs = append(v.Inputs, recordInput(r.Role, r.In))
	}
	onoffs := []roleInput{ins[0]}
	if closedOnOff != nil {
		onoffs = append(onoffs, roleInput{roleClosedOnOff, *closedOnOff})
	}
	v.Memory = memoryVerdictFor(onoffs)
	v.AgentHarm = agentHarmFor(onoffs, loss)
	v.Loss = lossAtFixedLoadFor(loss, fixedRate.Rate, protocolLossTolerance)
	if loss != nil && loss.Rep.LossTolerance != nil {
		tol := float64(*loss.Rep.LossTolerance)
		v.Host.LossTolerance = &tol
	}
	if allowDirty {
		v.DirtyFindings = dirty
		vr.add(roleVerdict, codeAllowDirty+": --allow-dirty was given: local testing only, never publishable")
	}
	v.Unpublishable, v.UnpublishableCoded = vr.strs(), vr.codeds()

	on, aa, err := analyzePair(fixedOnOff, fixedAA, seriesBusyDelta)
	if err != nil {
		return overheadVerdict{}, err
	}
	var costs *bpfCosts
	var costReason string
	var costRecord *inputRecord
	if cost != nil {
		c, why := bpfCostsFor(*cost, fixedRate.Rate)
		costs, costReason = &c, why
		rec := recordInput(roleBPFCost, cost.asOverheadInput())
		costRecord = &rec
	}
	skipped := skippedWorkBoundFor(fixedOnOff, costs, costReason, costRecord)
	cpu, extra, err := cpuResultFor(on, &aa, rate, skipped, budget, fixedOnOff.Raw)
	if err != nil {
		return overheadVerdict{}, err
	}
	gate := fillHeadline(&cpu, roleFixedOnOff, roleFixedAA)
	gate.addList(extra)
	cpu.Unpublishable, cpu.UnpublishableCoded = gate.strs(), gate.codeds()
	cpu.Publishable = len(cpu.Unpublishable) == 0
	v.CPUDelta = cpu

	if closedOnOff != nil {
		on, aa, err := analyzePair(*closedOnOff, *closedAA, seriesSuccessChange)
		if err != nil {
			return overheadVerdict{}, err
		}
		tp := headlineResult{
			Name: "Throughput delta at saturation (closed load)", Unit: "% change in successes per second, agent-on vs agent-off",
			Load: on.Load, OnOff: on, AA: aa,
		}
		if on.hasStats() {
			tp.VerdictCode, tp.VerdictText = throughputVerdict(on.Headline.Stats)
		} else {
			tp.VerdictCode, tp.VerdictText = verdictInsufficient, "no verdict: "+on.StatsUnavailable
		}
		tpReasons := fillHeadline(&tp, roleClosedOnOff, roleClosedAA)
		closedW := v.Host.Closed.ClosedW
		if cal != nil {
			cv := buildCalibrationVerdict(*cal, closedW)
			v.Calibration = &cv
		}
		tpReasons.addAll(roleCalibration, calibrationReasons(v.Calibration, closedW))
		if tp.VerdictCode == verdictAnomalyPositiveTput {
			tpReasons.add(roleClosedOnOff, fmt.Sprintf("%s: %s", reasonAnomalyPositiveTP, tp.VerdictText))
		}
		tp.Unpublishable, tp.UnpublishableCoded = tpReasons.strs(), tpReasons.codeds()
		tp.Publishable = len(tp.Unpublishable) == 0
		v.Throughput = &tp
	}

	v.Publishable = len(v.Unpublishable) == 0 && len(v.CPUDelta.Unpublishable) == 0 && v.Memory.Publishable && v.Loss.Publishable &&
		(v.Throughput == nil || len(v.Throughput.Unpublishable) == 0)
	// Every reason must be a registered code with a role, in every section.
	if err := checkVerdictReasons(v); err != nil {
		return overheadVerdict{}, err
	}
	return v, nil
}

// fillHeadline sets the A/A fields and the gate reasons of a headline whose
// on-off and A/A inputs have the given roles.
func fillHeadline(h *headlineResult, onoffRole, aaRole string) reasonList {
	h.AAIncludesZero = h.AA.hasStats() && h.AA.Headline.Stats.includesZero()
	h.NoiseFloorHalfWidth = h.AA.Headline.Stats.HalfWidth
	reasons := gateReasons(h.OnOff, h.AA, onoffRole, aaRole)
	h.Unpublishable, h.UnpublishableCoded = reasons.strs(), reasons.codeds()
	h.Publishable = len(h.Unpublishable) == 0
	return reasons
}

func (v overheadVerdict) summary() string {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }

	p("OVERHEAD VERDICT\n\n")
	p("%s\n  %s\n", v.CPUDelta.Name, v.CPUDelta.VerdictText)
	p("  n=%d valid blocks, p=%s (sign-flip)\n", v.CPUDelta.OnOff.Headline.Stats.N, pValueText(v.CPUDelta.OnOff.Headline.Stats.PValue))
	if c := v.CPUDelta; c.CIHigh != nil && c.RateShortfallAdjustmentPct != nil && c.AdjustedCIHigh != nil {
		skipped := 0.0
		if c.SkippedWorkBoundPct != nil {
			skipped = *c.SkippedWorkBoundPct
		}
		p("  upper bound: raw %+.4f + rate shortfall adjustment %.4f + skipped-work bound %.4f = adjusted %+.4f (the budget decision uses the adjusted bound)\n", *c.CIHigh, *c.RateShortfallAdjustmentPct, skipped, *c.AdjustedCIHigh)
		if c.SkippedWork != nil && c.SkippedWork.Status != skippedWorkStatusComputed {
			p("  skipped-work bound not computed (%s)\n", c.SkippedWork.Status)
		}
		if w := c.SkippedWork; w != nil {
			if w.BoundOverHalfWidth != nil {
				p("  skipped-work bound is %.3f times the CI half-width\n", *w.BoundOverHalfWidth)
			} else {
				p("  skipped-work bound over the CI half-width: not available (%s)\n", w.BoundOverHalfWidthNote)
			}
		}
		if c.QuotedAdjustedHigh != nil {
			p("  quoted upper bound: %+.4f (the larger of the t and crossover adjusted bounds)\n", *c.QuotedAdjustedHigh)
		}
	}
	if xo := v.CPUDelta.CrossoverCI; xo != nil {
		switch {
		case xo.Error != "":
			p("  crossover cross-check: not available (%s), gate applied %v\n", xo.Error, xo.GateApplied)
		default:
			p("  crossover 95%% CI (period-adjusted 2x2, %d test-first and %d test-second blocks): %+.4f to %+.4f, estimate %+.4f, position effect %+.4f, imbalance shift %+.4f, rate-adjusted upper bound %+.4f, gate applied %v\n",
				xo.NTestFirst, xo.NTestSecond, xo.Low, xo.High, xo.Estimate, xo.PositionEffect, xo.ImbalanceShift, xo.AdjustedHigh, xo.GateApplied)
		}
		if xo.Note != "" {
			p("  note: %s\n", xo.Note)
		}
	}
	if sf := v.CPUDelta.SignFlipCI; sf != nil {
		switch {
		case sf.Error != "":
			p("  sign-flip cross-check: not available (%s), gate applied %v\n", sf.Error, sf.GateApplied)
		default:
			m := sf.Method
			if sf.Draws > 0 {
				m = fmt.Sprintf("%s, %d draws", m, sf.Draws)
			}
			p("  sign-flip 95%% CI (test inversion, %s): %+.4f to %+.4f, rate-adjusted upper bound %+.4f, gate applied %v\n", m, sf.Low, sf.High, sf.AdjustedHigh, sf.GateApplied)
		}
		if sf.Note != "" {
			p("  note: %s\n", sf.Note)
		}
	}
	if d := v.CPUDelta.PacerDiagnostic; d != nil {
		p("  pacer wakes by dials dispatched (diagnostic only), summed over valid blocks:\n")
		for _, s := range []struct {
			name string
			side pacerSide
		}{{"on ", d.On}, {"off", d.Off}} {
			p("    %s: 1:%d 2:%d 3-5:%d 6+:%d, max dispatch %d, window dropped %d (%d arms, %d without a record)\n",
				s.name, s.side.Wakes1, s.side.Wakes2, s.side.Wakes3to5, s.side.Wakes6Plus, s.side.MaxDispatch, s.side.WindowDropped, s.side.Arms, s.side.ArmsNoRecord)
		}
	}
	if v.Throughput != nil {
		s := v.Throughput.OnOff.Headline.Stats
		p("\n%s\n  %s\n  n=%d valid blocks, p=%s (sign-flip)\n", v.Throughput.Name, v.Throughput.VerdictText, s.N, pValueText(s.PValue))
	} else {
		p("\n%s: not analyzed (no closed-load reports given)\n", "Throughput delta at saturation (closed load)")
	}

	p("\nMemory verdict: %s", v.Memory.VerdictText)
	for _, n := range v.Memory.Notes {
		p(" (%s)", n)
	}
	p("\n")
	if c := v.Calibration; c != nil {
		if c.RecomputedW != nil {
			p("Calibration %s: recomputed W=%d (closed W used %d): %s\n", c.Input.Path, *c.RecomputedW, c.ClosedW, c.Reason)
		} else {
			p("Calibration %s: no W qualifies (closed W used %d): %s\n", c.Input.Path, c.ClosedW, c.Reason)
		}
	}

	if len(v.AgentHarm) > 0 {
		p("Agent counted harm and reported events, per on arm and loss repeat (per-connection rate = count / connects the hook saw):\n")
		for _, r := range v.AgentHarm {
			conn := "n/a"
			if r.Connections != nil {
				conn = fmt.Sprint(*r.Connections)
			}
			if r.GeneratorConnects != nil && r.OtherConnects != nil {
				conn += fmt.Sprintf(" (generator %d, other %d)", *r.GeneratorConnects, *r.OtherConnects)
			}
			p("  %s %s [%s, %s] connects %s:", r.Role, r.Where, r.Status, r.Kind, conn)
			for _, m := range r.Counted {
				p(" %s=%d", m.Item, m.N)
				if rate, ok := r.PerConnection[m.Item]; ok {
					p(" (%.3g/conn)", rate)
				}
			}
			if len(r.BlockingCodes) > 0 {
				p("  BLOCKS: %s", strings.Join(r.BlockingCodes, ", "))
			}
			p("\n")
		}
	}

	l := v.Loss
	p("Loss at %d/s (observer-on rate-sweep): no_unexplained_loss_supported %v, on_target %v, %d repeats, publishable %v\n",
		l.RatePerSec, l.NoUnexplainedLossSupported, l.OnTarget, len(l.Repeats), l.Publishable)
	if len(l.Blockers) > 0 {
		p("  blockers: %s\n", strings.Join(l.Blockers, ", "))
	}
	for _, r := range l.Repeats {
		p("  repeat %d: /top polls per steady second %s (diagnostic; the observer polls every %d ms, so about %d)\n",
			r.RunIndex, polledText(r.TopPollsPerSec), topSamplerPollInterval.Milliseconds(), time.Second/topSamplerPollInterval)
	}

	p("\nPUBLISHABLE: %v\n", v.Publishable)
	if !v.Publishable {
		p("*** NOT PUBLISHABLE ***\n")
		for _, r := range v.Unpublishable {
			p("  - %s\n", r)
		}
		for _, r := range l.Unpublishable {
			p("  - [loss] %s\n", r)
		}
		for _, r := range v.Memory.Unpublishable {
			p("  - [memory] %s\n", r)
		}
		for _, h := range v.headlines() {
			for _, r := range h.Unpublishable {
				p("  - [%s] %s\n", h.Load, r)
			}
		}
	}
	p("\nHost: boot %s machine %s instance %s (%s), kernel %s, preempt %s\n",
		v.Host.BootID, v.Host.MachineID, v.Host.InstanceID, v.Host.InstanceType, v.Host.KernelRelease, v.Host.PreemptMode)
	p("Analyzer: overhead-report build %s\n", analyzerLabel(v.AnalyzerBinary))
	for _, in := range v.Inputs {
		p("Input %s: %s sha256 %s (%d bytes)\n", in.Role, in.Path, in.SHA256, in.Bytes)
	}
	if l := v.Ledger; l != nil {
		p("Ledger: %s sha256 %s (%d bytes)\n", l.Path, l.SHA256, l.Bytes)
	}
	for _, r := range v.DirtyFindings {
		p("  waived by --allow-dirty: %s\n", r)
	}

	for _, h := range v.headlines() {
		p("\n== %s (%s) ==\n", h.Name, h.Load)
		a := h.AA.Headline.Stats
		if h.AA.hasStats() {
			p("A/A control: mean %+.4f, 95%% CI %+.4f to %+.4f, includes 0: %v\n", a.Mean, a.CILow, a.CIHigh, h.AAIncludesZero)
		} else {
			p("A/A control: no interval (%s)\n", h.AA.StatsUnavailable)
		}
		if h.AA.hasStats() && !h.AAIncludesZero {
			p("*** A/A CI EXCLUDES 0: THE HARNESS FINDS A DIFFERENCE BETWEEN IDENTICAL ARMS; NOT PUBLISHABLE ***\n")
		}
		p("A/A noise floor (CI half-width): %.4f %s\n", h.NoiseFloorHalfWidth, h.OnOff.Headline.Unit)
		if pr := h.AAPrecision; pr != nil {
			p("A/A precision gate: half-width %.4f, cap %.4f (budget/3), applied: %v\n", pr.HalfWidth, pr.Cap, pr.GateApplied)
		}
		writeAnalysis(&b, "on-off", h.OnOff)
		writeAnalysis(&b, "A/A", h.AA)
	}
	p("\nStatistics: t quantile: %s\n", tMethod)
	return b.String()
}

func (v overheadVerdict) headlines() []headlineResult {
	out := []headlineResult{v.CPUDelta}
	if v.Throughput != nil {
		out = append(out, *v.Throughput)
	}
	return out
}

func writeAnalysis(b *strings.Builder, role string, a reportAnalysis) {
	p := func(format string, args ...any) { fmt.Fprintf(b, format, args...) }
	p("\n[%s] %s  blocks: %d requested, %d valid, %d excluded for steal, %d excluded for environment, %d invalid (steal limit %v%%)\n",
		role, a.Path, a.Requested, a.Valid, a.ExcludedSteal, a.ExcludedEnv, a.Invalid, a.StealLimitPct)
	for _, e := range a.Excluded {
		p("  excluded block %d (%s): %s\n", e.Block, e.Status, e.Reason)
	}
	s := a.Headline.Stats
	if !a.hasStats() {
		p("  %s [%s]: no statistics (%s)\n", a.Headline.Name, a.Headline.Unit, a.StatsUnavailable)
	} else {
		p("  %s [%s]: mean %+.4f, sd %.4f, n %d, 95%% CI %+.4f to %+.4f (t %.4f, df %d), sign-flip p %s\n",
			a.Headline.Name, a.Headline.Unit, s.Mean, s.SD, s.N, s.CILow, s.CIHigh, s.TCrit, s.DF, pValueText(s.PValue))
	}
	for _, c := range a.Components {
		cs := c.Stats
		p("  component %s [%s]: mean %+.4f, sd %.4f, 95%% CI %+.4f to %+.4f\n", c.Name, c.Unit, cs.Mean, cs.SD, cs.CILow, cs.CIHigh)
	}
	if d := a.TWOverflow; d != nil {
		p("  tcp_tw_overflow_delta over %d valid blocks (diagnostic, %s): %s arm %d, %s arm %d (%d arms without a record)\n",
			d.Blocks, "not gated for a closed load", a.TestLabel, d.TestSum, a.RefLabel, d.RefSum, d.NoRecord)
	}
	if m := a.Memory; m != nil {
		p("  memory (max over %d fresh daemons): VmHWM %.2f MiB (target 75 MiB: %s), VmRSS %.2f MiB, BPF maps %.2f MiB (source: %s)\n",
			m.Blocks, mib(m.MaxVmHWMBytes), passFail(m.HWMWithinTarget), mib(m.MaxVmRSSBytes), mib(m.MaxBPFMemBytes), strings.Join(m.BPFMemSources, ", "))
	}
	if d := a.Position; d != nil {
		p("  position diagnostic (not gated), %s minus %s busy delta: %s-first blocks n=%d mean %s, %s-second blocks n=%d mean %s, difference %s\n",
			a.TestLabel, a.RefLabel, a.TestLabel, d.TestFirst.N, fmtPtr(d.TestFirst.Mean), a.TestLabel, d.TestSecond.N, fmtPtr(d.TestSecond.Mean), fmtPtr(d.TestFirstMinusTestSecond))
		p("    first arm minus second arm busy: n=%d mean %s sd %s; lag-1 autocorrelation of deltas %s; steal exclusions by triggering arm %v\n",
			d.FirstArmMinusSecondArm.N, fmtPtr(d.FirstArmMinusSecondArm.Mean), fmtPtr(d.FirstArmMinusSecondArm.SD), fmtPtr(d.Lag1Autocorrelation), d.StealExclusionsByArm)
	}
	for _, w := range a.Warnings {
		p("  WARNING %s\n", w)
	}
	for _, f := range a.LossFailures {
		p("  LOSS GATE FAILED %s\n", f)
	}
	p("  raw pairs (test = %s, ref = %s):\n", a.TestLabel, a.RefLabel)
	for _, r := range a.Pairs {
		p("    block %d order %v: busy %.4f vs %.4f (delta %+.4f), successes/s %.1f vs %.1f (%+.3f%%), agent %.4f, remainder %+.4f vs %+.4f, cpu us/conn %.2f vs %.2f, tw overflow %s vs %s\n",
			r.Block, r.Order, r.TestBusyPct, r.RefBusyPct, r.BusyPctDelta, r.TestSuccPerSec, r.RefSuccPerSec, r.SuccPctChange,
			r.TestAgentPct, r.TestRemainder, r.RefRemainder, r.TestCPUUsPerOK, r.RefCPUUsPerOK, u64OrNA(r.TestTWOverflow), u64OrNA(r.RefTWOverflow))
	}
}

func u64OrNA(v *uint64) string {
	if v == nil {
		return "n/a"
	}
	return fmt.Sprintf("%d", *v)
}

func mib(b uint64) float64 { return float64(b) / (1 << 20) }

func passFail(ok bool) string {
	if ok {
		return "within"
	}
	return "EXCEEDED"
}

func runOverheadReportCmd(args []string) error {
	flags := flag.NewFlagSet("overhead-report", flag.ContinueOnError)
	onoff := flags.String("onoff", "", "fixed-load on-off overhead report (required)")
	aa := flags.String("aa", "", "fixed-load A/A overhead report (required)")
	closedOnOff := flags.String("closed-onoff", "", "closed-load on-off overhead report")
	closedAA := flags.String("closed-aa", "", "closed-load A/A overhead report")
	calibration := flags.String("calibration", "", "calibrate report that fixed the closed W (required with closed-load reports)")
	lossRun := flags.String("loss-run", "", "observer-on rate-sweep report at the fixed rate, taken with --loss-tolerance (required for a publishable result)")
	bpfCost := flags.String("bpf-cost-calibration", "", "the rate-sweep report taken with --cost-calibration (kernel.bpf_stats_enabled=1, at the fixed rate): prices the skipped-work bound (required for a publishable result)")
	ledgerPath := flags.String("ledger", "", "the machine's run ledger (a copy of "+defaultLedgerPath+" is fine); without it the result is never publishable")
	budget := flags.Float64("budget-pct", 3, "CPU budget, percent of one CPU")
	allowDirty := flags.Bool("allow-dirty", false, "accept unstamped or modified builds for local testing; the output is then never publishable")
	out := flags.String("out", "", "output verdict JSON path (required)")
	const usage = "usage: pathpulse-bench overhead-report --onoff fixed.json --aa fixed-aa.json [--closed-onoff closed.json --closed-aa closed-aa.json --calibration cal.json] --loss-run sweep.json --bpf-cost-calibration cost.json --ledger ledger.jsonl [--budget-pct 3] [--allow-dirty] --out verdict.json"
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%s: %w", usage, err)
	}
	if flags.NArg() != 0 || *onoff == "" || *aa == "" || *out == "" {
		return errors.New(usage)
	}
	if (*closedOnOff == "") != (*closedAA == "") {
		return fmt.Errorf("--closed-onoff and --closed-aa must be given together: %s", usage)
	}
	if err := refuseExistingOutput(*out); err != nil {
		return err
	}
	load := func(path string) (overheadInput, error) { return loadOverheadInput(path) }
	fo, err := load(*onoff)
	if err != nil {
		return err
	}
	fa, err := load(*aa)
	if err != nil {
		return err
	}
	var co, ca *overheadInput
	if *closedOnOff != "" {
		x, err := load(*closedOnOff)
		if err != nil {
			return err
		}
		y, err := load(*closedAA)
		if err != nil {
			return err
		}
		co, ca = &x, &y
	}
	var cal *calibrationInput
	if *calibration != "" {
		c, err := loadCalibrationInput(*calibration)
		if err != nil {
			return err
		}
		cal = &c
	}
	var loss *lossRunInput
	if *lossRun != "" {
		l, err := loadLossRunInput(*lossRun)
		if err != nil {
			return err
		}
		loss = &l
	}
	var led *ledgerInput
	if *ledgerPath != "" {
		l, err := loadLedgerInput(*ledgerPath)
		if err != nil {
			return err
		}
		led = &l
	}
	var cost *bpfCostInput
	if *bpfCost != "" {
		c, err := loadBPFCostInput(*bpfCost)
		if err != nil {
			return err
		}
		cost = &c
	}
	v, err := buildOverheadVerdict(fo, fa, co, ca, cal, loss, cost, led, *budget, *allowDirty)
	if err != nil {
		return err
	}
	if err := writeJSONAtomic(*out, v); err != nil {
		return err
	}
	fmt.Print(v.summary())
	fmt.Fprintf(os.Stderr, "pathpulse-bench: wrote %s (publishable: %v)\n", *out, v.Publishable)
	return nil
}
