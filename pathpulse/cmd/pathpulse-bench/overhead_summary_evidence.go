package main

// overhead-summary replacement evidence. An instance may be replaced only
// when what went wrong with it was not the agent's and no result against the
// claim is being set aside. The instance log says why; this file checks the
// evidence the log supplies for it. Every check is a pure function over loaded
// data: runOverheadSummaryCmd reads and hashes the files (loadEvidenceFiles),
// and these functions compare the bytes with the logged hashes.
//
// A replaced entry takes one of these paths:
//
//	incomplete run claim_run_incomplete alone: its last off-box ledger copy and
//	               the reports that ledger hashes, for an instance whose claim
//	               run did not complete (overhead_summary_incomplete.go).
//	launch failed  instance_launch_failed alone, no ledger_id, no evidence.
//	lost, bare     instance_lost alone for an instance that never recorded a run
//	               (no ledger_id), no evidence.
//	lost, recorded instance_lost alone for an instance with a ledger_id: its last
//	               off-box ledger copy (role ledger), the report of every run the
//	               ledger shows complete (role report), the verdict when its fixed
//	               on-off and A/A runs are both complete (role verdict), and an
//	               aws_record file.
//	verdict        reasons that are E-class codes or harness codes whose cause does
//	               not depend on the arm, with exactly one verdict as evidence.
//
// Whatever the path, a replacement never removes evidence against the claim:
// a valid CPU result that is not favorable and every on-arm VmHWM in the
// evidence count in the setup's headline and memory.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Evidence roles in the instance log.
const (
	evidenceVerdict   = "verdict"
	evidenceLedger    = "ledger"
	evidenceReport    = "report"
	evidenceAWSRecord = "aws_record"
)

// Evidence paths a replacement can take.
const (
	pathLaunchFailed = "launch_failed"
	pathLostBare     = "lost_bare"
	pathLostRecorded = "lost_recorded"
	pathVerdict      = "verdict"

	pathIncompleteRun = "incomplete_run"
)

// Row statuses of a used instance.
const (
	rowStatusPublishable    = "publishable"
	rowStatusCPUUnconfirmed = "cpu_unconfirmed"
)

// derivationTolerance is how far a re-derived value may be from the recorded
// one; float64 writing and reading preserve values exactly, so the slack is for
// hand-rounded files only.
const derivationTolerance = 1e-9

var sha256HexPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// evidenceRef is one evidence file in an instance log entry. Path is relative
// to the log's directory.
type evidenceRef struct {
	Role   string `json:"role"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// awsRecord is the aws_record evidence file: the AWS-side record that an
// instance was lost. It is one JSON object, unknown fields refused:
//
//	{"instance_id":"i-0123456789abcdef0","type":"system_status_check_failed",
//	 "observed_at":"2026-11-20T09:00:00Z","detail":"free text, optional"}
//
// instance_id must equal the log entry's. type is one of
// system_status_check_failed (an EC2 system status check failure),
// scheduled_retirement (a scheduled retirement event) or health_event (an AWS
// Health event for the instance). An instance status check failure
// (instance_status_check_failed) is refused: it points at the guest OS, where a
// panic, an OOM kill or a hang can be the agent's doing. So is anything that is
// not one of the three. observed_at is RFC3339. The summary checks only the
// record's shape and kind; showing that AWS really reported it is the
// protocol's job.
type awsRecord struct {
	InstanceID string `json:"instance_id"`
	Type       string `json:"type"`
	ObservedAt string `json:"observed_at"`
	Detail     string `json:"detail,omitempty"`
}

const (
	awsSystemStatusCheckFailed   = "system_status_check_failed"
	awsScheduledRetirement       = "scheduled_retirement"
	awsHealthEvent               = "health_event"
	awsInstanceStatusCheckFailed = "instance_status_check_failed"
)

// evidenceFile is one evidence file as read.
type evidenceFile struct {
	Ref evidenceRef
	Raw []byte
}

// skippedWorkExcluded labels a carried result whose bounds lack the skipped-work
// term.
const skippedWorkExcluded = "excluded"

// skippedWorkIncluded labels a bound that includes the term.
const skippedWorkIncluded = "included"

// carriedCPU is a replaced instance's valid CPU result that counts against the
// setup's claim: one that is not favorable, or a favorable one that carries a
// result-dependent reason (BlockerOnly).
type carriedCPU struct {
	InstanceID         string  `json:"instance_id"`
	VerdictCode        string  `json:"verdict_code"`
	N                  int     `json:"n"`
	Mean               float64 `json:"mean_pct_of_one_cpu"`
	CILow              float64 `json:"ci95_low"`
	CIHigh             float64 `json:"ci95_high"`
	AdjustedCIHigh     float64 `json:"adjusted_ci_high"`
	QuotedAdjustedHigh float64 `json:"quoted_adjusted_high"`
	// BlockerOnly marks a favorable result whose verdict carried a result-dependent
	// reason (an F code): it cannot support "within", and counts for no bound.
	BlockerOnly bool `json:"blocker_only,omitempty"`
	// SkippedWorkBound is "excluded" when the result's upper bounds lack the
	// skipped-work term because the bound could not be computed (no calibration
	// that prices the work). The bounds then understate the result.
	SkippedWorkBound string `json:"skipped_work_bound,omitempty"`
}

// carriedEvidence is what a replaced instance's evidence contributes to its
// setup.
type carriedEvidence struct {
	// CPU is set when the evidence holds a valid, non-favorable CPU result.
	CPU *carriedCPU `json:"cpu,omitempty"`
	// CPUNote says why there is or is not a CPU result carried.
	CPUNote string `json:"cpu_note"`
	// AgentHarm is the counted-harm rows of the evidence's verdict, if it holds
	// one; the summary lists them with the used instances' rows.
	AgentHarm []agentHarmRow `json:"-"`
	// OnArms is the number of on arms with a VmHWM, MaxVmHWMBytes the largest.
	OnArms           int    `json:"on_arms_with_vm_hwm"`
	MaxVmHWMBytes    uint64 `json:"max_vm_hwm_bytes"`
	MemoryOverBudget bool   `json:"memory_over_budget"`
}

// memoryOverBudget is the outcome check for memory: a VmHWM at or above the
// budget. The verdict has no reason code for it.
func memoryOverBudget(vmHWM, budget uint64) bool { return vmHWM >= budget }

// evidencePathProblem says why an evidence path is not acceptable, or "".
func evidencePathProblem(p string) string {
	switch {
	case p == "":
		return "is empty"
	case !filepath.IsLocal(p):
		return "is absolute or leaves the log's directory"
	}
	return ""
}

// loadEvidenceFiles reads every evidence file the log names, so the checks can
// hash them. A path that is not acceptable is not read (the checks refuse it).
func loadEvidenceFiles(log *instanceLogInput) error {
	dir := filepath.Dir(log.Path)
	log.Files = map[string][]byte{}
	for _, e := range log.Entries {
		for _, ref := range e.Evidence {
			if evidencePathProblem(ref.Path) != "" {
				continue
			}
			key := filepath.Clean(ref.Path)
			if _, done := log.Files[key]; done {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(dir, key))
			if err != nil {
				return fmt.Errorf("read evidence %s (instance %s): %w", ref.Path, e.InstanceID, err)
			}
			log.Files[key] = raw
		}
	}
	return nil
}

// replacementContext is what the evidence checks compare against.
type replacementContext struct {
	Own           binaryInfo
	Budget        float64
	BudgetBytes   uint64
	SetupHosts    map[string]verdictHost
	ClosedPresent bool
}

// reasonCodes returns the code of each logged reason.
func reasonCodes(reasons []string) []string {
	out := make([]string, 0, len(reasons))
	for _, r := range reasons {
		c, _, _ := strings.Cut(r, ":")
		out = append(out, strings.TrimSpace(c))
	}
	return out
}

// replacementPath classifies a replaced entry by its reasons. The reasons have
// each passed replacedReasonProblem.
func replacementPath(e instanceLogEntry) (path string, problems []string) {
	codes := reasonCodes(e.Reasons)
	for _, c := range codes {
		if c != codeInstanceLaunchFailed && c != codeInstanceLost && c != codeClaimRunIncomplete {
			continue
		}
		if len(codes) != 1 {
			problems = append(problems, fmt.Sprintf("%s must be the only reason, not one of %d", c, len(codes)))
		}
		switch {
		case c == codeInstanceLaunchFailed:
			return pathLaunchFailed, problems
		case c == codeClaimRunIncomplete:
			return pathIncompleteRun, problems
		case e.LedgerID == "":
			return pathLostBare, problems
		}
		return pathLostRecorded, problems
	}
	return pathVerdict, nil
}

// replacementChecks checks the evidence of every replaced entry and returns
// one record per replaced entry, in log order.
func replacementChecks(log instanceLogInput, ctx replacementContext) ([]replacedRecord, []string) {
	var r refusalList
	recs := []replacedRecord{}
	for _, e := range log.Entries {
		if e.Outcome != outcomeReplaced || !instanceIDPattern.MatchString(e.InstanceID) || len(e.Reasons) == 0 {
			continue
		}
		where := fmt.Sprintf("%s line %d (instance %s)", log.Path, e.line, e.InstanceID)
		rec := replacedRecord{InstanceID: e.InstanceID, Setup: e.Setup, LaunchedAt: e.LaunchedAt, Reasons: e.Reasons, LedgerID: e.LedgerID, Evidence: e.Evidence}
		if rec.Evidence == nil {
			rec.Evidence = []evidenceRef{}
		}
		if slices.ContainsFunc(e.Reasons, func(x string) bool { return replacedReasonProblem(x) != "" }) {
			recs = append(recs, rec) // already refused
			continue
		}
		path, problems := replacementPath(e)
		rec.EvidencePath = path
		for _, p := range problems {
			r.add("%s: %s", where, p)
		}
		var files []evidenceFile
		var fr []string
		if path != pathLaunchFailed && path != pathLostBare {
			files, fr = evidenceFiles(where, e, log.Files)
			r = append(r, fr...)
		}
		host, haveHost := ctx.SetupHosts[e.Setup]
		if len(problems) == 0 && len(fr) == 0 {
			switch path {
			case pathLaunchFailed:
				if e.LedgerID != "" || len(e.Evidence) != 0 {
					r.add("%s: %s takes no ledger_id and no evidence: the instance never ran", where, codeInstanceLaunchFailed)
				}
			case pathLostBare:
				if len(e.Evidence) != 0 {
					r.add("%s: %s without a ledger_id (no run recorded) takes no evidence", where, codeInstanceLost)
				}
			case pathLostRecorded, pathIncompleteRun:
				if haveHost {
					c, cr, rs := ledgerEvidenceChecks(where, e, files, host, ctx, path == pathLostRecorded)
					r = append(r, rs...)
					rec.Carried, rec.ClaimRuns = c, cr
				}
			case pathVerdict:
				if haveHost {
					c, rs := verdictPathChecks(where, e, files, host, ctx)
					r = append(r, rs...)
					rec.Carried = c
				}
			}
		}
		recs = append(recs, rec)
	}
	return recs, r
}

// evidenceFiles matches an entry's evidence to the files read and checks each
// path, role and hash.
func evidenceFiles(where string, e instanceLogEntry, read map[string][]byte) ([]evidenceFile, []string) {
	var r refusalList
	var out []evidenceFile
	seen := map[string]bool{}
	for _, ref := range e.Evidence {
		if p := evidencePathProblem(ref.Path); p != "" {
			r.add("%s: evidence path %q %s", where, ref.Path, p)
			continue
		}
		key := filepath.Clean(ref.Path)
		switch ref.Role {
		case evidenceVerdict, evidenceLedger, evidenceReport, evidenceAWSRecord:
		default:
			r.add("%s: evidence %q has the role %q, want verdict, ledger, report or aws_record", where, ref.Path, ref.Role)
			continue
		}
		if seen[key] {
			r.add("%s: evidence path %q is listed twice", where, ref.Path)
			continue
		}
		seen[key] = true
		if !sha256HexPattern.MatchString(ref.SHA256) {
			r.add("%s: evidence %q sha256 %q is not 64 lowercase hex characters", where, ref.Path, ref.SHA256)
			continue
		}
		raw, ok := read[key]
		if !ok {
			r.add("%s: evidence %q was not read", where, ref.Path)
			continue
		}
		sum := sha256.Sum256(raw)
		if got := hex.EncodeToString(sum[:]); got != ref.SHA256 {
			r.add("%s: evidence %q hashes to %s, the log says %s", where, ref.Path, got, ref.SHA256)
			continue
		}
		out = append(out, evidenceFile{Ref: ref, Raw: raw})
	}
	return out, r
}

func filesOf(files []evidenceFile, role string) []evidenceFile {
	var out []evidenceFile
	for _, f := range files {
		if f.Ref.Role == role {
			out = append(out, f)
		}
	}
	return out
}

// decodeVerdict parses a verdict's bytes, refusing any schema but the current
// one.
func decodeVerdict(path string, raw []byte) (overheadVerdict, error) {
	if err := probeSchemaVersion(path, raw, verdictSchemaVersion); err != nil {
		return overheadVerdict{}, err
	}
	var v overheadVerdict
	if err := json.Unmarshal(raw, &v); err != nil {
		return overheadVerdict{}, fmt.Errorf("decode verdict %s: %w", path, err)
	}
	if v.SchemaVersion != verdictSchemaVersion {
		return overheadVerdict{}, fmt.Errorf("%s: schema_version %d, this tool reads %d only", path, v.SchemaVersion, verdictSchemaVersion)
	}
	return v, nil
}

// blockFailureProblems applies the cause rules to a verdict's block failures:
// the recorded cause must be the one this binary derives from the code, and a
// failure must be neither the agent's nor a harness failure on an arm that had
// the agent (a harness code there, such as process_cpu after an agent restart,
// cannot be told from the agent's doing).
func blockFailureProblems(path string, fs []blockFailure) []string {
	var out []string
	for _, f := range fs {
		want := reasonCause(f.Code, f.AgentPresent)
		switch {
		case want != f.Cause:
			out = append(out, fmt.Sprintf("%s: block failure %s block %d arm %s code %s records the cause %q, this binary derives %q", path, f.Role, f.Block, f.Arm, f.Code, f.Cause, want))
		case want == causeAgent:
			out = append(out, fmt.Sprintf("%s: block failure %s block %d arm %s code %s is agent-caused", path, f.Role, f.Block, f.Arm, f.Code))
		case want == causeHarness && f.AgentPresent:
			out = append(out, fmt.Sprintf("%s: block failure %s block %d arm %s code %s is a harness failure on an arm that had the agent", path, f.Role, f.Block, f.Arm, f.Code))
		}
	}
	return out
}

// verdictDerivationChecks re-derives what a verdict's consumers rely on: the
// keys this tool reads are present, and the crossover bound and the quoted
// bound are what their parts give.
func verdictDerivationChecks(path string, v overheadVerdict) []string {
	var out []string
	if v.BlockFailures == nil {
		out = append(out, path+": the verdict has no block_failures key; it was written by an older overhead-report")
	}
	if v.UnpublishableCoded == nil {
		out = append(out, path+": the verdict has no unpublishable_coded key; it was written by an older overhead-report")
	}
	c := v.CPUDelta
	xo := c.CrossoverCI
	xoOK := xo != nil && xo.Error == ""
	out = append(out, skippedWorkChecks(path, c)...)
	out = append(out, harmRowChecks(path, v.AgentHarm)...)
	if xoOK {
		switch {
		case !isFinite(xo.High) || !isFinite(xo.RateAdjustment) || !isFinite(xo.SkippedWorkPct) || !isFinite(xo.AdjustedHigh) || !isFinite(xo.Estimate) || !isFinite(xo.MeanTestFirst) || !isFinite(xo.MeanTestSecond):
			out = append(out, path+": a crossover value is not finite")
		default:
			if xo.RateAdjustment < 0 {
				out = append(out, fmt.Sprintf("%s: crossover rate_adjustment_pct %v is negative; the adjustment can only raise the bound", path, xo.RateAdjustment))
			}
			if xo.SkippedWorkPct < 0 {
				out = append(out, fmt.Sprintf("%s: crossover skipped_work_bound_pct %v is negative; the bound can only raise the upper bound", path, xo.SkippedWorkPct))
			}
			if want := xo.High + xo.RateAdjustment + xo.SkippedWorkPct; !(math.Abs(xo.AdjustedHigh-want) <= derivationTolerance) {
				out = append(out, fmt.Sprintf("%s: crossover adjusted_high %v is not high %v plus rate_adjustment_pct %v plus skipped_work_bound_pct %v (%v)", path, xo.AdjustedHigh, xo.High, xo.RateAdjustment, xo.SkippedWorkPct, want))
			}
			if want := (xo.MeanTestFirst + xo.MeanTestSecond) / 2; !(math.Abs(xo.Estimate-want) <= derivationTolerance) {
				out = append(out, fmt.Sprintf("%s: crossover estimate %v is not the mean of the two group means (%v)", path, xo.Estimate, want))
			}
		}
	}
	if c.AdjustedCIHigh != nil && isFinite(*c.AdjustedCIHigh) {
		switch {
		case c.QuotedAdjustedHigh == nil || !isFinite(*c.QuotedAdjustedHigh):
			out = append(out, path+": cpu_delta_at_fixed_load.quoted_adjusted_high is missing or not finite")
		default:
			want := *c.AdjustedCIHigh
			if xoOK && isFinite(xo.AdjustedHigh) {
				want = math.Max(want, xo.AdjustedHigh)
			}
			if !(math.Abs(*c.QuotedAdjustedHigh-want) <= derivationTolerance) {
				out = append(out, fmt.Sprintf("%s: quoted_adjusted_high %v is not the larger of the t and crossover adjusted bounds (%v)", path, *c.QuotedAdjustedHigh, want))
			}
		}
	}
	return out
}

// closeTo is whether a re-derived value matches the recorded one, relative to
// the larger of 1 and the recorded magnitude.
func closeTo(got, want float64) bool {
	return math.Abs(got-want) <= derivationTolerance*math.Max(1, math.Abs(want))
}

// skippedWorkChecks re-derives what the summary cannot recompute from its own
// inputs, the skipped-work bound: the headline's bound is the result's, the
// result's is the mean of its blocks', each block's is its terms priced at the
// calibration's costs, and the crossover and sign-flip bounds are the same
// bound weighted as they weight their groups.
func skippedWorkChecks(path string, c headlineResult) []string {
	if c.SkippedWork == nil || c.SkippedWorkBoundPct == nil {
		return nil
	}
	w, bound := c.SkippedWork, *c.SkippedWorkBoundPct
	var out []string
	add := func(format string, args ...any) {
		out = append(out, fmt.Sprintf("%s: skipped-work bound: "+format, append([]any{path}, args...)...))
	}
	if w.Status != skippedWorkStatusComputed {
		if bound != 0 {
			add("the headline's bound is %v but the bound was not computed (%s)", bound, w.Status)
		}
		return out
	}
	if !closeTo(bound, w.BoundPct) {
		add("the headline's skipped_work_bound_pct %v is not the result's bound_pct %v", bound, w.BoundPct)
	}
	if n := len(w.Blocks); n > 0 {
		var sum float64
		for _, b := range w.Blocks {
			sum += b.BoundPct
		}
		if want := sum / float64(n); !closeTo(w.BoundPct, want) {
			add("bound_pct %v is not the mean %v of its %d blocks", w.BoundPct, want, n)
		}
	} else if w.BoundPct != 0 {
		add("bound_pct is %v with no blocks", w.BoundPct)
	}
	if w.NTestFirst+w.NTestSecond > len(w.Blocks) {
		add("the order groups hold %d blocks, the result has %d", w.NTestFirst+w.NTestSecond, len(w.Blocks))
	}
	for _, b := range w.Blocks {
		out = append(out, skippedWorkBlockChecks(path, w, b)...)
	}
	if xo := c.CrossoverCI; xo != nil && xo.Error == "" && w.NTestFirst > 0 && w.NTestSecond > 0 {
		if want := (w.SumTestFirst/float64(w.NTestFirst) + w.SumTestSecond/float64(w.NTestSecond)) / 2; !closeTo(xo.SkippedWorkPct, want) {
			add("the crossover's skipped_work_bound_pct %v is not the group-weighted mean %v", xo.SkippedWorkPct, want)
		}
	}
	if sf := c.SignFlipCI; sf != nil && sf.Error == "" && !closeTo(sf.SkippedWorkPct, bound) {
		add("the sign-flip's skipped_work_bound_pct %v is not the headline's %v", sf.SkippedWorkPct, bound)
	}
	return out
}

// skippedWorkBlockChecks re-prices one block's bound from its recorded terms.
func skippedWorkBlockChecks(path string, w *skippedWorkResult, b skippedWorkBlock) []string {
	var out []string
	add := func(format string, args ...any) {
		out = append(out, fmt.Sprintf("%s: skipped-work bound block %d: "+format, append([]any{path, b.Block}, args...)...))
	}
	var lost int64
	for _, n := range b.LostByKind {
		lost += n
	}
	if lost != b.LostEvents {
		add("lost_events %d is not the sum %d of its parts", b.LostEvents, lost)
	}
	if w.Costs == nil {
		add("the result records no costs to price it with")
		return out
	}
	var miss float64
	for _, p := range skippedWorkPrograms {
		m := b.MissesByProgram[p]
		if m == 0 {
			continue
		}
		c := w.Costs.ProgramNS[p]
		if c == nil {
			add("%d misses of %s have no recorded cost", m, p)
			return out
		}
		miss += float64(m) * *c
	}
	if !closeTo(b.MissCostNS, miss) {
		add("misses_cost_ns %v is not %v, its misses at the recorded costs", b.MissCostNS, miss)
	}
	if want := float64(b.LostEvents) * w.Costs.EventNS; !closeTo(b.LostCostNS, want) {
		add("lost_events_cost_ns %v is not %v, %d events at %v ns", b.LostCostNS, want, b.LostEvents, w.Costs.EventNS)
	}
	if !(b.WindowSeconds > 0) {
		add("window_seconds is %v", b.WindowSeconds)
		return out
	}
	if want := 100 * (b.MissCostNS + b.LostCostNS) / (b.WindowSeconds * 1e9); !closeTo(b.BoundPct, want) {
		add("bound_pct %v is not %v from its terms", b.BoundPct, want)
	}
	return out
}

// harmRowChecks checks the counted-harm rows' own arithmetic: a known kind and
// F - C as recorded.
func harmRowChecks(path string, rows []agentHarmRow) []string {
	var out []string
	for _, r := range rows {
		if !slices.Contains([]string{kindFixedBlock, kindClosedBlock, kindExcludedBlock, kindLossRun}, r.Kind) {
			out = append(out, fmt.Sprintf("%s: counted-harm row %s %s has kind %q", path, r.Role, r.Where, r.Kind))
		}
		if r.Connections != nil && r.GeneratorConnects != nil {
			if r.OtherConnects == nil || *r.OtherConnects != *r.Connections-*r.GeneratorConnects {
				out = append(out, fmt.Sprintf("%s: counted-harm row %s %s: connects_not_generated is not F %d minus C %d", path, r.Role, r.Where, *r.Connections, *r.GeneratorConnects))
			}
		}
	}
	return out
}

// withinRowChecks re-checks a row the summary counts within budget: the
// crossover cross-check must be present, applied, error-free and below the
// budget.
func withinRowChecks(path string, v overheadVerdict, budget float64) []string {
	c := v.CPUDelta
	if c.AdjustedCIHigh == nil || !(*c.AdjustedCIHigh < budget) {
		return nil
	}
	xo := c.CrossoverCI
	switch {
	case xo == nil:
		return []string{path + ": counted within budget but crossover_ci is missing"}
	case !xo.GateApplied:
		return []string{path + ": counted within budget but the crossover gate was not applied"}
	case xo.Error != "":
		return []string{fmt.Sprintf("%s: counted within budget but the crossover check has an error: %s", path, xo.Error)}
	case !(xo.AdjustedHigh < budget):
		return []string{fmt.Sprintf("%s: counted within budget but the crossover adjusted upper bound %v is not below the budget %g", path, xo.AdjustedHigh, budget)}
	}
	return nil
}

// reasonClassProblems says which of a verdict's coded reasons may not be in
// replacement evidence: F, anomaly, agent_result and protocol codes, and
// unregistered ones. The verdict's lists are checked to be consistent first.
func reasonClassProblems(path string, v overheadVerdict) []string {
	return reasonClassProblemsFor(path, v, nil, classF, classAnomaly, classAgentResult, classProtocol)
}

// reasonClassProblemsFor is reasonClassProblems for the given refused classes.
// Reasons whose code is in exempt are skipped by code before any text is built.
// The consistency check is never exempt.
func reasonClassProblemsFor(path string, v overheadVerdict, exempt map[string]bool, refused ...string) []string {
	if err := checkVerdictReasons(v); err != nil {
		return []string{fmt.Sprintf("%s: %v", path, err)}
	}
	var out []string
	check := func(where string, texts []string) {
		for _, t := range texts {
			code, _ := parseReasonCode(t)
			if exempt[code] {
				continue
			}
			if slices.Contains(refused, verdictReasons[code].Class) {
				out = append(out, fmt.Sprintf("%s: the %s reason %q is class %s: never acceptable in replacement evidence", path, where, code, verdictReasons[code].Class))
			}
		}
	}
	check("verdict", v.Unpublishable)
	check("memory", v.Memory.Unpublishable)
	check("loss", v.Loss.Unpublishable)
	for _, h := range v.headlines() {
		check(h.Name, h.Unpublishable)
	}
	return out
}

// verdictReasonCodes lists every code in every section of a verdict.
func verdictReasonCodes(v overheadVerdict) []string {
	var out []string
	add := func(texts []string) {
		for _, t := range texts {
			c, _ := parseReasonCode(t)
			out = append(out, c)
		}
	}
	add(v.Unpublishable)
	add(v.Memory.Unpublishable)
	add(v.Loss.Unpublishable)
	for _, h := range v.headlines() {
		add(h.Unpublishable)
	}
	return out
}

// evidenceVerdictChecks decodes a verdict given as evidence and checks it is
// from this analyzer build, from this instance and setup, and consistent.
func evidenceVerdictChecks(where string, e instanceLogEntry, f evidenceFile, host verdictHost, ctx replacementContext) (overheadVerdict, []string) {
	v, err := decodeVerdict(f.Ref.Path, f.Raw)
	if err != nil {
		return v, []string{fmt.Sprintf("%s: %v", where, err)}
	}
	var r refusalList
	for _, p := range verdictDerivationChecks(f.Ref.Path, v) {
		r.add("%s: %s", where, p)
	}
	for _, p := range analyzerProblems(v.AnalyzerBinary) {
		r.add("%s: evidence %s: %s", where, f.Ref.Path, p)
	}
	if d := binaryDiffers(ctx.Own, v.AnalyzerBinary); len(d) > 0 {
		r.add("%s: evidence %s: analyzer differs from this overhead-summary build: %s", where, f.Ref.Path, strings.Join(d, "; "))
	}
	if v.Host.InstanceID != e.InstanceID {
		r.add("%s: evidence %s is for instance %q", where, f.Ref.Path, v.Host.InstanceID)
	}
	if v.Host.LedgerID != e.LedgerID {
		r.add("%s: evidence %s has ledger_id %q, the log's is %q", where, f.Ref.Path, v.Host.LedgerID, e.LedgerID)
	}
	if v.Host.KernelRelease != host.KernelRelease || v.Host.PreemptMode != host.PreemptMode {
		r.add("%s: evidence %s ran kernel %q preempt %q, the setup's is %q preempt %q", where, f.Ref.Path, v.Host.KernelRelease, v.Host.PreemptMode, host.KernelRelease, host.PreemptMode)
	}
	if v.Host.BudgetPct != ctx.Budget {
		r.add("%s: evidence %s has budget %g, the summary's is %g", where, f.Ref.Path, v.Host.BudgetPct, ctx.Budget)
	}
	for _, p := range blockFailureProblems(f.Ref.Path, v.BlockFailures) {
		r.add("%s: %s", where, p)
	}
	return v, r
}

// carryVerdict is what a verdict given as evidence contributes: its CPU result
// if valid and not favorable, and its on-arm VmHWM.
func carryVerdict(inst string, v overheadVerdict, ctx replacementContext) carriedEvidence {
	c := v.CPUDelta
	ce := carriedEvidence{CPUNote: "no valid CPU section", AgentHarm: v.AgentHarm}
	st := c.OnOff.Headline.Stats
	valid := c.CIHigh != nil && c.AdjustedCIHigh != nil && c.QuotedAdjustedHigh != nil &&
		isFinite(*c.AdjustedCIHigh) && isFinite(*c.QuotedAdjustedHigh) && isFinite(st.Mean) && isFinite(st.CILow) && isFinite(st.CIHigh) &&
		c.VerdictCode != verdictInsufficient && st.N >= minPublishBlocks
	if valid {
		if favorableCPU(c.VerdictCode, *c.AdjustedCIHigh, ctx.Budget) {
			ce.CPUNote = "favorable CPU result, ignored"
		} else {
			ce.CPUNote = "valid CPU result that is not favorable, counted"
			ce.CPU = &carriedCPU{InstanceID: inst, VerdictCode: c.VerdictCode, N: st.N, Mean: st.Mean, CILow: st.CILow, CIHigh: st.CIHigh, AdjustedCIHigh: *c.AdjustedCIHigh, QuotedAdjustedHigh: *c.QuotedAdjustedHigh}
			if !skippedWorkComputed(c) {
				ce.CPU.SkippedWorkBound = skippedWorkExcluded
			}
		}
	}
	ce.OnArms = len(v.Memory.Arms)
	ce.MaxVmHWMBytes = v.Memory.MaxVmHWMBytes
	ce.MemoryOverBudget = memoryOverBudget(ce.MaxVmHWMBytes, ctx.BudgetBytes)
	return ce
}

// verdictPathChecks is the verdict path: exactly one verdict, which is not
// publishable and whose every reason is one a replacement may rest on, that
// explains every logged reason.
func verdictPathChecks(where string, e instanceLogEntry, files []evidenceFile, host verdictHost, ctx replacementContext) (*carriedEvidence, []string) {
	var r refusalList
	vs := filesOf(files, evidenceVerdict)
	if len(e.Evidence) != 1 || len(vs) != 1 {
		r.add("%s: the verdict path takes exactly one evidence file, a verdict; the entry has %d files", where, len(e.Evidence))
		return nil, r
	}
	if e.LedgerID == "" {
		r.add("%s: the verdict path needs the entry's ledger_id", where)
	}
	v, rs := evidenceVerdictChecks(where, e, vs[0], host, ctx)
	r = append(r, rs...)
	if len(rs) > 0 && v.SchemaVersion == 0 {
		return nil, r
	}
	if v.Publishable {
		r.add("%s: evidence %s is publishable: a completed publishable result cannot be set aside", where, vs[0].Ref.Path)
	}
	for _, p := range reasonClassProblems(vs[0].Ref.Path, v) {
		r.add("%s: %s", where, p)
	}
	inVerdict := verdictReasonCodes(v)
	for _, code := range reasonCodes(e.Reasons) {
		found := slices.Contains(inVerdict, code) && verdictReasons[code].Class == classE
		if !found {
			found = slices.ContainsFunc(v.BlockFailures, func(f blockFailure) bool { return f.Code == code && f.Cause == causeHarness })
		}
		if !found {
			r.add("%s: reason %q does not appear in evidence %s (as an E-class reason or a harness block failure)", where, code, vs[0].Ref.Path)
		}
	}
	ce := carryVerdict(e.InstanceID, v, ctx)
	return &ce, r
}

// parseAWSRecord checks an aws_record file against the instance.
func parseAWSRecord(where, instanceID string, raw []byte) []string {
	var a awsRecord
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return []string{fmt.Sprintf("%s: aws_record is not a valid record: %v", where, err)}
	}
	if dec.More() {
		return []string{where + ": aws_record has more than one JSON value"}
	}
	var r refusalList
	if a.InstanceID != instanceID {
		r.add("%s: aws_record is for instance %q", where, a.InstanceID)
	}
	switch a.Type {
	case awsSystemStatusCheckFailed, awsScheduledRetirement, awsHealthEvent:
	case awsInstanceStatusCheckFailed:
		r.add("%s: aws_record type %q is refused: an instance status check failure points at the guest OS, where the agent can be the cause", where, a.Type)
	default:
		r.add("%s: aws_record type %q is not one of %s, %s, %s", where, a.Type, awsSystemStatusCheckFailed, awsScheduledRetirement, awsHealthEvent)
	}
	if _, err := time.Parse(time.RFC3339, a.ObservedAt); err != nil {
		r.add("%s: aws_record observed_at %q is not RFC3339", where, a.ObservedAt)
	}
	return r
}

// claimRoleOf is the claim role of a ledger run, or "" for a run that is no
// claim role: calibrate (re-running it is the remedy) and anything unreported.
// Closed roles count only when the setup has closed reports.
func claimRoleOf(s *ledgerStart, closedPresent bool) string {
	if s.Subcommand == "rate-sweep" {
		return rateSweepRole(s)
	}
	if s.Subcommand != "overhead" || (s.Mode != overheadOnOff && s.Mode != overheadAA) {
		return ""
	}
	closed := strings.HasPrefix(s.Load, loadClosed+":")
	switch {
	case closed && !closedPresent:
		return ""
	case closed && s.Mode == overheadOnOff:
		return roleClosedOnOff
	case closed:
		return roleClosedAA
	case s.Mode == overheadOnOff:
		return roleFixedOnOff
	}
	return roleFixedAA
}

// parseOverheadBytes parses an overhead report given as evidence.
func parseOverheadBytes(path string, raw []byte) (overheadInput, error) {
	if err := probeSchemaVersion(path, raw, overheadSchemaVersion); err != nil {
		return overheadInput{}, err
	}
	in := overheadInput{Path: path, Raw: raw}
	if err := json.Unmarshal(raw, &in.Rep); err != nil {
		return overheadInput{}, fmt.Errorf("decode overhead report %s: %w", path, err)
	}
	if err := json.Unmarshal(raw, &in.Extra); err != nil {
		return overheadInput{}, fmt.Errorf("decode overhead report %s: %w", path, err)
	}
	if in.Rep.Mode != "overhead" {
		return overheadInput{}, fmt.Errorf("%s: mode %q is not an overhead report", path, in.Rep.Mode)
	}
	return in, nil
}

// ledgerEvidenceChecks is the path for an instance whose evidence is its last
// off-box ledger: the report of every claim run the ledger shows complete or
// hashes in a partial end line, and the verdict when both fixed-load runs are
// complete. An instance that is lost (lost true) also supplies the AWS-side
// record; an instance replaced for an incomplete claim run does not, and must
// show at least one incomplete claim run. Incomplete runs follow the rules in
// overhead_summary_incomplete.go on both paths.
func ledgerEvidenceChecks(where string, e instanceLogEntry, files []evidenceFile, host verdictHost, ctx replacementContext, lost bool) (*carriedEvidence, *claimRunsRecord, []string) {
	var r refusalList
	if e.LedgerID == "" {
		r.add("%s: needs the entry's ledger_id", where)
		return nil, nil, r
	}
	leds, reps, vs, aws := filesOf(files, evidenceLedger), filesOf(files, evidenceReport), filesOf(files, evidenceVerdict), filesOf(files, evidenceAWSRecord)
	switch {
	case lost && (len(leds) != 1 || len(aws) != 1):
		r.add("%s: %s with a ledger_id needs exactly one ledger and one aws_record file (and the reports of its complete runs); the entry has %d ledger, %d aws_record", where, codeInstanceLost, len(leds), len(aws))
		return nil, nil, r
	case !lost && (len(leds) != 1 || len(aws) != 0):
		r.add("%s: %s needs exactly one ledger file and no aws_record (and the reports its end lines hash); the entry has %d ledger, %d aws_record", where, codeClaimRunIncomplete, len(leds), len(aws))
		return nil, nil, r
	}
	if lost {
		r = append(r, parseAWSRecord(where, e.InstanceID, aws[0].Raw)...)
	}
	led, err := parseLedger(leds[0].Raw)
	if err != nil {
		r.add("%s: ledger %s: %v", where, leds[0].Ref.Path, err)
		return nil, nil, r
	}
	if led.Header.LedgerID != e.LedgerID {
		r.add("%s: ledger %s has ledger_id %q, the log's is %q", where, leds[0].Ref.Path, led.Header.LedgerID, e.LedgerID)
	}
	if !machineIDPattern.MatchString(led.Header.MachineID) {
		r.add("%s: ledger %s header machine_id %q is not 32 hex characters", where, leds[0].Ref.Path, led.Header.MachineID)
	}

	ce := carriedEvidence{CPUNote: "no verdict: the fixed on-off and A/A runs were not both complete"}
	r = append(r, claimRunsProblems(where, led, ctx.ClosedPresent)...)
	used := map[string]bool{}
	complete := map[string]bool{}
	completeSHA := map[string]string{}
	var reportCPU *carriedCPU
	var reportCPUNote string
	var fixedG *regateResult
	var cost *bpfCostInput
	var incomplete []incompleteRun
	for _, run := range led.Runs {
		role := claimRoleOf(run.Start, ctx.ClosedPresent)
		if role == "" {
			continue
		}
		if run.End == nil || run.End.Status != endComplete {
			ir := incompleteRun{Role: role, Run: run}
			if run.End != nil && run.End.SHA256 != "" {
				for i := range reps {
					if reps[i].Ref.SHA256 == run.End.SHA256 {
						ir.Report = &reps[i]
						used[reps[i].Ref.Path] = true
					}
				}
			}
			incomplete = append(incomplete, ir)
			continue
		}
		complete[role] = true
		completeSHA[role] = run.End.SHA256
		var rep *evidenceFile
		for i := range reps {
			if reps[i].Ref.SHA256 == run.End.SHA256 {
				rep = &reps[i]
			}
		}
		if rep == nil {
			r.add("%s: the ledger shows %s run %s complete with report sha256 %q, which is not among the report evidence", where, role, run.Start.RunID, run.End.SHA256)
			continue
		}
		used[rep.Ref.Path] = true
		if role == roleLossRun {
			lr, err := parseRateSweepBytes(rep.Ref.Path, rep.Raw)
			if err != nil {
				r.add("%s: %v", where, err)
				continue
			}
			for _, p := range reportIdentityProblems(rep.Ref.Path, lr.reportHeader, run, led, host) {
				r.add("%s: %s", where, p)
			}
			for _, p := range lossRepeatProblems(rep.Ref.Path, lr) {
				r.add("%s: %s", where, p)
			}
			for _, p := range lossReportProblems(rep.Ref.Path, rep.Raw, host) {
				r.add("%s: %s", where, p)
			}
			continue
		}
		if role == roleBPFCost {
			c, err := parseBPFCostBytes(rep.Ref.Path, rep.Raw)
			if err != nil {
				r.add("%s: %v", where, err)
				continue
			}
			for _, p := range reportIdentityProblems(rep.Ref.Path, c.Rep.reportHeader, run, led, host) {
				r.add("%s: %s", where, p)
			}
			cost = &c
			continue
		}
		in, err := parseOverheadBytes(rep.Ref.Path, rep.Raw)
		if err != nil {
			r.add("%s: %v", where, err)
			continue
		}
		for _, p := range reportIdentityProblems(rep.Ref.Path, in.Rep.reportHeader, run, led, host) {
			r.add("%s: %s", where, p)
		}
		g := regateInput(in, role)
		for _, f := range g.Refusals {
			r.add("%s: %s", where, f)
		}
		for _, p := range blockFailureProblems(rep.Ref.Path, g.Failures) {
			r.add("%s: %s", where, p)
		}
		if role == roleFixedOnOff {
			fixedG = &g
		}
		if role == roleFixedOnOff || role == roleClosedOnOff {
			m := memoryVerdictFor([]roleInput{{role, g.Input}})
			ce.OnArms += len(m.Arms)
			ce.MaxVmHWMBytes = max(ce.MaxVmHWMBytes, m.MaxVmHWMBytes)
		}
	}
	for _, f := range reps {
		if !used[f.Ref.Path] {
			r.add("%s: report %s is not the report of a claim run in the ledger (a complete run, or one hashed by a partial end line)", where, f.Ref.Path)
		}
	}
	if fixedG != nil {
		// The report's skipped-work bound is priced with the ledger's own
		// calibration, the one run of that role the instance may have.
		cpu, note, ps := carryOnOffReport(e.InstanceID, *fixedG, ctx.Budget, cost)
		for _, p := range ps {
			r.add("%s: %s", where, p)
		}
		reportCPU, reportCPUNote = cpu, note
	}
	ip, recs := incompleteRunProblems(where, incomplete, led, host, &ce)
	r = append(r, ip...)
	if !lost {
		switch {
		case len(incomplete) == 0 && allRolesComplete(complete, ctx.ClosedPresent):
			r.add("%s: every claim role has a complete run, so a result existed: %s does not apply, use the verdict path", where, codeClaimRunIncomplete)
		case len(incomplete) == 0:
			r.add("%s: the ledger shows no incomplete claim run for %s to rest on", where, codeClaimRunIncomplete)
		}
	}
	claims := &claimRunsRecord{CompletedRoles: []string{}, IncompleteRuns: recs}
	if claims.IncompleteRuns == nil {
		claims.IncompleteRuns = []incompleteRunRecord{}
	}
	for _, role := range claimRolesRequired(ctx.ClosedPresent) {
		if complete[role] {
			claims.CompletedRoles = append(claims.CompletedRoles, role)
		}
	}

	needVerdict := complete[roleFixedOnOff] && complete[roleFixedAA]
	switch {
	case needVerdict && len(vs) != 1:
		r.add("%s: the fixed on-off and A/A runs are both complete, so their verdict is required evidence; the entry has %d verdict files", where, len(vs))
	case !needVerdict && len(vs) != 0:
		r.add("%s: a verdict is evidence only when the fixed on-off and A/A runs are both complete", where)
	case needVerdict:
		v, rs := evidenceVerdictChecks(where, e, vs[0], host, ctx)
		r = append(r, rs...)
		if len(rs) == 0 || v.SchemaVersion != 0 {
			// With no complete loss run in the ledger, the verdict cannot have one.
			var exempt map[string]bool
			if _, lossDone := completeSHA[roleLossRun]; !lossDone {
				exempt = map[string]bool{codeLossRunMissing: true}
			}
			for _, p := range reasonClassProblemsFor(vs[0].Ref.Path, v, exempt, classAnomaly, classAgentResult) {
				r.add("%s: %s", where, p)
			}
			for _, p := range verdictLedgerProblems(where, vs[0].Ref.Path, v, completeSHA, ctx.ClosedPresent) {
				r.add("%s", p)
			}
			cv := carryVerdict(e.InstanceID, v, ctx)
			ce.CPU, ce.CPUNote = cv.CPU, cv.CPUNote
			ce.AgentHarm = cv.AgentHarm
			if ce.CPU == nil {
				if b := favorableBlocker(e.InstanceID, v, ctx.Budget); b != nil {
					ce.CPU, ce.CPUNote = b, "favorable CPU result with a result-dependent reason: blocks within"
				}
			}
			ce.OnArms = max(ce.OnArms, cv.OnArms)
			ce.MaxVmHWMBytes = max(ce.MaxVmHWMBytes, cv.MaxVmHWMBytes)
		}
	}
	// The report's own result, from the ledger, stands whatever the verdict says.
	if reportCPU != nil {
		ce.CPU, ce.CPUNote = reportCPU, reportCPUNote
	} else if ce.CPU == nil && reportCPUNote != "" && !needVerdict {
		ce.CPUNote = reportCPUNote
	}
	ce.MemoryOverBudget = memoryOverBudget(ce.MaxVmHWMBytes, ctx.BudgetBytes)
	return &ce, claims, r
}

// allRolesComplete is whether every claim role the setup needs has a complete
// run.
func allRolesComplete(complete map[string]bool, closedPresent bool) bool {
	for _, role := range claimRolesRequired(closedPresent) {
		if !complete[role] {
			return false
		}
	}
	return true
}

// cpuUnconfirmedCodes decides whether an unpublishable used verdict is a
// cpu_unconfirmed row and returns its F codes. It qualifies only if:
//   - every reason is an F code, or too_few_valid_blocks of a fixed on-off or
//     A/A input (one from a closed input does not qualify), with at least one F;
//   - the memory, loss and throughput sections are each publishable;
//   - the CPU verdict is favorable, recomputed from its numbers, whichever F
//     code fired.
func cpuUnconfirmedCodes(v overheadVerdict, budget float64) ([]string, bool) {
	c := v.CPUDelta
	if v.Publishable || !v.Memory.Publishable || !v.Loss.Publishable || (v.Throughput != nil && !v.Throughput.Publishable) {
		return nil, false
	}
	if c.AdjustedCIHigh == nil || !isFinite(*c.AdjustedCIHigh) || !favorableCPU(c.VerdictCode, *c.AdjustedCIHigh, budget) {
		return nil, false
	}
	var fCodes []string
	for _, l := range []struct {
		texts []string
		coded []codedReason
	}{{v.Unpublishable, v.UnpublishableCoded}, {c.Unpublishable, c.UnpublishableCoded}} {
		if checkReasonList("cpu_unconfirmed", l.texts, l.coded) != nil {
			return nil, false
		}
		for i, t := range l.texts {
			code, _ := parseReasonCode(t)
			role := l.coded[i].Role
			switch {
			case verdictReasons[code].Class == classF:
				if !slices.Contains(fCodes, code) {
					fCodes = append(fCodes, code)
				}
			case code == codeTooFewValidBlocks && (role == roleFixedOnOff || role == roleFixedAA):
			default:
				return nil, false
			}
		}
	}
	return fCodes, len(fCodes) > 0
}

// lossReportProblems applies the verdict's loss-run checks to a loss report
// given as evidence, complete or partial: the rate recomputed from the raw
// counts within the fixed-load tolerance, dial errors, TIME_WAIT overflow,
// bpf_stats, and no_unexplained loss, over every repeat it holds (the
// unfinished point's included). Any finding is an agent result or a loss-run
// failure that no replacement may set aside. The point-missing finding of a
// partial that stopped before the fixed rate is not part of this, nor is the
// tolerance finding while the protocol tolerance is unpinned (every verdict is
// blocked on it until then); once pinned, a loss run at any other tolerance is
// refused.
func lossReportProblems(path string, raw []byte, host verdictHost) []string {
	fixed, err := parseLoadSpec(host.Fixed.Load)
	if err != nil || fixed.Rate <= 0 {
		return []string{fmt.Sprintf("%s: the setup's fixed load %q has no rate to check the loss run at", path, host.Fixed.Load)}
	}
	l, err := loadLossRunBytes(path, raw)
	if err != nil {
		return []string{err.Error()}
	}
	partial := !l.Rep.Complete
	if p := l.Rep.IncompletePoint; p != nil {
		var pe struct {
			P struct {
				Runs []lossRepeatFields `json:"runs"`
			} `json:"incomplete_point"`
		}
		if err := json.Unmarshal(raw, &pe); err != nil {
			return []string{fmt.Sprintf("%s: decode incomplete_point: %v", path, err)}
		}
		// The unfinished point has no aggregates; its repeats decide.
		l.Rep.Points = append(l.Rep.Points, ratePointResult{TargetRatePerSec: p.TargetRatePerSec, Runs: p.Runs, NoUnexplainedLossSupported: true, OnTarget: true})
		l.Extra.Points = append(l.Extra.Points, struct {
			TargetRatePerSec int                `json:"target_rate_per_sec"`
			Runs             []lossRepeatFields `json:"runs"`
		}{p.TargetRatePerSec, pe.P.Runs})
	}
	var out []string
	sec := lossAtFixedLoadFor(&l, fixed.Rate, protocolLossTolerance)
	for _, t := range sec.Unpublishable {
		code, _ := parseReasonCode(t)
		if (code == codeLossToleranceNotSet && protocolLossTolerance <= 0) || (partial && code == codeLossPointMissing) {
			continue
		}
		out = append(out, fmt.Sprintf("%s: loss run at %d/s: %s", path, fixed.Rate, t))
	}
	return out
}

// loadLossRunBytes parses a rate-sweep report's bytes as a loss run.
func loadLossRunBytes(path string, raw []byte) (lossRunInput, error) {
	rep, err := parseRateSweepBytes(path, raw)
	if err != nil {
		return lossRunInput{}, err
	}
	l := lossRunInput{Path: path, Raw: raw, Rep: rep}
	if err := json.Unmarshal(raw, &l.Extra); err != nil {
		return lossRunInput{}, fmt.Errorf("decode rate-sweep report %s: %w", path, err)
	}
	return l, nil
}

// carryOnOffReport derives the CPU result of a complete fixed on-off report, as
// the verdict does (t interval, crossover, rate adjustment, skipped-work bound),
// from the re-gated input, with the same function overhead-report uses. cost is
// the instance's ledger calibration, nil when its ledger holds none.
//
// When the bound cannot be computed (no calibration, one that cannot price, or a
// block lacking a measure) the result is derived at bound 0, which can only
// understate it. A non-favorable result is then carried with
// skipped_work_bound "excluded", and a favorable one as blocker-only: a result
// that is favorable without the bound cannot support "within".
//
// A computed bound leaves a favorable result uncarried, except that a
// result-dependent (F) cross-check firing on the report alone makes it a
// blocker too: a replaced instance's favorable rows count for nothing.
func carryOnOffReport(inst string, g regateResult, budget float64, cost *bpfCostInput) (cpu *carriedCPU, note string, problems []string) {
	an, err := analyzeOverheadReport(g.Input, seriesBusyDelta)
	if err != nil {
		return nil, "", []string{fmt.Sprintf("crossover: %s", err)}
	}
	if !an.hasStats() || an.Valid < minPublishBlocks {
		return nil, "the fixed on-off report has no valid CPU section", nil
	}
	rate, rr := rateAdjustmentFor(g.Input)
	if len(rr) > 0 {
		return nil, "", rr
	}
	skipped := ledgerSkippedWorkFor(g.Input, cost)
	bounded := skipped.Status == skippedWorkStatusComputed
	if !bounded {
		skipped = noSkippedWork(rate)
	}
	cr, extra, err := cpuResultFor(an, nil, rate, skipped, budget, g.Input.Raw)
	if err != nil {
		return nil, "", []string{fmt.Sprintf("%s: %v", g.Input.Path, err)}
	}
	st := an.Headline.Stats
	adj, quoted := *cr.AdjustedCIHigh, *cr.QuotedAdjustedHigh
	c := &carriedCPU{InstanceID: inst, VerdictCode: cr.VerdictCode, N: st.N, Mean: st.Mean, CILow: st.CILow, CIHigh: st.CIHigh, AdjustedCIHigh: adj, QuotedAdjustedHigh: quoted}
	if !bounded {
		c.SkippedWorkBound = skippedWorkExcluded
	}
	switch {
	case !favorableCPU(cr.VerdictCode, adj, budget):
		note = "valid CPU result in the fixed on-off report that is not favorable, counted"
		if !bounded {
			note += " (without the skipped-work bound, which could not be computed)"
		}
		return c, note, nil
	case !bounded:
		c.BlockerOnly = true
		return c, "favorable CPU result in the fixed on-off report whose skipped-work bound could not be computed: blocks within", nil
	}
	for _, t := range extra.texts {
		if code, _ := parseReasonCode(t); verdictReasons[code].Class == classF {
			c.BlockerOnly = true
			return c, "favorable CPU result in the fixed on-off report with a result-dependent reason: blocks within", nil
		}
	}
	return nil, "favorable CPU result in the fixed on-off report, ignored", nil
}

// ledgerSkippedWorkFor is the skipped-work bound of a re-gated fixed on-off
// input from the calibration its ledger holds. A calibration that does not
// match the on-off report, or cannot price, leaves the bound invalid, so the
// caller carries the result without it.
func ledgerSkippedWorkFor(fixed overheadInput, cost *bpfCostInput) skippedWorkResult {
	if cost == nil {
		return skippedWorkBoundFor(fixed, nil, "", nil)
	}
	rec := recordInput(roleBPFCost, cost.asOverheadInput())
	if rs := bpfCostRefusals(*cost, fixed); len(rs) > 0 {
		return skippedWorkBoundFor(fixed, nil, strings.Join(rs, "; "), &rec)
	}
	load, err := parseLoadSpec(fixed.Rep.Load)
	if err != nil {
		return skippedWorkBoundFor(fixed, nil, err.Error(), &rec)
	}
	costs, why := bpfCostsFor(*cost, load.Rate)
	return skippedWorkBoundFor(fixed, &costs, why, &rec)
}

// claimRunsProblems checks the ledger's runs of the claim roles: no role has
// more than one run that recorded progress (or has no end line, which may hide
// one), so no rerun can stand in for the first run.
func claimRunsProblems(where string, led ledgerInput, closedPresent bool) []string {
	var out []string
	count := map[string][]string{}
	for _, run := range led.Runs {
		role := claimRoleOf(run.Start, closedPresent)
		if role == "" {
			continue
		}
		if run.End == nil || ledgerProgress(run.Start, run.End) {
			count[role] = append(count[role], run.Start.RunID)
		}
	}
	for _, role := range claimRolesRequired(closedPresent) {
		if ids := count[role]; len(ids) > 1 {
			out = append(out, fmt.Sprintf("%s: the ledger shows %d progress-bearing runs of the %s role (%s): a role is run once", where, len(ids), role, strings.Join(ids, ", ")))
		}
	}
	for _, p := range bpfCostOrderProblems(led) {
		out = append(out, fmt.Sprintf("%s: %s", where, p))
	}
	return out
}

// claimInputRoles are the verdict input roles the ledger holds claim runs of.
var claimInputRoles = []string{roleFixedOnOff, roleFixedAA, roleClosedOnOff, roleClosedAA, roleLossRun, roleBPFCost}

// verdictLedgerProblems requires a supplied verdict's inputs to be the ledger's
// complete runs of their roles, by hash.
func verdictLedgerProblems(where, path string, v overheadVerdict, completeSHA map[string]string, closedPresent bool) []string {
	var out []string
	seen := map[string]bool{}
	for _, in := range v.Inputs {
		want, ok := completeSHA[in.Role]
		if !ok {
			// An input of a claim role with no complete run in the ledger is
			// another run's.
			if !closedPresent && (in.Role == roleClosedOnOff || in.Role == roleClosedAA) {
				out = append(out, fmt.Sprintf("%s: verdict %s has a closed-load input %s but the setup's used verdicts have no closed reports", where, path, in.Role))
			} else if slices.Contains(claimInputRoles, in.Role) {
				out = append(out, fmt.Sprintf("%s: verdict %s input %s has no complete %s run in the ledger: the verdict is over another run", where, path, in.Role, in.Role))
			}
			continue
		}
		seen[in.Role] = true
		if in.SHA256 != want {
			out = append(out, fmt.Sprintf("%s: verdict %s input %s has sha256 %s, the ledger's complete %s run hashes to %s: the verdict is over another run", where, path, in.Role, in.SHA256, in.Role, want))
		}
	}
	for _, role := range []string{roleFixedOnOff, roleFixedAA} {
		if !seen[role] {
			out = append(out, fmt.Sprintf("%s: verdict %s has no %s input", where, path, role))
		}
	}
	return out
}

// skippedWorkComputed is whether a verdict's CPU headline carries a computed
// skipped-work bound. Without one its upper bounds lack that term.
func skippedWorkComputed(c headlineResult) bool {
	return c.SkippedWork != nil && c.SkippedWork.Status == skippedWorkStatusComputed
}

// resultDependentCode is whether a reason fires because of how the numbers came
// out: an F code, or a missing or invalid cost calibration. The latter two
// leave out a term that can only raise the upper bound, so a favorable result
// that carries one is not shown favorable.
func resultDependentCode(code string) bool {
	return verdictReasons[code].Class == classF || code == codeBPFCostCalibrationMissing || code == codeBPFCostCalibrationInvalid
}

// favorableBlocker is set for a supplied verdict whose CPU result is favorable
// and which carries a result-dependent reason (see resultDependentCode): it must
// not be dropped.
func favorableBlocker(inst string, v overheadVerdict, budget float64) *carriedCPU {
	c := v.CPUDelta
	if c.AdjustedCIHigh == nil || c.QuotedAdjustedHigh == nil || !isFinite(*c.AdjustedCIHigh) || !favorableCPU(c.VerdictCode, *c.AdjustedCIHigh, budget) {
		return nil
	}
	for _, code := range verdictReasonCodes(v) {
		if resultDependentCode(code) {
			st := c.OnOff.Headline.Stats
			b := &carriedCPU{InstanceID: inst, VerdictCode: c.VerdictCode, N: st.N, Mean: st.Mean, CILow: st.CILow, CIHigh: st.CIHigh, AdjustedCIHigh: *c.AdjustedCIHigh, QuotedAdjustedHigh: *c.QuotedAdjustedHigh, BlockerOnly: true}
			if !skippedWorkComputed(c) {
				b.SkippedWorkBound = skippedWorkExcluded
			}
			return b
		}
	}
	return nil
}
