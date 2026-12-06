package main

// overhead-report re-gating. A written report records each block's status,
// the gate constants it ran under and the TCP sysctls it saw, and none of that
// is trusted. For every on-off and A/A input the report recomputes each
// block's reasons and status from the recorded raw fields under the protocol
// constants, and checks the constants and sysctls themselves.
//
// Refusal classes: a recorded cause or protocol constant that this binary does
// not derive means collector and report have drifted, and refuses. Everything
// else is an unpublishable reason, worded "<code>: <detail>".

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Unpublishable reason codes owned by this file.
const (
	// codeAgentOrHarnessFailure is any agent- or harness-caused reason in any
	// block of any input, whatever the block's status.
	codeAgentOrHarnessFailure = "agent_or_harness_failure"
	// codeTooFewValidBlocks is an input with fewer than minPublishBlocks valid
	// blocks after re-gating.
	codeTooFewValidBlocks = "too_few_valid_blocks"
	// codeGateConstantsNotProtocol is a recorded gate constant that is not the
	// protocol's.
	codeGateConstantsNotProtocol = "gate_constants_not_protocol"
	// codeSysctlChanged is a TCP sysctl that is missing at the end of the run,
	// unavailable, or different from its start value.
	codeSysctlChanged = "sysctl_changed"
	// codeTWBucketsBelowProtocol is a fixed load that ran with
	// tcp_max_tw_buckets under the protocol minimum.
	codeTWBucketsBelowProtocol = "tw_buckets_below_protocol"
	// codeBlockStatusImproved is a block whose recomputed status is better
	// than the recorded one. Re-gating only adds reasons, so this means the
	// recorded status was edited or the recorded constants were stricter.
	codeBlockStatusImproved = "block_status_improved"
)

// regateResult is one input after re-gating. Input is a copy of the loaded
// input whose blocks carry the recomputed reasons, status and steal arms.
type regateResult struct {
	Input         overheadInput
	Refusals      []string
	Unpublishable []string
	// Failures lists each agent- or harness-caused reason once per block and arm,
	// the ones behind the agent_or_harness_failure reasons.
	Failures []blockFailure
}

// regateInput re-gates every block of an on-off or A/A input and checks its
// gate constants and sysctls. role is the input's role, recorded on each
// failure. It never modifies in.
func regateInput(in overheadInput, role string) regateResult {
	res := regateResult{Input: in}
	rep := in.Rep
	load, err := parseLoadSpec(rep.Load)
	if err != nil {
		res.Refusals = append(res.Refusals, fmt.Sprintf("%s: recorded load: %v", in.Path, err))
		return res
	}
	proto := protocolGateConstants()
	if rep.ProtocolGates != proto {
		res.Refusals = append(res.Refusals, fmt.Sprintf("%s: recorded protocol_gates %+v differ from this binary's %+v: collector and report constants have drifted", in.Path, rep.ProtocolGates, proto))
	}
	for _, m := range gateConstantMismatches(rep.Gates, proto, load.Kind) {
		res.Unpublishable = append(res.Unpublishable, fmt.Sprintf("%s: %s: %s", codeGateConstantsNotProtocol, in.Path, m))
	}
	res.Unpublishable = append(res.Unpublishable, sysctlProblems(in.Path, rep.Provenance.Host, load)...)

	blocks := make([]overheadBlock, len(rep.Blocks))
	seenFailure := map[string]bool{}
	valid := 0
	for i, b := range rep.Blocks {
		var fields []armGateFields
		if i < len(in.Extra.Blocks) {
			fields = in.Extra.Blocks[i].Arms
		}
		nb, refusals := regateBlock(b, fields, load, proto)
		for _, r := range refusals {
			res.Refusals = append(res.Refusals, fmt.Sprintf("%s: %s", in.Path, r))
		}
		blocks[i] = nb
		if statusRank(nb.Status) < statusRank(b.Status) {
			res.Unpublishable = append(res.Unpublishable, fmt.Sprintf("%s: %s: block %d is recorded %q but re-gates to %q", codeBlockStatusImproved, in.Path, b.Index, b.Status, nb.Status))
		}
		if nb.Status == blockValid {
			valid++
		}
		for _, r := range nb.InvalidReasons {
			if r.Cause == causeEnvironment {
				continue
			}
			msg := fmt.Sprintf("%s: %s block %d arm %s: %s (%s)", codeAgentOrHarnessFailure, in.Path, b.Index, r.Arm, r.Code, r.Cause)
			if !seenFailure[msg] {
				seenFailure[msg] = true
				res.Unpublishable = append(res.Unpublishable, msg)
				res.Failures = append(res.Failures, blockFailure{Role: role, Block: b.Index, Arm: r.Arm, AgentPresent: r.AgentPresent, Code: r.Code, Cause: r.Cause})
			}
		}
	}
	if valid < minPublishBlocks {
		res.Unpublishable = append(res.Unpublishable, fmt.Sprintf("%s: %s has %d valid blocks after re-gating, need at least %d", codeTooFewValidBlocks, in.Path, valid, minPublishBlocks))
	}
	res.Input.Rep.Blocks = blocks
	return res
}

// statusRank orders block statuses from best to worst; an unknown status ranks
// as invalid, as the analysis counts it.
func statusRank(status string) int {
	switch status {
	case blockValid:
		return 0
	case blockExcludedSteal, blockExcludedEnvironment:
		return 1
	}
	return 2
}

// regateBlock recomputes a block's reasons and status. The reasons are the
// recorded ones, then the block gates under the protocol constants, then the
// raw-field defenses; each recorded reason's cause is checked against the one
// this binary derives from its code. The result can only be as good as the
// recorded block or worse. fields are the arms' gate inputs as recorded, by
// arm position.
func regateBlock(b overheadBlock, fields []armGateFields, load loadSpec, proto gateConstants) (overheadBlock, []string) {
	var refusals []string
	var reasons []invalidReason
	seen := map[string]bool{}
	add := func(r invalidReason) {
		key := r.Code + "|" + r.Arm + "|" + r.Detail
		if !seen[key] {
			seen[key] = true
			reasons = append(reasons, r)
		}
	}
	arm := func(label string) *armResult {
		for i := range b.Arms {
			if b.Arms[i].Label == label {
				return &b.Arms[i]
			}
		}
		return nil
	}
	checkRecorded := func(r invalidReason) {
		a := arm(r.Arm)
		switch {
		case a == nil:
			refusals = append(refusals, fmt.Sprintf("block %d: reason %s names arm %q, which the block does not have", b.Index, r.Code, r.Arm))
		case r.AgentPresent != a.AgentPresent:
			refusals = append(refusals, fmt.Sprintf("block %d arm %s: reason %s records agent_present %v, the arm has %v", b.Index, r.Arm, r.Code, r.AgentPresent, a.AgentPresent))
		}
		want := reasonCause(r.Code, r.AgentPresent)
		if r.Cause != want {
			refusals = append(refusals, fmt.Sprintf("block %d arm %s: reason %s records cause %q but this binary derives %q: collector and report have drifted", b.Index, r.Arm, r.Code, r.Cause, want))
		}
		r.Cause = want
		add(r)
	}
	for _, a := range b.Arms {
		for _, r := range a.InvalidReasons {
			checkRecorded(r)
		}
	}
	for _, r := range b.InvalidReasons {
		checkRecorded(r)
	}
	for _, r := range blockGates(b.Arms, load, proto) {
		add(r)
	}
	for i := range b.Arms {
		a := &b.Arms[i]
		if a.WindowSeconds > 0 && i < len(fields) {
			for _, name := range missingGateFields(fields[i], a.System != nil) {
				add(newInvalidReason(codeGateInputsMissing, a, "arm %s record lacks %s, so the gates cannot be applied", a.Label, name))
			}
		}
	}
	// An arm with no measured window is skipped by the checks below, which is only
	// sound if the block already says why. A reason that names another arm, or
	// none, leaves the arm unexplained.
	for i := range b.Arms {
		a := &b.Arms[i]
		if a.WindowSeconds > 0 || !hasAgent(*a) {
			continue
		}
		if !slices.ContainsFunc(reasons, func(r invalidReason) bool { return r.Arm == a.Label }) {
			add(newInvalidReason(codeGateInputsMissing, a, "arm %s has no measured window and no recorded reason for it", a.Label))
		}
	}
	hasCode := func(a *armResult, codes ...string) bool {
		for _, r := range reasons {
			if r.Arm != a.Label {
				continue
			}
			for _, c := range codes {
				if r.Code == c {
					return true
				}
			}
		}
		return false
	}
	hasAgentCause := func(a *armResult) bool {
		for _, r := range reasons {
			if r.Arm == a.Label && r.Cause == causeAgent {
				return true
			}
		}
		return false
	}
	// The input kind the agent rules apply to: a fixed-rate block that is still
	// valid on every other count is the claim input; any other block, whatever
	// its status, is judged as a closed or excluded one.
	kind := kindExcludedBlock
	if status, _ := classifyReasons(reasons, b.Arms, proto.StealLimitPct); status == blockValid {
		kind = kindClosedBlock
		if load.Kind != loadClosed {
			kind = kindFixedBlock
		}
	}
	// Raw-field defense on every on arm with an agent record, whatever the
	// block's recorded status. A recorded reason for the same failure stands in
	// for the raw one.
	for i := range b.Arms {
		a := &b.Arms[i]
		if a.Agent == nil {
			continue
		}
		g := a.Agent
		// A missing treatment record comes with an earlier agent reason (the
		// drain or metrics read failed); with none it is an edit.
		noTreatment := g.Treatment == nil && !hasAgentCause(a)
		failed := g.Treatment != nil && !g.Treatment.Pass
		if (noTreatment || failed) && !hasCode(a, codeTreatmentCheckError, codeTreatmentCheckFailed) {
			add(newInvalidReason(codeTreatmentCheckFailed, a, "arm %s records no passing treatment check", a.Label))
		}
		if !g.DrainStable && !hasCode(a, codeDrainError, codeDrainUnstable) {
			add(newInvalidReason(codeDrainUnstable, a, "arm %s records drain_stable false", a.Label))
		}
		if !g.ExitClean && !hasCode(a, codeDaemonUncleanExit) {
			add(newInvalidReason(codeDaemonUncleanExit, a, "arm %s records exit_clean false", a.Label))
		}
		// A missing loss record always comes with an earlier agent reason; with
		// none it is an edit.
		if g.Loss == nil && !hasAgentCause(a) {
			add(newInvalidReason(codeLossGateFailed, a, "arm %s has no loss record", a.Label))
		}
		// The agent rules, one reason per code. An arm that already failed on the
		// agent's side has no complete inputs for that reason and is not blamed
		// again for them. An unavailable recursion record is one of those inputs, and
		// an old schema's absent ground truth is already in its missing terms.
		armKind := kind
		if a.Label != "on" {
			armKind = kindAgentFree
		}
		rec := agentRecordForArm(g, a.GroundTruthCPU)
		skipMissing := hasAgentCause(a)
		codes, details := agentGateReasons(armKind, rec).findingsByCode()
		for _, code := range codes {
			if code == codeAgentInputsMissing && (skipMissing || a.WindowSeconds <= 0) {
				continue
			}
			add(newInvalidReason(code, a, "arm %s: %s", a.Label, strings.Join(details[code], "; ")))
		}
	}

	b.agentKind = kind
	b.InvalidReasons = reasons
	b.StealTriggeredBy = stealArms(b.Arms, proto.StealLimitPct)
	b.Status, b.Reason = classifyReasons(reasons, b.Arms, proto.StealLimitPct)
	return b, refusals
}

// missingGateFields names the gate inputs an arm's record does not carry.
func missingGateFields(f armGateFields, hasSystem bool) []string {
	var out []string
	if f.AttemptsPerSec == nil {
		out = append(out, "attempts_per_sec")
	}
	if f.PreconnectErrors == nil {
		out = append(out, "window_dial_errors_preconnect")
	}
	if f.ConnectErrors == nil {
		out = append(out, "window_dial_errors_connect")
	}
	if f.TotalPreconnectErrors == nil {
		out = append(out, "arm_total_preconnect_errors")
	}
	if !hasSystem {
		// The arm recorded no system record, and says why; its own keys are not
		// expected.
		return out
	}
	if f.System == nil {
		return append(out, "system_cpu")
	}
	for _, k := range []struct {
		name string
		v    *float64
	}{
		{"system_cpu.idle_pct_of_total", f.System.IdlePctOfTotal},
		{"system_cpu.steal_pct_of_total", f.System.StealPctOfTotal},
		{"system_cpu.busy_pct_of_one_cpu", f.System.BusyPct},
	} {
		if k.v == nil {
			out = append(out, k.name)
		}
	}
	return out
}

// gateConstantMismatches lists the recorded gate constants that are not the
// protocol's, for the constants that apply to the load kind. Equality is
// required, so a stricter constant also counts (an extra exclusion can be a
// selection), except the settle limit: the protocol value is a minimum.
func gateConstantMismatches(g, p gateConstants, kind string) []string {
	var out []string
	eq := func(name string, got, want float64) {
		if got != want {
			out = append(out, fmt.Sprintf("gates.%s is %v, protocol %v", name, got, want))
		}
	}
	if kind == loadClosed {
		eq("closed_max_idle_pct", g.ClosedMaxIdlePct, p.ClosedMaxIdlePct)
		eq("closed_max_connect_error_frac", g.ClosedMaxConnectErrFrac, p.ClosedMaxConnectErrFrac)
	} else {
		eq("fixed_rate_tolerance", g.FixedRateTolerance, p.FixedRateTolerance)
		if g.FixedMaxDialErrors != p.FixedMaxDialErrors {
			out = append(out, fmt.Sprintf("gates.fixed_max_dial_errors is %d, protocol %d", g.FixedMaxDialErrors, p.FixedMaxDialErrors))
		}
	}
	eq("steal_limit_pct", g.StealLimitPct, p.StealLimitPct)
	if g.SettleTW != p.SettleTW {
		out = append(out, fmt.Sprintf("gates.settle_tw is %d, protocol %d", g.SettleTW, p.SettleTW))
	}
	// Written so a NaN fails.
	if !(g.SettleMaxSeconds >= p.SettleMaxSeconds) {
		out = append(out, fmt.Sprintf("gates.settle_max_seconds is %v, below the protocol minimum %v", g.SettleMaxSeconds, p.SettleMaxSeconds))
	}
	return out
}

// sysctlProblems checks the three TCP sysctls recorded at the start and end of
// the run, and for a fixed load the tcp_max_tw_buckets floor.
func sysctlProblems(path string, h hostInfo, load loadSpec) []string {
	var out []string
	for _, s := range []struct{ name, start, end string }{
		{"tcp_max_tw_buckets", h.TCPMaxTWBuckets, h.TCPMaxTWBucketsEnd},
		{"tcp_tw_reuse", h.TCPTWReuse, h.TCPTWReuseEnd},
		{"ip_local_port_range", h.IPLocalPortRange, h.IPLocalPortRangeEnd},
	} {
		if !idAvailable(s.start) || !idAvailable(s.end) || s.start != s.end {
			out = append(out, fmt.Sprintf("%s: %s: %s was %q at start and %q at end (a missing or unavailable end value counts as changed)", codeSysctlChanged, path, s.name, s.start, s.end))
		}
	}
	if load.Kind == loadClosed {
		return out
	}
	need := protocolMinTWBuckets(load.Rate)
	for _, s := range []struct{ when, v string }{{"start", h.TCPMaxTWBuckets}, {"end", h.TCPMaxTWBucketsEnd}} {
		n, err := strconv.ParseUint(s.v, 10, 64)
		if err != nil || n < need {
			out = append(out, fmt.Sprintf("%s: %s: tcp_max_tw_buckets at %s is %q, below the protocol minimum %d for %s", codeTWBucketsBelowProtocol, path, s.when, s.v, need, load))
		}
	}
	return out
}

// exclusionCount is a tally of excluded blocks by input, status, code and arm.
type exclusionCount struct {
	Input  string `json:"input"`
	Status string `json:"status"`
	Code   string `json:"code"`
	Arm    string `json:"arm"`
	Count  int    `json:"count"`
}

// codeStealOverLimit labels a steal exclusion in the counts; it is not a
// reason code, as steal is a block-level status.
const codeStealOverLimit = "steal_over_limit"

// addExclusionCounts adds one block to the tallies when it is an environmental
// exclusion: a steal exclusion counts the arms over the limit, an environment
// exclusion every reason.
func addExclusionCounts(counts []exclusionCount, input string, b overheadBlock) []exclusionCount {
	bump := func(code, arm string) {
		for i := range counts {
			c := &counts[i]
			if c.Input == input && c.Status == b.Status && c.Code == code && c.Arm == arm {
				c.Count++
				return
			}
		}
		counts = append(counts, exclusionCount{Input: input, Status: b.Status, Code: code, Arm: arm, Count: 1})
	}
	switch b.Status {
	case blockExcludedSteal:
		for _, arm := range b.StealTriggeredBy {
			bump(codeStealOverLimit, arm)
		}
	case blockExcludedEnvironment:
		seen := map[string]bool{}
		for _, r := range b.InvalidReasons {
			if k := r.Code + "|" + r.Arm; !seen[k] {
				seen[k] = true
				bump(r.Code, r.Arm)
			}
		}
	}
	return counts
}
