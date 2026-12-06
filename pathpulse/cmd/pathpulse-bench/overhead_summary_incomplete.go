package main

// overhead-summary replacement evidence for an instance whose ledger shows a
// claim run that did not complete (reason claim_run_incomplete). The run's
// end line and its report must show that nothing the agent did is being set
// aside:
//
//   - A run with no end line is acceptable only for an agent-free role (the
//     fixed and closed A/A runs). For an on-off or loss run it could be a
//     kernel panic or an OOM kill, which can be the agent's, and nothing was
//     recorded to tell.
//   - An end status of error is refused: its cause exists only as free text.
//   - A partial is acceptable only when its fail_code is interrupted (a
//     deliberate signal, recorded from the root context) and
//     - the arm that was running had no agent and was past its pre-check, or
//       no arm was running;
//     - the absent check taken on the failure path passed;
//     - for the loss run, no repeat was running and the daemon answered a
//       health read right after.
//     precheck_failed, run_error and a report with no fail_code are refused.
//   - Every report is the one the end line hashes, from this run, this machine
//     and the setup's kernel, and its recorded reasons, those of the arm that
//     was running included, pass the same cause rules as a complete one.
//
// Calibrate is not a claim role: re-running it is the remedy, so an incomplete
// calibrate run never justifies a replacement.

import (
	"encoding/json"
	"fmt"
	"strings"
)

// codeClaimRunIncomplete is the summary-only reason for replacing an instance
// whose ledger shows an incomplete claim run. No verdict carries it.
const codeClaimRunIncomplete = "claim_run_incomplete"

// incompleteRun is a claim-role run of a ledger that did not complete, with the
// report its end line hashes when the evidence supplies it.
type incompleteRun struct {
	Role   string
	Run    *ledgerRunRecord
	Report *evidenceFile
}

// incompleteRunRecord is the replacement record's account of one incomplete
// run, for the disclosure.
type incompleteRunRecord struct {
	Role      string `json:"role"`
	RunID     string `json:"run_id"`
	EndStatus string `json:"end_status"`
	FailCode  string `json:"fail_code,omitempty"`
	Signal    string `json:"signal,omitempty"`
	// InFlight says what was running when the run stopped: "none", "arm <label>"
	// or, for the loss run, "repeat".
	InFlight string `json:"in_flight,omitempty"`
	Phase    string `json:"phase,omitempty"`
	// Absent is the failure-path check: "ok", or what remained; the loss run
	// records its daemon health read here.
	Absent string `json:"absent_check,omitempty"`
}

// claimRunsRecord is what a replaced instance's ledger shows of its claim runs.
type claimRunsRecord struct {
	CompletedRoles []string              `json:"completed_roles"`
	IncompleteRuns []incompleteRunRecord `json:"incomplete_runs"`
}

// claimRolesRequired lists the roles that must all be complete for a result to
// exist.
func claimRolesRequired(closedPresent bool) []string {
	roles := []string{roleFixedOnOff, roleFixedAA, roleLossRun, roleBPFCost}
	if closedPresent {
		roles = append(roles, roleClosedOnOff, roleClosedAA)
	}
	return roles
}

func agentFreeRole(role string) bool { return role == roleFixedAA || role == roleClosedAA }

// parseRateSweepBytes parses a rate-sweep report given as evidence.
func parseRateSweepBytes(path string, raw []byte) (rateSweepReport, error) {
	if err := probeSchemaVersion(path, raw, rateSweepSchemaVersion); err != nil {
		return rateSweepReport{}, err
	}
	var rep rateSweepReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return rateSweepReport{}, fmt.Errorf("decode rate-sweep report %s: %w", path, err)
	}
	if rep.Mode != "rate-sweep" {
		return rateSweepReport{}, fmt.Errorf("%s: mode %q is not a rate-sweep report", path, rep.Mode)
	}
	return rep, nil
}

// reportIdentityProblems checks that a report is the one a ledger run wrote:
// its run and ledger ids, its machine, and the kernel and preempt mode of the
// setup.
func reportIdentityProblems(path string, h reportHeader, run *ledgerRunRecord, led ledgerInput, host verdictHost) []string {
	var out []string
	hh := h.Provenance.Host
	switch {
	case h.RunID != run.Start.RunID:
		out = append(out, fmt.Sprintf("report %s has run_id %q, the ledger's end line is for %q", path, h.RunID, run.Start.RunID))
	case h.LedgerID != led.Header.LedgerID:
		out = append(out, fmt.Sprintf("report %s has ledger_id %q, the ledger's is %q", path, h.LedgerID, led.Header.LedgerID))
	case hh.MachineID != led.Header.MachineID:
		out = append(out, fmt.Sprintf("report %s is from machine %q, the ledger's is %q", path, hh.MachineID, led.Header.MachineID))
	case hh.KernelRelease != host.KernelRelease || hh.PreemptMode != host.PreemptMode:
		out = append(out, fmt.Sprintf("report %s ran kernel %q preempt %q, the setup's is %q preempt %q", path, hh.KernelRelease, hh.PreemptMode, host.KernelRelease, host.PreemptMode))
	}
	return out
}

// lossRepeatProblems refuses a rate-sweep report in which any finished repeat
// shows unexplained loss: an agent result that no replacement may set aside.
func lossRepeatProblems(path string, rep rateSweepReport) []string {
	var out []string
	check := func(where string, runs []runResult) {
		for _, r := range runs {
			if !r.NoUnexplainedLossSupported {
				out = append(out, fmt.Sprintf("report %s: %s repeat %d has no_unexplained_loss_supported false: an agent result cannot be set aside", path, where, r.RunIndex))
			}
		}
	}
	for _, p := range rep.Points {
		check(fmt.Sprintf("rate %d", p.TargetRatePerSec), p.Runs)
	}
	if p := rep.IncompletePoint; p != nil {
		check(fmt.Sprintf("incomplete rate %d", p.TargetRatePerSec), p.Runs)
	}
	return out
}

// armFailuresFromReasons turns an arm's recorded reasons into block failures so
// the verdict path's cause rules apply to them.
func armFailuresFromReasons(role string, block int, a armResult) []blockFailure {
	var out []blockFailure
	for _, r := range a.InvalidReasons {
		out = append(out, blockFailure{Role: role, Block: block, Arm: a.Label, AgentPresent: a.AgentPresent || a.Agent != nil, Code: r.Code, Cause: r.Cause})
	}
	return out
}

// hasAgent is whether an arm had, or may have had, the agent.
func hasAgent(a armResult) bool { return a.AgentPresent || a.Agent != nil || a.Label == "on" }

// onArmHWM counts the on arms of arms that recorded a VmHWM, and their maximum.
func onArmHWM(arms []armResult) (n int, maxHWM uint64) {
	for _, a := range arms {
		if a.AgentPresent && a.Agent != nil && a.Agent.VmHWMBytes > 0 {
			n++
			if a.Agent.VmHWMBytes > maxHWM {
				maxHWM = a.Agent.VmHWMBytes
			}
		}
	}
	return n, maxHWM
}

// incompleteRunProblems applies the incomplete-run rules to every incomplete
// claim run of a ledger and returns the refusals and the disclosure records.
// Every on-arm VmHWM in a partial report is added to ce.
func incompleteRunProblems(where string, runs []incompleteRun, led ledgerInput, host verdictHost, ce *carriedEvidence) ([]string, []incompleteRunRecord) {
	var r refusalList
	var recs []incompleteRunRecord
	for _, ir := range runs {
		start, end := ir.Run.Start, ir.Run.End
		rec := incompleteRunRecord{Role: ir.Role, RunID: start.RunID, EndStatus: "none"}
		who := fmt.Sprintf("%s: %s run %s", where, ir.Role, start.RunID)
		switch {
		case end == nil:
			if !agentFreeRole(ir.Role) {
				r.add("%s has no end line; that is acceptable only for the agent-free roles (%s, %s): a crash with no record can be the agent's", who, roleFixedAA, roleClosedAA)
			}
		case end.Status != endPartial:
			rec.EndStatus = end.Status
			r.add("%s has end status %q: only a partial report from an interrupted run can be set aside, and an error end has no recorded cause", who, end.Status)
		default:
			rec.EndStatus = end.Status
			switch {
			case ir.Report == nil:
				r.add("%s: the partial report with sha256 %q is not among the report evidence", who, end.SHA256)
			case ir.Role == roleLossRun || ir.Role == roleBPFCost:
				r = append(r, sweepPartialProblems(who, ir, led, host, &rec)...)
			default:
				r = append(r, overheadPartialProblems(who, ir, led, host, &rec, ce)...)
			}
		}
		recs = append(recs, rec)
	}
	return r, recs
}

// failCodeProblems checks a partial's fail_code and records it.
func failCodeProblems(who string, h reportHeader, rec *incompleteRunRecord) []string {
	rec.FailCode, rec.Signal = h.FailCode, h.FailSignal
	switch h.FailCode {
	case failInterrupted:
		return nil
	case "":
		return []string{who + ": the partial records no fail_code (written by an older collector)"}
	}
	return []string{fmt.Sprintf("%s: fail_code is %q: only %s can be set aside", who, h.FailCode, failInterrupted)}
}

// overheadPartialProblems checks the partial report of an on-off or A/A run.
func overheadPartialProblems(who string, ir incompleteRun, led ledgerInput, host verdictHost, rec *incompleteRunRecord, ce *carriedEvidence) []string {
	var r refusalList
	path := ir.Report.Ref.Path
	in, err := parseOverheadBytes(path, ir.Report.Raw)
	if err != nil {
		return []string{fmt.Sprintf("%s: %v", who, err)}
	}
	for _, p := range reportIdentityProblems(path, in.Rep.reportHeader, ir.Run, led, host) {
		r.add("%s: %s", who, p)
	}
	if in.Rep.Complete {
		r.add("%s: the end line is partial but report %s says complete", who, path)
	}
	for _, p := range failCodeProblems(who, in.Rep.reportHeader, rec) {
		r.add("%s", p)
	}

	// The reasons of every recorded block, re-gated, and of the interrupted
	// block's arms, the one that was running included, follow the cause rules.
	g := regateInput(in, ir.Role)
	for _, f := range g.Refusals {
		r.add("%s: %s", who, f)
	}
	for _, p := range blockFailureProblems(path, g.Failures) {
		r.add("%s: %s", who, p)
	}
	rep := in.Rep
	for _, b := range rep.Blocks {
		n, m := onArmHWM(b.Arms)
		ce.OnArms += n
		ce.MaxVmHWMBytes = max(ce.MaxVmHWMBytes, m)
	}
	rec.InFlight = "none"
	ib := rep.IncompleteBlock
	if ib != nil {
		for _, p := range incompleteBlockGateProblems(path, ir.Role, rep, ib) {
			r.add("%s: %s", who, p)
		}
		n, m := onArmHWM(ib.Arms)
		ce.OnArms += n
		ce.MaxVmHWMBytes = max(ce.MaxVmHWMBytes, m)
		if a := ib.InFlight; a == nil {
			rec.InFlight = "unrecorded"
			r.add("%s: the interrupted block %d records no in-flight arm", who, ib.Index)
		} else {
			rec.InFlight = "arm " + a.Label
			switch {
			case hasAgent(*a):
				r.add("%s: arm %s was in flight and has the agent: an interrupt during an agent arm is not replaceable", who, a.Label)
			case a.Incomplete == nil || a.Incomplete.Phase == "":
				r.add("%s: in-flight arm %s records no phase", who, a.Label)
			case a.Incomplete.Phase == phasePrecheck:
				r.add("%s: in-flight arm %s was still in its %s: it is not shown that no agent was left", who, a.Label, phasePrecheck)
			}
			if a.Incomplete != nil {
				rec.Phase = a.Incomplete.Phase
			}
			for _, p := range blockFailureProblems(path, armFailuresFromReasons(ir.Role, ib.Index, *a)) {
				r.add("%s: in-flight %s", who, p)
			}
			n, m := onArmHWM([]armResult{*a})
			ce.OnArms += n
			ce.MaxVmHWMBytes = max(ce.MaxVmHWMBytes, m)
		}
	}
	switch fa := rep.FailAbsent; {
	case fa == nil:
		rec.Absent = "not recorded"
		r.add("%s: the partial records no failure-path absent check", who)
	case !fa.OK:
		rec.Absent = "failed: " + strings.TrimSpace(fa.Remaining+" "+fa.Error)
		r.add("%s: the failure-path absent check did not pass (%s)", who, strings.TrimSpace(fa.Remaining+" "+fa.Error))
	default:
		rec.Absent = "ok"
	}
	return r
}

// sweepPartialProblems checks the partial report of a rate-sweep claim run: the
// loss run, whose repeats and loss findings are held to the loss rules, or the
// cost calibration, which has only the common ones.
func sweepPartialProblems(who string, ir incompleteRun, led ledgerInput, host verdictHost, rec *incompleteRunRecord) []string {
	var r refusalList
	path := ir.Report.Ref.Path
	rep, err := parseRateSweepBytes(path, ir.Report.Raw)
	if err != nil {
		return []string{fmt.Sprintf("%s: %v", who, err)}
	}
	for _, p := range reportIdentityProblems(path, rep.reportHeader, ir.Run, led, host) {
		r.add("%s: %s", who, p)
	}
	if rep.Complete {
		r.add("%s: the end line is partial but report %s says complete", who, path)
	}
	for _, p := range failCodeProblems(who, rep.reportHeader, rec) {
		r.add("%s", p)
	}
	if ir.Role == roleLossRun {
		for _, p := range lossRepeatProblems(path, rep) {
			r.add("%s: %s", who, p)
		}
		for _, p := range lossReportProblems(path, ir.Report.Raw, host) {
			r.add("%s: %s", who, p)
		}
	}
	switch f := rep.FailRepeatInFlight; {
	case f == nil:
		rec.InFlight = "unrecorded"
		r.add("%s: the partial does not record whether a repeat was in flight", who)
	case *f:
		rec.InFlight = "repeat"
		r.add("%s: a repeat was in flight when the sweep stopped: an interrupt mid-repeat is not replaceable", who)
	default:
		rec.InFlight = "none"
	}
	switch h := rep.FailDaemonHealth; {
	case h == nil:
		rec.Absent = "not recorded"
		r.add("%s: the partial records no daemon health read", who)
	case !h.OK:
		rec.Absent = "daemon health read failed: " + h.Error
		r.add("%s: the daemon health read after the stop failed (%s)", who, h.Error)
	default:
		rec.Absent = "ok"
	}
	return r
}

// incompleteBlockGateProblems gates the arms of the interrupted block as a
// recorded block is gated: the arms that completed, and the in-flight arm when
// it reached a measured window. Collection stops a block on an arm's first
// reason, so what these arms can show are the failures that only the report-side
// gates see (the rate, TIME_WAIT overflow, the on-arm loss record). Every
// reason that is not the environment's is a problem.
func incompleteBlockGateProblems(path, role string, rep overheadReport, ib *incompleteBlock) []string {
	load, err := parseLoadSpec(rep.Load)
	if err != nil {
		return []string{fmt.Sprintf("%s: recorded load: %v", path, err)}
	}
	b := overheadBlock{Index: ib.Index, Order: ib.Order, Arms: append([]armResult{}, ib.Arms...)}
	if a := ib.InFlight; a != nil && a.WindowSeconds > 0 {
		b.Arms = append(b.Arms, *a)
	}
	nb, refusals := regateBlock(b, nil, load, protocolGateConstants())
	var out []string
	for _, f := range refusals {
		out = append(out, fmt.Sprintf("%s: interrupted block %d: %s", path, ib.Index, f))
	}
	var fs []blockFailure
	for _, rs := range nb.InvalidReasons {
		if rs.Cause != causeEnvironment {
			fs = append(fs, blockFailure{Role: role, Block: ib.Index, Arm: rs.Arm, AgentPresent: rs.AgentPresent, Code: rs.Code, Cause: rs.Cause})
		}
	}
	return append(out, blockFailureProblems(path, fs)...)
}
