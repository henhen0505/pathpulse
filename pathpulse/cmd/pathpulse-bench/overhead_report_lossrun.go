package main

// overhead-report loss-run input. The loss claim ("no unexplained loss at the
// fixed on-off rate, agent on") rests on a rate-sweep run at that rate with the
// 10 Hz /top observer and a pre-set --loss-tolerance. The sweep already
// computes the all-repeats no_unexplained_loss_supported flag; this file reads
// that report (--loss-run), checks it was taken under the same conditions as
// the CPU result, and adds the checks that make "at 1000/s" literally true: each
// repeat's rate recomputed from raw counts within the fixed-load tolerance, no
// dial errors, no TIME_WAIT overflow.
//
// Refusals: a report that is not a complete, non-quick rate-sweep of the
// current schema, and a different boot, machine, or bench or daemon build than
// the on-off reports. Daemon configuration departures are dirty, as for the on
// arms. Everything else is an unpublishable reason on the loss section, worded
// "<code>: <detail>".

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
)

// protocolLossTolerance is the loss tolerance, in attempts, a published loss run
// must have been collected with. 0 = not yet pre-registered; the bench protocol
// sets it from the VM loss-tolerance pilot. Until then no loss run is
// publishable. It is a variable only so tests can stand in for the pre-registered
// value; nothing else assigns it.
var protocolLossTolerance int64 = 0

// Unpublishable reason codes owned by this file. They apply to the loss section.
const (
	codeLossRunMissing      = "loss_run_missing"
	codeLossPointMissing    = "loss_point_missing"
	codeLossPointAmbiguous  = "loss_point_ambiguous"
	codeLossUnexplained     = "loss_unexplained"
	codeLossPointOffTarget  = "loss_point_off_target"
	codeLossRunRate         = "loss_run_rate"
	codeLossRunDialErrors   = "loss_run_dial_errors"
	codeLossRunTWOverflow   = "loss_run_tw_overflow"
	codeLossRunBPFStats     = "loss_run_bpf_stats"
	codeLossToleranceNotSet = "loss_tolerance_not_preregistered"
)

// twOverflowScopeNote says what the loss run's TIME_WAIT deltas cover.
const twOverflowScopeNote = "per repeat, from before the generator starts until after the drain and the post-run metrics fetch, with no settle wait before a repeat; the whole repeat, not only its steady window"

// lossRunInput is a loaded complete rate-sweep report.
type lossRunInput struct {
	Path  string
	Raw   []byte
	Rep   rateSweepReport
	Extra lossRunExtras
}

// lossRunExtras carries the per-repeat counts the checks recompute from as
// pointers, so an absent key shows (it would read as 0, which passes a gate).
type lossRunExtras struct {
	Points []struct {
		TargetRatePerSec int                `json:"target_rate_per_sec"`
		Runs             []lossRepeatFields `json:"runs"`
	} `json:"points"`
}

type lossRepeatFields struct {
	GeneratorN       *uint64  `json:"generator_n"`
	DialErrors       *uint64  `json:"generator_dial_errors"`
	PreconnectErrors *uint64  `json:"generator_preconnect_errors"`
	Seconds          *float64 `json:"steady_measured_seconds"`
	TopPolls         *int     `json:"top_polls"`
}

// loadLossRunInput reads a complete rate-sweep report of the current schema. A
// partial, a report of another mode and an older schema are refused.
func loadLossRunInput(path string) (lossRunInput, error) {
	r, err := loadReport(path)
	if err != nil {
		return lossRunInput{}, err
	}
	if r.Mode != "rate-sweep" {
		return lossRunInput{}, fmt.Errorf("%s: mode %q is not a rate-sweep report", path, r.Mode)
	}
	if err := probeSchemaVersion(path, r.Raw, rateSweepSchemaVersion); err != nil {
		return lossRunInput{}, err
	}
	l := lossRunInput{Path: path, Raw: r.Raw}
	if err := json.Unmarshal(r.Raw, &l.Rep); err != nil {
		return lossRunInput{}, fmt.Errorf("decode rate-sweep report %s: %w", path, err)
	}
	if err := json.Unmarshal(r.Raw, &l.Extra); err != nil {
		return lossRunInput{}, fmt.Errorf("decode rate-sweep report %s: %w", path, err)
	}
	return l, nil
}

// asOverheadInput presents the loss run's identity fields (provenance, ledger
// reference) to the checks written for overhead inputs. It has no blocks.
func (l lossRunInput) asOverheadInput() overheadInput {
	return overheadInput{
		Path: l.Path,
		Raw:  l.Raw,
		Rep:  overheadReport{reportHeader: l.Rep.reportHeader, Mode: l.Rep.Mode},
	}
}

// ledgerSubject describes the loss run to the ledger checks.
func (l lossRunInput) ledgerSubject() ledgerSubject {
	return ledgerSubject{
		Role: roleLossRun, Path: l.Path, Raw: l.Raw, Ref: l.Rep.LedgerRef,
		MachineID:  l.Rep.Provenance.Host.MachineID,
		Subcommand: "rate-sweep", Mode: "rate-sweep",
	}
}

// lossRunRefusals lists why the loss run cannot be used with these on-off
// inputs. Boot, machine and revision agreement is checked with the other inputs
// by identityRefusals and revisionRefusals.
func lossRunRefusals(l lossRunInput) []string {
	var out []string
	if !l.Rep.Complete {
		out = append(out, l.Path+": loss-run report is not complete")
	}
	if l.Rep.Mode != "rate-sweep" {
		out = append(out, fmt.Sprintf("%s: mode is %q, want \"rate-sweep\"", l.Path, l.Rep.Mode))
	}
	if l.Rep.Quick {
		out = append(out, l.Path+": the loss run was taken with --quick, which is a correctness check and never a result")
	}
	return out
}

// lossRunDirty lists how the loss run's build and daemon configuration depart
// from the shipped ones, as inputRefusals does for the on arms.
func lossRunDirty(l lossRunInput) []string {
	return rateSweepDirty(l.Path, l.Rep, "loss run daemon")
}

// rateSweepDirty lists how a rate-sweep run's build and daemon configuration
// depart from the shipped ones. The loss run and the cost calibration both rest
// on the shipped daemon; who names the daemon in the findings.
func rateSweepDirty(path string, rep rateSweepReport, who string) []string {
	p := rep.Provenance
	out := binaryProblems("bench binary", p.BenchBinary)
	out = append(out, binaryProblems("daemon binary", p.DaemonBinary)...)
	if p.DaemonBinary.Race != raceFalse {
		out = append(out, fmt.Sprintf("daemon binary: race is %q, not \"false\"", p.DaemonBinary.Race))
	}
	out = append(out, daemonConfigProblems(who, p.DaemonConfig)...)
	var named []string
	for _, r := range out {
		named = append(named, path+": "+r)
	}
	return named
}

// lossRepeat is one repeat at the loss point, with the rates recomputed from
// its raw counts. A rate is nil when its inputs are missing.
type lossRepeat struct {
	RunIndex        int      `json:"run_index"`
	AttemptsPerSec  *float64 `json:"attempts_per_sec"`
	SuccessesPerSec *float64 `json:"successes_per_sec"`
	// DialErrors are the steady window's, PreconnectErrors the whole repeat's.
	DialErrors       *uint64 `json:"window_dial_errors"`
	PreconnectErrors *uint64 `json:"repeat_preconnect_errors"`
	TWOverflowDelta  *uint64 `json:"tcp_tw_overflow_delta"`
	PacerDropped     uint64  `json:"window_pacer_dropped"`
	// AgentGateCodes are the codes of the agent rule mapper's blocking findings
	// for this repeat, recomputed from the recorded counters, censuses and ground
	// truth (never the recorded flag); empty when none.
	AgentGateCodes []string `json:"agent_gate_codes"`
	// TopPollsPerSec is the observer's /top polls per steady second: a stalled
	// observer shows as a rate well under 1000 / top_poll_interval_ms. A diagnostic,
	// never a gate; nil for a report that did not record the poll count.
	TopPollsPerSec *float64 `json:"top_polls_per_steady_second"`
	OnTarget       bool     `json:"on_target"`
	NoUnexplained  bool     `json:"no_unexplained_loss_supported"`
}

// lossAtFixedLoad is the verdict's loss section.
type lossAtFixedLoad struct {
	Input         *inputRecord `json:"input"`
	RatePerSec    int          `json:"rate_per_sec"`
	RateTolerance float64      `json:"rate_tolerance"`
	Repeats       []lossRepeat `json:"repeats"`
	// NoUnexplainedLossSupported is the loss point's flag; Blockers are its
	// blockers, copied as recorded.
	NoUnexplainedLossSupported bool     `json:"no_unexplained_loss_supported"`
	Blockers                   []string `json:"no_unexplained_loss_blockers"`
	OnTarget                   bool     `json:"on_target"`
	LossTolerance              *int64   `json:"loss_tolerance"`
	ProtocolLossTolerance      int64    `json:"protocol_loss_tolerance"`
	TWOverflowScope            string   `json:"tcp_tw_overflow_scope"`
	Publishable                bool     `json:"publishable"`
	Unpublishable              []string `json:"unpublishable_reasons"`
	// UnpublishableCoded is Unpublishable as structured records, in the same order.
	UnpublishableCoded []codedReason `json:"unpublishable_coded"`
}

// lossToleranceReason checks the recorded loss tolerance against the
// pre-registered one. An unset pre-registered value (<= 0) fails closed.
func lossToleranceReason(recorded *int64, proto int64) string {
	switch {
	case proto <= 0:
		return fmt.Sprintf("%s: the protocol loss tolerance is %d, not yet pre-registered, so no loss run can be published", codeLossToleranceNotSet, proto)
	case recorded == nil:
		return fmt.Sprintf("%s: the loss run recorded no loss_tolerance, the pre-registered value is %d", codeLossToleranceNotSet, proto)
	case *recorded != proto:
		return fmt.Sprintf("%s: the loss run's loss_tolerance is %d, the pre-registered value is %d", codeLossToleranceNotSet, *recorded, proto)
	}
	return ""
}

// lossAtFixedLoadFor judges the loss run at the fixed on-off rate. l is nil
// when no loss run was given. protoTol is the pre-registered loss tolerance.
func lossAtFixedLoadFor(l *lossRunInput, rate int, protoTol int64) lossAtFixedLoad {
	out := lossAtFixedLoad{
		RatePerSec: rate, RateTolerance: protocolFixedRateTolerance, Repeats: []lossRepeat{},
		Blockers: []string{}, ProtocolLossTolerance: protoTol, TWOverflowScope: twOverflowScopeNote,
	}
	fail := func(code, format string, args ...any) {
		out.Unpublishable = append(out.Unpublishable, code+": "+fmt.Sprintf(format, args...))
	}
	finish := func() lossAtFixedLoad {
		if out.Unpublishable == nil {
			out.Unpublishable = []string{}
		}
		out.UnpublishableCoded = codedFor(roleLossRun, out.Unpublishable)
		out.Publishable = len(out.Unpublishable) == 0
		return out
	}
	if l == nil {
		fail(codeLossRunMissing, "no --loss-run was given: the loss claim needs the observer-on rate-sweep at %d/s", rate)
		return finish()
	}
	rec := recordInput(roleLossRun, l.asOverheadInput())
	out.Input = &rec
	out.LossTolerance = l.Rep.LossTolerance
	if r := lossToleranceReason(l.Rep.LossTolerance, protoTol); r != "" {
		out.Unpublishable = append(out.Unpublishable, r)
	}
	if v := l.Rep.Provenance.Host.BPFStatsEnabled; v != "0" {
		fail(codeLossRunBPFStats, "bpf_stats_enabled is %q, not \"0\": it adds cost to the agent-on run only", v)
	}

	var idx []int
	for i, p := range l.Rep.Points {
		if p.TargetRatePerSec == rate {
			idx = append(idx, i)
		}
	}
	switch {
	case len(idx) == 0:
		fail(codeLossPointMissing, "the loss run has no point at the fixed rate %d/s", rate)
		return finish()
	case len(idx) > 1:
		fail(codeLossPointAmbiguous, "the loss run has %d points at %d/s, want one", len(idx), rate)
		return finish()
	}
	pt := l.Rep.Points[idx[0]]
	if len(pt.Runs) == 0 {
		fail(codeLossPointMissing, "the loss run's point at %d/s has no repeats", rate)
		return finish()
	}
	var fields []lossRepeatFields
	if idx[0] < len(l.Extra.Points) {
		fields = l.Extra.Points[idx[0]].Runs
	}

	out.Blockers = append(out.Blockers, pt.NoUnexplainedLossBlockers...)
	out.NoUnexplainedLossSupported = pt.NoUnexplainedLossSupported
	out.OnTarget = pt.OnTarget
	var rateBad, dialBad, twBad []string
	agentBad := map[string][]string{}
	for i, r := range pt.Runs {
		var f lossRepeatFields
		if i < len(fields) {
			f = fields[i]
		}
		rep := lossRepeat{
			RunIndex: r.RunIndex, DialErrors: f.DialErrors, PreconnectErrors: f.PreconnectErrors,
			TWOverflowDelta: r.TWOverflowDelta, PacerDropped: r.WindowDropped,
			OnTarget: r.OnTarget, NoUnexplained: r.NoUnexplainedLossSupported,
		}
		if f.TopPolls != nil && f.Seconds != nil && *f.Seconds > 0 && !math.IsInf(*f.Seconds, 0) {
			per := float64(*f.TopPolls) / *f.Seconds
			rep.TopPollsPerSec = &per
		}
		out.NoUnexplainedLossSupported = out.NoUnexplainedLossSupported && r.NoUnexplainedLossSupported
		out.OnTarget = out.OnTarget && r.OnTarget

		// The agent rules over the repeat's raw record: a recorded flag is not
		// trusted for the exact accounting, the census, the dead-entry join or the
		// ground truth. Counted harm is not here; it is in agent_counted_harm.
		gate := agentGateReasons(kindLossRun, agentRecordForRepeat(r))
		rep.AgentGateCodes = []string{}
		codes, details := gate.findingsByCode()
		for _, code := range codes {
			rep.AgentGateCodes = append(rep.AgentGateCodes, code)
			agentBad[code] = append(agentBad[code], fmt.Sprintf("repeat %d: %s", r.RunIndex, strings.Join(details[code], "; ")))
		}

		who := fmt.Sprintf("repeat %d", r.RunIndex)
		switch {
		case f.GeneratorN == nil || f.DialErrors == nil || f.Seconds == nil:
			rateBad = append(rateBad, who+" lacks generator_n, generator_dial_errors or steady_measured_seconds")
		case !(*f.Seconds > 0) || math.IsInf(*f.Seconds, 0):
			rateBad = append(rateBad, fmt.Sprintf("%s has steady_measured_seconds %v", who, *f.Seconds))
		case *f.DialErrors > *f.GeneratorN:
			rateBad = append(rateBad, fmt.Sprintf("%s has %d dial errors of %d attempts", who, *f.DialErrors, *f.GeneratorN))
		default:
			att := float64(*f.GeneratorN) / *f.Seconds
			succ := float64(*f.GeneratorN-*f.DialErrors) / *f.Seconds
			rep.AttemptsPerSec, rep.SuccessesPerSec = &att, &succ
			limit := protocolFixedRateTolerance * float64(rate)
			if math.Abs(att-float64(rate)) > limit || math.Abs(succ-float64(rate)) > limit {
				rateBad = append(rateBad, fmt.Sprintf("%s made %.2f attempts/s and %.2f successes/s against %d, outside %.2f%%", who, att, succ, rate, 100*protocolFixedRateTolerance))
			}
		}
		switch {
		case f.DialErrors == nil || f.PreconnectErrors == nil:
			dialBad = append(dialBad, who+" lacks generator_dial_errors or generator_preconnect_errors")
		case *f.DialErrors != 0 || *f.PreconnectErrors != 0:
			dialBad = append(dialBad, fmt.Sprintf("%s had %d dial errors in the window and %d pre-connect errors over the repeat", who, *f.DialErrors, *f.PreconnectErrors))
		}
		switch {
		case r.TWOverflowDelta == nil:
			twBad = append(twBad, fmt.Sprintf("%s has no TIME_WAIT overflow delta (%s)", who, r.TWOverflowNote))
		case *r.TWOverflowDelta > 0:
			twBad = append(twBad, fmt.Sprintf("%s overflowed TIME_WAIT %d times", who, *r.TWOverflowDelta))
		}
		out.Repeats = append(out.Repeats, rep)
	}
	if !out.NoUnexplainedLossSupported {
		fail(codeLossUnexplained, "no_unexplained_loss_supported is false at %d/s (blockers: %s)", rate, strings.Join(out.Blockers, ", "))
	}
	if !out.OnTarget {
		fail(codeLossPointOffTarget, "on_target is false at %d/s: a repeat's successes per second was not within the sweep's tolerance of the target", rate)
	}
	if len(rateBad) > 0 {
		fail(codeLossRunRate, "%s", capped(rateBad))
	}
	if len(dialBad) > 0 {
		fail(codeLossRunDialErrors, "%s", capped(dialBad))
	}
	if len(twBad) > 0 {
		fail(codeLossRunTWOverflow, "%s", capped(twBad))
	}
	agentCodes := make([]string, 0, len(agentBad))
	for code := range agentBad {
		agentCodes = append(agentCodes, code)
	}
	slices.Sort(agentCodes)
	for _, code := range agentCodes {
		fail(code, "%s", capped(agentBad[code]))
	}
	return finish()
}

// polledText formats a repeat's /top polls per steady second for the summary.
func polledText(p *float64) string {
	if p == nil {
		return "not recorded"
	}
	return fmt.Sprintf("%.2f", *p)
}
