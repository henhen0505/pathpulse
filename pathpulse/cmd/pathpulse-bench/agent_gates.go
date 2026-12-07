package main

// The agent-gate rule mapper. The claim rule, fixed before any post-fix run,
// says what each recorded agent measure does to a result:
//
//   - Fixed-rate blocks (the claim input) and the loss run keep the full gate:
//     every zero-gated item must be 0. established_inferred and the stale_*
//     events are reported; they cannot block on their own, because any
//     zero-gated item that is nonzero blocks first.
//   - Every other input (closed load, excluded blocks) blocks on R != 0, any
//     ground-truth mismatch, any counter the design says cannot move, and any
//     harm item that is not on the pre-registered list. Counted harm is
//     reported, never blocking, and is published as a saturation
//     characterization with per-connection rates.
//   - A kernel stat the table does not list blocks in every kind, as
//     agent_impossible: the table must cover the agent that ran.
//   - Any input whose census is unstable or missing, whose dead-entry join
//     failed, whose recursion counters are unavailable, or whose ground truth is
//     missing has inputs missing: it blocks as agent_inputs_missing. A gate that
//     cannot see its input does not pass.
//
// agentGateReasons is the only place these decisions are made. The block
// re-gate, the loss run's no_unexplained flag and the verdict's loss section
// all call it, so they cannot disagree.
//
// Reading of "ring drops": BPF ring reservations and outcome_dropped only
// (started_reserve_failed, retransmit_reserve_failed, outcome_dropped).
// go_queue_overflow, go_edge_cardinality_overflow and retransmit recursion
// misses are not ring drops: they block closed load, and under the fixed rate
// they are reported and enter the skipped-work bound.

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// Input kinds the mapper distinguishes.
const (
	kindFixedBlock    = "fixed_block"
	kindClosedBlock   = "closed_block"
	kindExcludedBlock = "excluded_block"
	kindLossRun       = "loss_run"
	kindAgentFree     = "agent_free"
)

// action is what a measure does to a result in one input kind.
type action int

const (
	actBlock   action = iota // nonzero blocks
	actCounted               // counted harm: reported, never blocks
	actReport                // reported only
	actVolume                // a volume or total counter, not a finding
)

// Stat names the mapper reads beyond accounting.go's.
const (
	statStaleReplaced         = "stale_replaced"
	statStaleReplacedSame     = "stale_replaced_same_socket"
	statStaleMismatchFexit    = "stale_mismatch_fexit"
	statStaleMismatchState    = "stale_mismatch_state_change"
	statStaleMismatchRetrans  = "stale_mismatch_retransmit"
	statFexitStaleSameSocket  = "fexit_stale_same_socket"
	statFexitSkipEvidence     = "fexit_skip_evidence"
	statEstablishedInferred   = "established_inferred"
	statInsertFailLock        = "insert_fail_lock"
	statInsertFailOther       = "insert_fail_other"
	statMetadataMiss          = "metadata_miss"
	statMetadataMissFexit     = "metadata_miss_fexit"
	statMetadataMissRetrans   = "metadata_miss_retransmit"
	statRetransmitReserveFail = "retransmit_reserve_failed"
	statMetadataDeleteFail    = "metadata_delete_fail"
	statDeleteContended       = "delete_contended"
	statEntryRecycled         = "entry_recycled_during_read"
	statConnectV4Mapped       = "connect_v4mapped_skipped"
	statRetransmitFailedIgn   = "retransmit_failed_ignored"
	statCookieZero            = "cookie_zero"
	statFentryEntered         = "fentry_entered"
	statListenDiscard         = "listen_discard"
	statConnectRepairSkipped  = "connect_repair_skipped"
	statInsertLookupVanished  = "insert_lookup_vanished"
	statRetransmitEmitted     = "retransmit_emitted"

	// Measures that are not kernel stats.
	itemDeadUnclaimed   = "dead_unclaimed"
	itemQueueOverflow   = "go_queue_overflow"
	itemEdgeOverflow    = "go_edge_cardinality_overflow"
	itemInternalInconsi = "go_internal_inconsistency"
	itemRingDrops       = "ring_drops"
	itemH               = "H"
	itemR               = "R"
)

// statRule is one kernel stat's treatment. code is the code a blocking result
// carries.
type statRule struct {
	name          string
	code          string
	fixed, closed action
}

// statRules covers every kernel stat of the agent. A stat the agent has that is
// not listed is "not on the list" (see unknownStats).
var statRules = []statRule{
	// The design says these cannot move.
	{statMetadataDeleteFail, codeAgentImpossible, actBlock, actBlock},
	{statDeleteContended, codeAgentImpossible, actBlock, actBlock},
	{statEntryRecycled, codeAgentImpossible, actBlock, actBlock},
	{statCookieZero, codeAgentImpossible, actBlock, actBlock},
	{statInsertLookupVanished, codeAgentImpossible, actBlock, actBlock},
	{statFexitStaleSameSocket, codeAgentImpossible, actBlock, actBlock},
	// A repair connect is untracked by design, so one on the bench host breaks
	// the protocol's exclusion of CRIU and TCP_REPAIR.
	{statConnectRepairSkipped, codeHostTCPRepair, actBlock, actBlock},
	// Harm that is not on the counted list in a closed input, and zero-gated in
	// a fixed-rate one.
	{statFexitSkipEvidence, codeAgentHarmUnlisted, actBlock, actBlock},
	{statInsertFailLock, codeAgentHarmUnlisted, actBlock, actBlock},
	{statInsertFailOther, codeAgentHarmUnlisted, actBlock, actBlock},
	// Counted harm: zero-gated in a fixed-rate input, published in a closed one.
	{statInsertFailE2big, codeAgentHarmUnlisted, actBlock, actCounted},
	{statStaleOutcomeLost, codeAgentHarmUnlisted, actBlock, actCounted},
	// Reported at the fixed rate (it blocks only through the zero-gated items,
	// which are checked first), counted harm in a closed input.
	{statEstablishedInferred, codeAgentHarmUnlisted, actReport, actCounted},
	// Ring drops are read as one figure (itemRingDrops): the loss tolerance
	// judges it at the fixed rate, and it is counted harm in a closed input.
	{statStartedReserveFail, "", actVolume, actVolume},
	{statRetransmitReserveFail, "", actVolume, actVolume},
	{statOutcomeDropped, "", actVolume, actVolume},
	// Reported in every input.
	{statStaleReplaced, codeAgentHarmUnlisted, actReport, actReport},
	{statStaleReplacedSame, codeAgentHarmUnlisted, actReport, actReport},
	{statStaleMismatchFexit, codeAgentHarmUnlisted, actReport, actReport},
	{statStaleMismatchState, codeAgentHarmUnlisted, actReport, actReport},
	{statStaleMismatchRetrans, codeAgentHarmUnlisted, actReport, actReport},
	{statMetadataMissFexit, codeAgentHarmUnlisted, actReport, actReport},
	{statMetadataMissRetrans, codeAgentHarmUnlisted, actReport, actReport},
	{statConnectV4Mapped, codeAgentHarmUnlisted, actReport, actReport},
	{statRetransmitFailedIgn, codeAgentHarmUnlisted, actReport, actReport},
	{statListenDiscard, codeAgentHarmUnlisted, actReport, actReport},
	// Volume counters and totals whose parts are checked by the sum identities.
	{statStartedEmitted, "", actVolume, actVolume},
	{statOutcomeEmitted, "", actVolume, actVolume},
	{statRetransmitEmitted, "", actVolume, actVolume},
	{statInsertOK, "", actVolume, actVolume},
	// The total of the insert_fail buckets: zero-gated at the fixed rate, so a
	// failure the buckets do not show still blocks.
	{statInsertFail, codeAgentHarmUnlisted, actBlock, actVolume},
	{statMetadataDeleteOK, "", actVolume, actVolume},
	{statFentryEntered, "", actVolume, actVolume},
	{statRingReserveFailed, "", actVolume, actVolume},
	{statMetadataMiss, "", actVolume, actVolume},
}

// statDetails overrides the "%d != 0" detail of a blocking stat.
var statDetails = map[string]string{
	statConnectRepairSkipped: "%d TCP_REPAIR connects on the bench host: the protocol excludes CRIU and TCP_REPAIR; " +
		"the agent leaves repair connects untracked by design, so the host broke a pre-registered exclusion",
}

// statRuleByName indexes statRules.
var statRuleByName = func() map[string]statRule {
	m := make(map[string]statRule, len(statRules))
	for _, r := range statRules {
		m[r.name] = r
	}
	return m
}()

// notStatKeyPrefixes lists the /metrics keys under the bpf_ prefix that are not
// kernel stats: run stats, recursion misses and gauges.
var notStatKeyPrefixes = []string{"run_time_ns_", "run_cnt_", "recursion_misses_", "occupancy", "stats_enabled"}

// agentLossFields are the loss-record items the mapper reads, shared by an
// arm's loss record and a loss repeat.
type agentLossFields struct {
	PipelineResidual        int64
	DecodeErrorsDelta       int64
	RingReadErrorsDelta     int64
	HookGap                 int64
	MetadataInsertFailDelta int64
}

// agentRecord is everything the mapper reads for one agent-on bracket, taken
// from a block's on arm or from a loss repeat. A nil Loss is a missing record.
type agentRecord struct {
	// Accounting is what the report recorded. The mapper recomputes H and R from
	// the recorded censuses and never trusts it; it only tells an old schema
	// (no accounting evidence at all) from a new one.
	Accounting *exactAccounting
	CensusPre  *censusRecord
	CensusPost *censusRecord
	DeadJoin   *deadJoinResult
	// CensusSettleMS and LoadDrained are the bracket's settle: the time from the
	// load's drain to the closing census, and whether it had drained.
	CensusSettleMS *int64
	LoadDrained    bool
	MetricsPre     map[string]uint64
	MetricsPost    map[string]uint64
	Recursion      recursionResult
	Loss           *agentLossFields
	// GTCPU is a CPU arm's ground truth, GT a loss run's. Exactly the one that
	// fits the input kind is read.
	GTCPU *cpuArmGroundTruth
	GT    *groundTruthResult
}

// legacy reports whether the record predates the census: no accounting
// evidence of any kind.
func (r agentRecord) legacy() bool {
	return r.Accounting == nil && r.CensusPre == nil && r.CensusPost == nil
}

// agentFinding is one reason the mapper blocks.
type agentFinding struct {
	Code   string `json:"code"`
	Item   string `json:"item"`
	Detail string `json:"detail"`
}

// agentMeasure is a named count.
type agentMeasure struct {
	Item string `json:"item"`
	N    int64  `json:"n"`
}

// agentGateResult is the mapper's output for one record.
type agentGateResult struct {
	Kind string
	// Findings are the blocking reasons, in a stable order.
	Findings []agentFinding
	// Missing are the inputs that were absent or unusable; they are also in
	// Findings as one agent_inputs_missing reason.
	Missing []string
	// Counted and Reported are the measures that did not block, with values
	// (zeros included, so a characterization shows what was read).
	Counted  []agentMeasure
	Reported []agentMeasure
	// Measures is every stat delta that was read, by bare name, plus the
	// non-stat items (dead_unclaimed, go_queue_overflow, ring_drops, ...).
	Measures map[string]int64
	// Accounting is H and R recomputed from the recorded censuses (or from the
	// old schema's /metrics counters).
	Accounting *exactAccounting
	// GeneratorConnects is C, the connect calls the generator made over the
	// bracket, from a ground-truth result that passed or failed; nil when there is
	// none. F - C is then the AF_INET connects the host made that the generator
	// did not.
	GeneratorConnects *int64
}

// blocks reports whether any finding blocks.
func (g agentGateResult) blocks() bool { return len(g.Findings) > 0 }

// findingsByCode groups the findings' details by code, codes in sorted order.
func (g agentGateResult) findingsByCode() (codes []string, details map[string][]string) {
	details = map[string][]string{}
	for _, f := range g.Findings {
		if _, ok := details[f.Code]; !ok {
			codes = append(codes, f.Code)
		}
		details[f.Code] = append(details[f.Code], f.Item+": "+f.Detail)
	}
	sort.Strings(codes)
	return codes, details
}

// connections is F, the AF_INET connects the hook saw, the denominator of the
// per-connection rates; nil when it could not be formed.
func (g agentGateResult) connections() *int64 {
	if g.Accounting != nil && g.Accounting.F != nil {
		f := *g.Accounting.F
		return &f
	}
	return nil
}

// otherConnects is F - C: the connects the hook saw that the generator did not
// make. Nil unless both are known.
func (g agentGateResult) otherConnects() *int64 {
	f := g.connections()
	if f == nil || g.GeneratorConnects == nil {
		return nil
	}
	n := *f - *g.GeneratorConnects
	return &n
}

// generatorConnects reads C from the ground-truth result that fits the kind,
// when that result is a counted one (passed or failed).
func (r agentRecord) generatorConnects(kind string) *int64 {
	counted := func(status string) bool { return status == gtPass || status == gtFail }
	var c int64
	switch {
	case kind == kindLossRun && r.GT != nil && !r.GT.Diagnostic && counted(r.GT.Status):
		c = int64(r.GT.ConnectCalls)
	case kind != kindLossRun && r.GTCPU != nil && r.GTCPU.Check != nil && counted(r.GTCPU.Status):
		c = int64(r.GTCPU.Check.ConnectCalls)
	default:
		return nil
	}
	return &c
}

// strictKind is true for the kinds that keep the full gate.
func strictKind(kind string) bool { return kind == kindFixedBlock || kind == kindLossRun }

// agentGateReasons applies the rule to one record. It never panics on a
// missing field: an absent gate input is a finding.
func agentGateReasons(kind string, rec agentRecord) agentGateResult {
	res := agentGateResult{Kind: kind, Measures: map[string]int64{}}
	if kind == kindAgentFree {
		res.Findings = append(res.Findings, agentFinding{codeAgentImpossible, "agent_record", "an agent-free input carries an agent record"})
		return res
	}
	strict := strictKind(kind)
	legacy := rec.legacy()
	var missing []string
	miss := func(format string, args ...any) { missing = append(missing, fmt.Sprintf(format, args...)) }
	block := func(code, item, format string, args ...any) {
		res.Findings = append(res.Findings, agentFinding{code, item, fmt.Sprintf(format, args...)})
	}
	pick := func(r statRule) action {
		if strict {
			return r.fixed
		}
		return r.closed
	}

	// --- Exact accounting: R and H, the census, the sum identities. ---
	var acc exactAccounting
	switch {
	case legacy:
		if rec.MetricsPre == nil || rec.MetricsPost == nil {
			acc = exactAccounting{Source: accountingSourceLegacy, Verdict: accountingVerdictNoData, MissingTerms: []string{}, Reason: "no /metrics snapshots"}
		} else {
			acc = legacyAccounting(rec.MetricsPre, rec.MetricsPost)
		}
	default:
		acc = censusAccounting(rec.CensusPre, rec.CensusPost)
		for _, c := range []struct {
			name string
			rec  *censusRecord
		}{{"pre", rec.CensusPre}, {"post", rec.CensusPost}} {
			if c.rec != nil && c.rec.Status == censusStatusOK {
				if why := c.rec.sumsError(); why != "" {
					block(codeAgentImpossible, "sum_checks", "census %s: %s", c.name, why)
				}
			}
		}
	}
	res.Accounting = &acc
	sumViolation := slices.ContainsFunc(res.Findings, func(f agentFinding) bool { return f.Item == "sum_checks" })
	switch acc.Verdict {
	case accountingVerdictNoData:
		switch {
		case legacy && acc.R != nil && len(acc.MissingTerms) > 0:
			miss("R = 0 but old-schema terms are missing (%s), so exactness is not shown", acc.Label)
		case sumViolation && strings.Contains(acc.Reason, "sum identity"):
			// Reported as agent_impossible above; not also "missing".
		default:
			miss("exact accounting: %s", acc.Reason)
		}
	}
	if acc.R != nil && *acc.R != 0 {
		detail := fmt.Sprintf("R=%d", *acc.R)
		if acc.UpperBound {
			detail += ", " + acc.Label
		}
		block(codeAgentResidual, itemR, "%s", detail)
	}
	if acc.H != nil && *acc.H != 0 {
		block(codeAgentImpossible, itemH, "H=%d: the hook bookkeeping does not balance", *acc.H)
	}
	if !legacy {
		if rec.DeadJoin == nil {
			miss("dead_join was not recorded")
		} else if rec.DeadJoin.Status != deadJoinOK {
			miss("dead_join is %s: %s", rec.DeadJoin.Status, rec.DeadJoin.Reason)
		} else if rec.DeadJoin.OldTruncated {
			miss("dead_join saw %d old entries and listed only %d, so dead_unclaimed may be undercounted", rec.DeadJoin.OldTotal, rec.DeadJoin.Joined)
		} else {
			res.Measures[itemDeadUnclaimed] = int64(rec.DeadJoin.DeadUnclaimed)
			if rec.DeadJoin.DeadUnclaimed != 0 {
				if strict {
					block(codeAgentHarmUnlisted, itemDeadUnclaimed, "%d dead entries never claimed an outcome", rec.DeadJoin.DeadUnclaimed)
				}
			}
		}
		// The closing census skips entries younger than CensusOldAge, so it only
		// sees the load's last connects once the settle has passed.
		switch {
		case rec.CensusSettleMS == nil:
			miss("census_settle was not recorded")
		case *rec.CensusSettleMS < minCensusSettleMS:
			miss("census_settle is %d ms, under the required %d ms", *rec.CensusSettleMS, minCensusSettleMS)
		case !rec.LoadDrained:
			miss("census_settle: the load had not drained, so the settle is not measured from its last dial")
		}
	}

	// --- Kernel stats. ---
	stats, statsSource, statsErr := statDeltasFor(rec, acc)
	if statsErr != "" && !legacy {
		miss("%s", statsErr)
	}
	for k, v := range stats {
		res.Measures[k] = v
	}
	for _, r := range statRules {
		v, ok := stats[r.name]
		if !ok {
			continue
		}
		switch a := pick(r); a {
		case actBlock:
			if v != 0 {
				format, ok := statDetails[r.name]
				if !ok {
					format = "%d != 0"
				}
				block(r.code, r.name, format, v)
			}
		case actCounted:
			res.Counted = append(res.Counted, agentMeasure{r.name, v})
		case actReport:
			res.Reported = append(res.Reported, agentMeasure{r.name, v})
		}
	}
	// A stat the agent has and the table does not know is not on the list.
	for _, name := range unknownStats(rec, statsSource) {
		if v := stats[name]; v != 0 {
			block(codeAgentImpossible, name, "%d != 0: a stat the claim rule does not list", v)
		}
	}
	// Ring drops as one figure for the characterization and the skipped-work
	// bound.
	ring := stats[statStartedReserveFail] + stats[statRetransmitReserveFail] + stats[statOutcomeDropped]
	res.Measures[itemRingDrops] = ring
	if _, ok := stats[statOutcomeDropped]; ok {
		if strict {
			res.Reported = append(res.Reported, agentMeasure{itemRingDrops, ring})
		} else {
			res.Counted = append(res.Counted, agentMeasure{itemRingDrops, ring})
		}
	}
	if v, ok := res.Measures[itemDeadUnclaimed]; ok && !strict {
		res.Counted = append(res.Counted, agentMeasure{itemDeadUnclaimed, v})
	}

	// --- Recursion misses (the kernel's, per program). ---
	rm := rec.Recursion
	if rm.Available {
		res.Measures["recursion_misses_connect_entry"] = rm.MissesConnectEntry
		res.Measures["recursion_misses_connect_exit"] = rm.MissesConnectExit
		res.Measures["recursion_misses_state_change"] = rm.MissesStateChange
		res.Measures["recursion_misses_state_change_b"] = rm.MissesStateChangeB
		res.Measures["recursion_misses_retransmit"] = rm.MissesRetransmit
		for _, m := range []struct {
			name string
			n    int64
		}{{"connect_entry", rm.MissesConnectEntry}, {"connect_exit", rm.MissesConnectExit}} {
			if m.n != 0 {
				block(codeAgentHarmUnlisted, "recursion_misses_"+m.name, "%d != 0: a skipped %s run is not on the counted-harm list", m.n, m.name)
			}
		}
		res.Reported = append(res.Reported,
			agentMeasure{"recursion_misses_state_change", rm.MissesStateChange},
			agentMeasure{"recursion_misses_state_change_b", rm.MissesStateChangeB})
		if strict {
			res.Reported = append(res.Reported, agentMeasure{"recursion_misses_retransmit", rm.MissesRetransmit})
		} else if rm.MissesRetransmit != 0 {
			block(codeAgentHarmUnlisted, "recursion_misses_retransmit", "%d != 0: lost retransmit events block a closed input", rm.MissesRetransmit)
		}
		// A fexit that finds no entry is either an insert that failed or a connect
		// whose fentry never ran (a recursion miss of connect_entry); any more is
		// a lookup the design cannot produce. A repair connect's fexit miss moves
		// neither side, so the bound holds with repair connects present.
		if miss, ok := stats[statMetadataMissFexit]; ok {
			if limit := stats[statInsertFail] + rm.MissesConnectEntry; miss > limit {
				block(codeAgentImpossible, statMetadataMissFexit, "%d exceeds insert_fail %d plus connect_entry recursion misses %d: a fexit with no entry that no failed insert or skipped fentry explains",
					miss, stats[statInsertFail], rm.MissesConnectEntry)
			}
		}
	} else {
		miss("the recursion counters are unavailable, so skipped program runs cannot be counted")
	}

	// --- Go-side counters, from /metrics. ---
	goDelta := func(name string) (int64, bool) {
		if rec.MetricsPre == nil || rec.MetricsPost == nil {
			return 0, false
		}
		p, okP := rec.MetricsPre[name]
		q, okQ := rec.MetricsPost[name]
		if !okP || !okQ {
			return 0, false
		}
		if q < p {
			miss("%s went down (%d to %d): the daemon restarted", name, p, q)
			return 0, false
		}
		return int64(q - p), true
	}
	if v, ok := goDelta("go_queue_overflow"); ok {
		res.Measures[itemQueueOverflow] = v
		if strict {
			res.Reported = append(res.Reported, agentMeasure{itemQueueOverflow, v})
		} else if v != 0 {
			block(codeAgentHarmUnlisted, itemQueueOverflow, "%d != 0: an event dropped in the daemon blocks a closed input", v)
		}
	} else if !legacy {
		miss("go_queue_overflow is absent from /metrics")
	}
	if v, ok := goDelta(itemEdgeOverflow); ok {
		res.Measures[itemEdgeOverflow] = v
		if strict {
			res.Reported = append(res.Reported, agentMeasure{itemEdgeOverflow, v})
		} else if v != 0 {
			block(codeAgentHarmUnlisted, itemEdgeOverflow, "%d != 0: an edge the aggregator dropped blocks a closed input", v)
		}
	} else if !legacy {
		miss("go_edge_cardinality_overflow is absent from /metrics")
	}
	if v, ok := goDelta("go_internal_inconsistency"); ok {
		res.Measures[itemInternalInconsi] = v
		if v != 0 {
			block(codeAgentImpossible, itemInternalInconsi, "%d != 0: an outcome no hook sequence can produce", v)
		}
	} else if !legacy {
		miss("go_internal_inconsistency is absent from /metrics")
	}

	// --- The loss record. ---
	// A missing loss record is the caller's to report (an arm that failed
	// already says why).
	if l := rec.Loss; l != nil {
		if l.PipelineResidual != 0 {
			block(codeAgentImpossible, "pipeline_residual", "%d != 0", l.PipelineResidual)
		}
		if l.DecodeErrorsDelta != 0 {
			block(codeAgentImpossible, "decode_errors", "%d != 0", l.DecodeErrorsDelta)
		}
		if l.RingReadErrorsDelta != 0 {
			block(codeAgentImpossible, "ring_read_errors", "%d != 0", l.RingReadErrorsDelta)
		}
		if l.HookGap > 0 {
			block(codeAgentHarmUnlisted, "hook_gap", "%d > 0: connects the hook missed with no counter to say why", l.HookGap)
		}
		// An old schema cannot split insert failures, so any failure blocks.
		if legacy && l.MetadataInsertFailDelta != 0 {
			block(codeAgentHarmUnlisted, "metadata_insert_fail", "%d != 0: the old schema cannot tell a capacity failure from another", l.MetadataInsertFailDelta)
		}
	}

	// --- Ground truth. ---
	groundTruthFindings(kind, rec, legacy, &res, miss)
	res.GeneratorConnects = rec.generatorConnects(kind)

	if len(missing) > 0 {
		res.Missing = missing
		res.Findings = append(res.Findings, agentFinding{codeAgentInputsMissing, "inputs", strings.Join(missing, "; ")})
	}
	sort.SliceStable(res.Counted, func(i, j int) bool { return res.Counted[i].Item < res.Counted[j].Item })
	sort.SliceStable(res.Reported, func(i, j int) bool { return res.Reported[i].Item < res.Reported[j].Item })
	return res
}

// groundTruthFindings applies the ground-truth result that fits the kind: a
// loss run's stream join, or a CPU arm's window check. A mismatch blocks in
// every kind; a missing result is missing inputs. An old schema carries none,
// and says so through its missing accounting terms. A passing result still has
// to cover its lost events with the bracket's counted losses, which the mapper
// decides here from the recorded counts (gtCompleteness); a recorded pass is
// never trusted for it.
func groundTruthFindings(kind string, rec agentRecord, legacy bool, res *agentGateResult, miss func(string, ...any)) {
	if kind == kindLossRun {
		g := rec.GT
		switch {
		case g == nil:
			if !legacy {
				miss("ground_truth was not recorded for the loss run")
			}
		case g.Diagnostic:
			miss("ground_truth is a diagnostic result (it tolerates absent loss counters), never a claim input")
		default:
			switch g.Status {
			case gtPass:
				if why := passContradiction(g); why != "" {
					res.Findings = append(res.Findings, agentFinding{codeAgentImpossible, "ground_truth_status", why})
					return
				}
				completenessFinding(kind, g.counts(), res, miss)
			case gtFail:
				res.Findings = append(res.Findings, agentFinding{codeGroundTruthMismatch, "ground_truth",
					fmt.Sprintf("failed: %s (misattributed %d, misclassified %d, one-to-one %d)",
						strings.Join(g.Failures, ", "), g.Misattributed, g.Misclassified, g.OneToOneViolations)})
			default:
				miss("ground_truth is %s: %s", g.Status, strings.Join(g.InputsMissing, ","))
			}
		}
		return
	}
	g := rec.GTCPU
	switch {
	case g == nil:
		if !legacy {
			miss("ground_truth_cpu was not recorded for the arm")
		}
	case g.Status == gtPass:
		if g.Check == nil {
			miss("ground_truth_cpu passed with no check recorded")
			break
		}
		completenessFinding(kind, g.Check.counts(), res, miss)
	case g.Status == gtFail:
		failures := "failed"
		if g.Check != nil && len(g.Check.Failures) > 0 {
			failures = strings.Join(g.Check.Failures, ", ")
		}
		res.Findings = append(res.Findings, agentFinding{codeGroundTruthMismatch, "ground_truth_cpu", failures})
	default:
		why := strings.Join(g.InputsMissing, ",")
		if g.Status == gtNotApplicable {
			why = "the on arm's record says not_applicable"
		}
		miss("ground_truth_cpu is %s: %s", g.Status, why)
	}
}

// passContradiction says why a loss run's recorded pass cannot be true of its
// recorded counts, or returns "". The bench never records such a result, so one
// that appears was edited or comes from a build that disagrees with this one.
// It is agent_impossible: the record states what the checks cannot have
// produced, whichever side is wrong.
func passContradiction(g *groundTruthResult) string {
	var why []string
	add := func(cond bool, format string, args ...any) {
		if cond {
			why = append(why, fmt.Sprintf(format, args...))
		}
	}
	add(g.Misattributed > 0, "misattributed %d", g.Misattributed)
	add(g.Misclassified > 0, "misclassified %d", g.Misclassified)
	add(g.OneToOneViolations > 0, "one-to-one %d", g.OneToOneViolations)
	add(g.NeitherEvent < 0, "connects with neither event %d", g.NeitherEvent)
	add(g.EstablishedAfterDialError > 0, "established after dial error %d", g.EstablishedAfterDialError)
	add(g.DialSuccesses <= g.ConnectCalls && g.SetupErrors+g.PostConnectFailures > g.ConnectCalls-g.DialSuccesses,
		"failure outcomes %d exceed the failed connects %d", g.SetupErrors+g.PostConnectFailures, g.ConnectCalls-g.DialSuccesses)
	if len(why) == 0 {
		return ""
	}
	return "the recorded status is pass, but " + strings.Join(why, ", ")
}

// completenessFinding checks that the lost events of a passing ground-truth
// result are covered by the bracket's counted losses. A term the bracket lacks
// is a missing input. A census whose sum identities failed has no readable
// terms and already blocks as agent_impossible, so it is not also missing.
func completenessFinding(kind string, c gtCounts, res *agentGateResult, miss func(string, ...any)) {
	if slices.ContainsFunc(res.Findings, func(f agentFinding) bool { return f.Item == "sum_checks" }) {
		return
	}
	if c.S > c.C {
		miss("%s: successes %d exceed connect calls %d", gtMissCountsInconsist, c.S, c.C)
		return
	}
	terms, absent := gtTermsFor(kind, res.Measures)
	if len(absent) > 0 {
		for _, name := range absent {
			miss("completeness_term_missing:%s", name)
		}
		return
	}
	if pass, detail := gtCompleteness(kind, c, terms); !pass {
		res.Findings = append(res.Findings, agentFinding{codeGroundTruthMismatch, "ground_truth_completeness", strings.Join(detail, "; ")})
	}
}

// gtCounts are the generator and ground-truth figures the completeness check
// reads. C is the generator's connect calls and S its successful dials.
type gtCounts struct {
	C, S int64
	// Stream is a stream join's counts, Edges a CPU arm's window sums. The
	// checks that apply are the ones whose counts are present.
	Stream *gtStreamCounts
	Edges  *gtEdgeCounts
}

// gtStreamCounts are a stream join's lost-event counts: W started events with
// no outcome, V outcomes with no started event, Z connects with no event, ME
// (M_E) the dials with an established outcome, and the setup_error and
// post-connect failure outcomes that account for failed connects.
type gtStreamCounts struct {
	W, V, Z, ME, SetupErrors, PostConnectFailures int64
}

// gtEdgeCounts are the sums of the generator's edges over a CPU arm's windows.
type gtEdgeCounts struct {
	Attempts, Established, Failed int64
}

// counts is the completeness input of a loss run's stream join.
func (g *groundTruthResult) counts() gtCounts {
	return gtCounts{
		C: int64(g.ConnectCalls), S: int64(g.DialSuccesses),
		Stream: &gtStreamCounts{
			W: int64(g.StartedUnlinked), V: int64(g.OutcomesUnlinked), Z: g.NeitherEvent, ME: int64(g.EstablishedMatchedDial),
			SetupErrors: int64(g.SetupErrors), PostConnectFailures: int64(g.PostConnectFailures),
		},
	}
}

// counts is the completeness input of a CPU arm's window check.
func (c *cpuBlockGroundTruth) counts() gtCounts {
	return gtCounts{
		C: int64(c.ConnectCalls), S: int64(c.Successes),
		Edges: &gtEdgeCounts{Attempts: int64(c.GeneratorAttempts), Established: int64(c.GeneratorEstablished), Failed: int64(c.GeneratorFailed)},
	}
}

// gtTerms are the counted-loss deltas over a bracket that can cover lost
// events: started_reserve_failed, outcome_dropped, go_queue_overflow,
// stale_outcome_lost, insert_fail_e2big and dead_unclaimed. The census's change
// in unclaimed entries and the decode and ring-read errors are not terms: they
// cannot move on a clean bracket, and crediting them would hide a harm.
type gtTerms struct {
	StartedReserveFailed int64 `json:"started_reserve_failed"`
	OutcomeDropped       int64 `json:"outcome_dropped"`
	QueueOverflow        int64 `json:"go_queue_overflow"`
	StaleOutcomeLost     int64 `json:"stale_outcome_lost"`
	InsertFailE2big      int64 `json:"insert_fail_e2big"`
	DeadUnclaimed        int64 `json:"dead_unclaimed"`
}

// gtTermsFor reads the terms a kind's budgets need from a result's measures.
// The names of the ones missing are returned, and those count 0.
func gtTermsFor(kind string, m map[string]int64) (t gtTerms, absent []string) {
	read := func(name string) int64 {
		v, ok := m[name]
		if !ok {
			absent = append(absent, name)
		}
		return v
	}
	t.StartedReserveFailed = read(statStartedReserveFail)
	t.OutcomeDropped = read(statOutcomeDropped)
	t.QueueOverflow = read(itemQueueOverflow)
	if !strictKind(kind) {
		t.StaleOutcomeLost = read(statStaleOutcomeLost)
		t.InsertFailE2big = read(statInsertFailE2big)
		t.DeadUnclaimed = read(itemDeadUnclaimed)
	}
	return t, absent
}

// gtCompleteness decides whether the generator's lost events are covered by the
// bracket's counted losses. The budgets are B_s for lost started events, B_o for
// lost outcomes and J for the two together:
//
//	fixed_block, loss_run           B_s = srf + gqo   B_o = od + gqo
//	closed_block, excluded_block    B_s = srf + gqo   B_o = od + sol + e2big + gqo + du
//
// J is B_s + B_o with go_queue_overflow counted once, so a queue overflow that
// lost one event cannot excuse both a started event and an outcome. A stream's
// checks are W+Z <= B_o, V+Z <= B_s, (W+Z)+(V+Z) <= J, S-M_E <= B_o and the
// failed connects that no setup_error or post-connect failure outcome accounts
// for <= B_o. A CPU arm's, with X = C-S and the generator's edge sums A, E and
// F, are C-A <= B_s, (S-E)+(X-F) <= B_o and their sum <= J. detail names each
// check that failed.
func gtCompleteness(kind string, c gtCounts, t gtTerms) (pass bool, detail []string) {
	bs := t.StartedReserveFailed + t.QueueOverflow
	bo := t.OutcomeDropped + t.QueueOverflow
	if !strictKind(kind) {
		bo += t.StaleOutcomeLost + t.InsertFailE2big + t.DeadUnclaimed
	}
	j := bs + bo - t.QueueOverflow
	over := func(name string, lost, budget int64) {
		if lost > budget {
			detail = append(detail, fmt.Sprintf("%s %d exceeds the counted losses %d", name, lost, budget))
		}
	}
	if s := c.Stream; s != nil {
		over("outcomes lost (W+Z)", s.W+s.Z, bo)
		over("started events lost (V+Z)", s.V+s.Z, bs)
		over("events lost, started and outcome ((W+Z)+(V+Z))", s.W+s.V+2*s.Z, j)
		over("dials without an established outcome (S-M_E)", c.S-s.ME, bo)
		over("failed connects with no failure outcome", (c.C-c.S)-(s.SetupErrors+s.PostConnectFailures), bo)
	}
	if e := c.Edges; e != nil {
		dA := c.C - e.Attempts
		dO := (c.S - e.Established) + ((c.C - c.S) - e.Failed)
		over("attempts the agent missed (C-A)", dA, bs)
		over("established and failed edges the agent missed", dO, bo)
		over("edge counts the agent missed, attempts and outcomes", dA+dO, j)
	}
	return len(detail) == 0, detail
}

// statDeltasFor returns the kernel stats' deltas over the bracket. The two
// censuses' validated counters are the source when both are usable (the same
// snapshots H and R read); otherwise /metrics (keys prefixed bpf_). source is
// "census" or "metrics". errText says why no stat could be read, for a new
// schema.
func statDeltasFor(rec agentRecord, acc exactAccounting) (map[string]int64, string, string) {
	if rec.CensusPre != nil && rec.CensusPost != nil && rec.CensusPre.unusableReason() == "" && rec.CensusPost.unusableReason() == "" {
		out := map[string]int64{}
		for name, p := range rec.CensusPre.Counters {
			q, ok := rec.CensusPost.Counters[name]
			if !ok {
				continue
			}
			if q < p {
				return out, "census", fmt.Sprintf("census counter %s went down (%d to %d)", name, p, q)
			}
			out[name] = int64(q - p)
		}
		var absent []string
		for _, r := range statRules {
			if _, ok := out[r.name]; !ok {
				absent = append(absent, r.name)
			}
		}
		if len(absent) > 0 {
			sort.Strings(absent)
			return out, "census", fmt.Sprintf("the census counters lack %s", strings.Join(absent, ", "))
		}
		return out, "census", ""
	}
	out := map[string]int64{}
	if rec.MetricsPre == nil || rec.MetricsPost == nil {
		return out, "metrics", "no /metrics snapshots and no usable census"
	}
	for key, p := range rec.MetricsPre {
		name, ok := strings.CutPrefix(key, metricsStatPrefix)
		if !ok || isNonStatKey(name) {
			continue
		}
		q, ok := rec.MetricsPost[key]
		if !ok || q < p {
			continue
		}
		out[name] = int64(q - p)
	}
	return out, "metrics", ""
}

func isNonStatKey(name string) bool {
	for _, p := range notStatKeyPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// unknownStats lists the stat names the record carries that statRules does not
// know, sorted. The old schema's stats are all known.
func unknownStats(rec agentRecord, source string) []string {
	var src map[string]uint64
	prefix := ""
	if source == "census" {
		src = rec.CensusPost.Counters
	} else {
		src, prefix = rec.MetricsPost, metricsStatPrefix
	}
	var out []string
	for key := range src {
		name, ok := strings.CutPrefix(key, prefix)
		if !ok || (prefix != "" && isNonStatKey(name)) {
			continue
		}
		if _, known := statRuleByName[name]; !known {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// agentLossFor reads the mapper's loss fields from an arm's loss record.
func agentLossFor(l *armLoss) *agentLossFields {
	if l == nil {
		return nil
	}
	return &agentLossFields{
		PipelineResidual: l.PipelineResidual, DecodeErrorsDelta: l.DecodeErrorsDelta,
		RingReadErrorsDelta: l.RingReadErrorsDelta, HookGap: l.HookGap, MetadataInsertFailDelta: l.MetadataInsertFailDelta,
	}
}

// agentRecordForArm is the mapper's input for an on arm.
func agentRecordForArm(g *onArmResult, gt *cpuArmGroundTruth) agentRecord {
	return agentRecord{
		Accounting: g.Accounting, CensusPre: g.CensusPre, CensusPost: g.CensusPost, DeadJoin: g.DeadJoin,
		CensusSettleMS: g.CensusSettleMS, LoadDrained: g.LoadDrained,
		MetricsPre: g.MetricsPre, MetricsPost: g.MetricsPost, Recursion: g.Recursion,
		Loss: agentLossFor(g.Loss), GTCPU: gt,
	}
}

// agentRecordForRepeat is the mapper's input for a loss run repeat.
func agentRecordForRepeat(r runResult) agentRecord {
	return agentRecord{
		Accounting: r.Accounting, CensusPre: r.CensusPre, CensusPost: r.CensusPost, DeadJoin: r.DeadJoin,
		CensusSettleMS: r.CensusSettleMS, LoadDrained: r.LoadDrained,
		MetricsPre: r.MetricsOuterPre, MetricsPost: r.MetricsOuterPost, Recursion: r.recursionResult,
		Loss: &agentLossFields{
			PipelineResidual: r.PipelineResidual, DecodeErrorsDelta: r.DecodeErrorsDelta,
			RingReadErrorsDelta: r.RingReadErrorsDelta, HookGap: r.HookGap, MetadataInsertFailDelta: r.MetadataInsertFailDelta,
		},
		GT: r.GroundTruth,
	}
}
