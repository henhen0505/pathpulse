package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

// What a measure does in one input kind.
const (
	xClean    = "clean"
	xReported = "reported"
	xCounted  = "counted"
)

func xBlock(code string) string { return "block:" + code }

// mapperKinds is every input kind that carries an agent record, with the column
// of the rule table it reads: the fixed-rate claim input and the loss run keep
// the full gate, closed and excluded blocks the saturation rule.
var mapperKinds = []struct {
	kind   string
	strict bool
}{
	{kindFixedBlock, true}, {kindLossRun, true}, {kindClosedBlock, false}, {kindExcludedBlock, false},
}

// checkMapper asserts what the mapper did with one measure.
func checkMapper(t *testing.T, kind string, want, item string, res agentGateResult) {
	t.Helper()
	codes, _ := res.findingsByCode()
	inList := func(l []agentMeasure) bool {
		return slices.ContainsFunc(l, func(m agentMeasure) bool { return m.Item == item })
	}
	switch {
	case want == xClean:
		if len(codes) != 0 {
			t.Errorf("%s: findings %+v, want none", kind, res.Findings)
		}
	case want == xReported, want == xCounted:
		if len(codes) != 0 {
			t.Errorf("%s: findings %+v, want none (%s)", kind, res.Findings, want)
		}
		l := res.Reported
		if want == xCounted {
			l = res.Counted
		}
		if !inList(l) {
			t.Errorf("%s: %s is not in the %s list: counted %+v reported %+v", kind, item, want, res.Counted, res.Reported)
		}
		if other := map[bool][]agentMeasure{true: res.Reported, false: res.Counted}[want == xCounted]; inList(other) {
			t.Errorf("%s: %s is in both lists", kind, item)
		}
	case strings.HasPrefix(want, "block:"):
		code := strings.TrimPrefix(want, "block:")
		if !slices.Equal(codes, []string{code}) {
			t.Errorf("%s: finding codes %v (%+v), want exactly [%s]", kind, codes, res.Findings, code)
		}
	default:
		t.Fatalf("bad expectation %q", want)
	}
}

// mutStat sets one leaf stat's delta over the bracket, with every total and
// compensating counter moved so only that stat is off.
func mutStat(name string, v uint64) func(*agentRecord, string) {
	return func(r *agentRecord, kind string) { *r = recWithStats(kind, map[string]uint64{name: v}) }
}

// TestRuleMapperTable is the claim rule, one row per measure and one column per
// input kind. Fixed is the fixed-rate block (and the loss run, which keeps the
// same gate); closed is the closed-load block (and the excluded block).
func TestRuleMapperTable(t *testing.T) {
	type row struct {
		name   string
		item   string
		mut    func(*agentRecord, string)
		fixed  string
		closed string
	}
	imp, unl := codeAgentImpossible, codeAgentHarmUnlisted
	rows := []row{
		{"clean record", "", func(*agentRecord, string) {}, xClean, xClean},

		// The conservation identity and the hook bookkeeping.
		{"R != 0", itemR, func(r *agentRecord, _ string) {
			post := map[string]uint64{}
			for k, v := range r.CensusPost.Counters {
				post[k] = v
			}
			post[statOutcomeEmitted]-- // one entry created, no outcome, not lost, not alive
			r.CensusPost = cleanCensus(post)
		}, xBlock(codeAgentResidual), xBlock(codeAgentResidual)},
		{"H != 0", itemH, func(r *agentRecord, _ string) {
			post := map[string]uint64{}
			for k, v := range r.CensusPost.Counters {
				post[k] = v
			}
			post[statInsertOK]--
			r.CensusPost = cleanCensus(post)
		}, xBlock(imp), xBlock(imp)},
		{"sum check violated", "sum_checks", func(r *agentRecord, _ string) {
			r.CensusPost.StatSumsError = "metadata_insert_fail = 1, but its parts [insert_fail_e2big insert_fail_lock insert_fail_other] sum to 0"
		}, xBlock(imp), xBlock(imp)},

		// Counters the design says cannot move.
		{"delete_fail", statMetadataDeleteFail, mutStat(statMetadataDeleteFail, 3), xBlock(imp), xBlock(imp)},
		{"delete_contended", statDeleteContended, mutStat(statDeleteContended, 3), xBlock(imp), xBlock(imp)},
		{"entry_recycled_during_read", statEntryRecycled, mutStat(statEntryRecycled, 3), xBlock(imp), xBlock(imp)},
		{"cookie_zero", statCookieZero, mutStat(statCookieZero, 3), xBlock(imp), xBlock(imp)},
		{"insert_lookup_vanished", statInsertLookupVanished, mutStat(statInsertLookupVanished, 1), xBlock(imp), xBlock(imp)},
		{"fexit_stale_same_socket", statFexitStaleSameSocket, mutStat(statFexitStaleSameSocket, 3), xBlock(imp), xBlock(imp)},
		{"go_internal_inconsistency", itemInternalInconsi, func(r *agentRecord, _ string) { r.MetricsPost["go_internal_inconsistency"] = 2 }, xBlock(imp), xBlock(imp)},
		{"pipeline_residual", "pipeline_residual", func(r *agentRecord, _ string) { r.Loss.PipelineResidual = 2 }, xBlock(imp), xBlock(imp)},
		{"decode errors", "decode_errors", func(r *agentRecord, _ string) { r.Loss.DecodeErrorsDelta = 1 }, xBlock(imp), xBlock(imp)},
		{"ring read errors", "ring_read_errors", func(r *agentRecord, _ string) { r.Loss.RingReadErrorsDelta = 1 }, xBlock(imp), xBlock(imp)},

		// A repair connect on the host breaks a pre-registered exclusion.
		{"connect_repair_skipped", statConnectRepairSkipped, mutStat(statConnectRepairSkipped, 1), xBlock(codeHostTCPRepair), xBlock(codeHostTCPRepair)},

		// Harm that is not on the counted list.
		{"fexit_skip_evidence", statFexitSkipEvidence, mutStat(statFexitSkipEvidence, 3), xBlock(unl), xBlock(unl)},
		{"insert_fail lock", statInsertFailLock, mutStat(statInsertFailLock, 3), xBlock(unl), xBlock(unl)},
		{"insert_fail other", statInsertFailOther, mutStat(statInsertFailOther, 3), xBlock(unl), xBlock(unl)},
		{"hook_gap", "hook_gap", func(r *agentRecord, _ string) { r.Loss.HookGap = 2 }, xBlock(unl), xBlock(unl)},
		{"connect_entry misses", "recursion_misses_connect_entry", func(r *agentRecord, _ string) { r.Recursion.MissesConnectEntry = 2 }, xBlock(unl), xBlock(unl)},
		{"connect_exit misses", "recursion_misses_connect_exit", func(r *agentRecord, _ string) { r.Recursion.MissesConnectExit = 2 }, xBlock(unl), xBlock(unl)},

		// Counted harm: zero in a fixed-rate input, published in a closed one.
		{"insert_fail e2big", statInsertFailE2big, mutStat(statInsertFailE2big, 3), xBlock(unl), xCounted},
		{"stale_outcome_lost", statStaleOutcomeLost, mutStat(statStaleOutcomeLost, 3), xBlock(unl), xCounted},
		{"dead_unclaimed", itemDeadUnclaimed, func(r *agentRecord, _ string) { r.DeadJoin.Dead, r.DeadJoin.DeadUnclaimed = 2, 2 }, xBlock(unl), xCounted},
		{"established_inferred", statEstablishedInferred, mutStat(statEstablishedInferred, 3), xReported, xCounted},
		{"started_reserve_failed", itemRingDrops, mutStat(statStartedReserveFail, 3), xReported, xCounted},
		{"retransmit_reserve_failed", itemRingDrops, mutStat(statRetransmitReserveFail, 3), xReported, xCounted},
		{"outcome_dropped", itemRingDrops, mutStat(statOutcomeDropped, 3), xReported, xCounted},

		// Reported in every input.
		{"stale_replaced", statStaleReplaced, mutStat(statStaleReplaced, 3), xReported, xReported},
		{"stale_replaced_same_socket", statStaleReplacedSame, mutStat(statStaleReplacedSame, 3), xReported, xReported},
		{"stale_mismatch_fexit", statStaleMismatchFexit, mutStat(statStaleMismatchFexit, 3), xReported, xReported},
		{"stale_mismatch_state_change", statStaleMismatchState, mutStat(statStaleMismatchState, 3), xReported, xReported},
		{"stale_mismatch_retransmit", statStaleMismatchRetrans, mutStat(statStaleMismatchRetrans, 3), xReported, xReported},
		// A fexit miss with no failed insert or skipped fentry behind it is
		// impossible; TestMetadataMissFexitBound has the bounded cases.
		{"metadata_miss_fexit", statMetadataMissFexit, mutStat(statMetadataMissFexit, 3), xBlock(imp), xBlock(imp)},
		{"metadata_miss_retransmit", statMetadataMissRetrans, mutStat(statMetadataMissRetrans, 3), xReported, xReported},
		{"connect_v4mapped_skipped", statConnectV4Mapped, mutStat(statConnectV4Mapped, 3), xReported, xReported},
		{"retransmit_failed_ignored", statRetransmitFailedIgn, mutStat(statRetransmitFailedIgn, 3), xReported, xReported},
		{"listen_discard", statListenDiscard, mutStat(statListenDiscard, 3), xReported, xReported},
		{"state_change misses", "recursion_misses_state_change", func(r *agentRecord, _ string) { r.Recursion.MissesStateChange = 900 }, xReported, xReported},
		{"state_change_b misses", "recursion_misses_state_change_b", func(r *agentRecord, _ string) { r.Recursion.MissesStateChangeB = 900 }, xReported, xReported},

		// Under the loss tolerance at the fixed rate, blocking a closed input.
		{"retransmit misses", "recursion_misses_retransmit", func(r *agentRecord, _ string) { r.Recursion.MissesRetransmit = 4 }, xReported, xBlock(unl)},
		{"go_queue_overflow", itemQueueOverflow, func(r *agentRecord, _ string) { r.MetricsPost["go_queue_overflow"] = 4 }, xReported, xBlock(unl)},
		{"go_edge_cardinality_overflow", itemEdgeOverflow, func(r *agentRecord, _ string) { r.MetricsPost["go_edge_cardinality_overflow"] = 4 }, xReported, xBlock(unl)},

		// A stat the agent has and the rule does not know.
		{"unknown stat", "future_stat", func(r *agentRecord, kind string) {
			*r = recWithStats(kind, map[string]uint64{"future_stat": 2})
			r.CensusPre.Counters["future_stat"] = 0 // the agent reports it in both censuses
		}, xBlock(imp), xBlock(imp)},
	}
	for _, c := range rows {
		t.Run(c.name, func(t *testing.T) {
			for _, k := range mapperKinds {
				rec := cleanAgentRecord(k.kind)
				c.mut(&rec, k.kind)
				want := c.closed
				if k.strict {
					want = c.fixed
				}
				checkMapper(t, k.kind, want, c.item, agentGateReasons(k.kind, rec))
			}
		})
	}
}

// The host_tcp_repair finding carries the count and says why it blocks.
func TestRepairConnectFindingDetail(t *testing.T) {
	for _, k := range mapperKinds {
		rec := recWithStats(k.kind, map[string]uint64{statConnectRepairSkipped: 2})
		f := findingFor(agentGateReasons(k.kind, rec), codeHostTCPRepair)
		if f == nil {
			t.Fatalf("%s: no host_tcp_repair finding", k.kind)
		}
		if !strings.HasPrefix(f.Detail, "2 TCP_REPAIR connects on the bench host") ||
			!strings.Contains(f.Detail, "untracked by design") {
			t.Errorf("%s: detail %q", k.kind, f.Detail)
		}
	}
}

// Ground truth and inputs-missing rules hold in every kind, with the record
// each kind reads (CPU arms the window check, the loss run the stream join).
func TestRuleMapperGroundTruthAndMissingInputs(t *testing.T) {
	missing := xBlock(codeAgentInputsMissing)
	setGT := func(cpu *cpuArmGroundTruth, loss *groundTruthResult) func(*agentRecord, string) {
		return func(r *agentRecord, kind string) {
			if kind == kindLossRun {
				r.GT = loss
			} else {
				r.GTCPU = cpu
			}
		}
	}
	for _, c := range []struct {
		name string
		mut  func(*agentRecord, string)
		want string
	}{
		{"CPU-arm window check failed", setGT(
			&cpuArmGroundTruth{Status: gtFail, Check: &cpuBlockGroundTruth{Status: gtFail, Failures: []string{"foreign_identity_edges"}}},
			&groundTruthResult{Status: gtFail, Failures: []string{gtFailMisattribution}, gtJoin: gtJoin{Misattributed: 2}}),
			xBlock(codeGroundTruthMismatch)},
		{"misclassification", setGT(nil, &groundTruthResult{Status: gtFail, Failures: []string{gtFailMisclass}, gtJoin: gtJoin{Misclassified: 1}}), ""},
		{"ground truth inputs missing", setGT(
			&cpuArmGroundTruth{Status: gtInputsMissing, InputsMissing: []string{gtMissWindowDropped}},
			&groundTruthResult{Status: gtInputsMissing, InputsMissing: []string{gtMissDrops}}), missing},
		{"ground truth not recorded", setGT(nil, nil), missing},
		{"ground truth is not_applicable on an on arm", setGT(&cpuArmGroundTruth{Status: gtNotApplicable}, &groundTruthResult{Status: gtNotApplicable}), missing},
		{"census unstable", func(r *agentRecord, _ string) {
			r.CensusPost = &censusRecord{Status: censusStatusUnstable, Reason: "counters kept moving"}
		}, missing},
		{"census error", func(r *agentRecord, _ string) {
			r.CensusPost = &censusRecord{Status: censusStatusError, Error: "dial unix: no such file"}
		}, missing},
		{"census not taken", func(r *agentRecord, _ string) {
			r.CensusPre = &censusRecord{Status: censusStatusNotTaken, Reason: "no daemon socket path is known"}
		}, missing},
		{"census absent", func(r *agentRecord, _ string) { r.CensusPre = nil }, missing},
		{"dead join not taken", func(r *agentRecord, _ string) {
			r.DeadJoin = &deadJoinResult{Status: deadJoinNotTaken, Reason: "no socket dump source"}
		}, missing},
		{"dead join unstable", func(r *agentRecord, _ string) {
			r.DeadJoin = &deadJoinResult{Status: deadJoinUnstable, Reason: "cookie 7 is in one dump and not the other"}
		}, missing},
		{"dead join dump error", func(r *agentRecord, _ string) {
			r.DeadJoin = &deadJoinResult{Status: deadJoinDumpError, Reason: "netlink"}
		}, missing},
		{"dead join not recorded", func(r *agentRecord, _ string) { r.DeadJoin = nil }, missing},
		{"dead join truncated", func(r *agentRecord, _ string) { r.DeadJoin.OldTruncated, r.DeadJoin.OldTotal = true, 5000 }, missing},
		{"no go_internal_inconsistency in /metrics", func(r *agentRecord, _ string) {
			delete(r.MetricsPre, "go_internal_inconsistency")
		}, missing},
		{"a stat missing from the census", func(r *agentRecord, _ string) {
			post := map[string]uint64{}
			for k, v := range r.CensusPost.Counters {
				post[k] = v
			}
			delete(post, statCookieZero)
			r.CensusPost = cleanCensus(post)
		}, missing},
		{"a counter that went down", func(r *agentRecord, _ string) {
			pre := map[string]uint64{}
			for k, v := range r.CensusPre.Counters {
				pre[k] = v
			}
			pre[statStartedEmitted] = 5000
			r.CensusPre = cleanCensus(pre)
		}, missing},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, k := range mapperKinds {
				rec := cleanAgentRecord(k.kind)
				c.mut(&rec, k.kind)
				res := agentGateReasons(k.kind, rec)
				if c.want == "" { // a loss-run-only case
					if k.kind != kindLossRun {
						continue
					}
					checkMapper(t, k.kind, xBlock(codeGroundTruthMismatch), "", res)
					continue
				}
				checkMapper(t, k.kind, c.want, "", res)
				if c.want == missing && len(res.Missing) == 0 {
					t.Errorf("%s: no missing reason recorded", k.kind)
				}
			}
		})
	}
}

// A sum identity violation is an impossible counter, not a missing input.
func TestSumCheckViolationIsImpossibleNotMissing(t *testing.T) {
	rec := cleanAgentRecord(kindFixedBlock)
	rec.CensusPost.StatSumsError = "metadata_miss = 2, but its parts sum to 0"
	res := agentGateReasons(kindFixedBlock, rec)
	if len(res.Missing) != 0 {
		t.Errorf("missing %v", res.Missing)
	}
	if codes, _ := res.findingsByCode(); !slices.Equal(codes, []string{codeAgentImpossible}) {
		t.Errorf("codes %v", codes)
	}
}

// An agent-free input must not carry an agent record.
func TestRuleMapperAgentFreeInput(t *testing.T) {
	res := agentGateReasons(kindAgentFree, cleanAgentRecord(kindFixedBlock))
	if codes, _ := res.findingsByCode(); !slices.Equal(codes, []string{codeAgentImpossible}) {
		t.Errorf("codes %v", codes)
	}
}

// The mapper's table is the agent's stat list: a stat added to the agent
// without a row here is "not on the list" at run time, and this fails first.
func TestRuleTableCoversEveryAgentStat(t *testing.T) {
	var have []string
	for _, r := range statRules {
		have = append(have, r.name)
	}
	slices.Sort(have)
	want := slices.Clone(allStatNames)
	slices.Sort(want)
	if !slices.Equal(have, want) {
		t.Errorf("statRules names %v\nagent stat names %v", have, want)
	}
	for _, r := range statRules {
		for _, a := range []action{r.fixed, r.closed} {
			if a == actBlock && r.code == "" {
				t.Errorf("%s blocks with no code", r.name)
			}
		}
	}
}

// The counted harm list is exactly the pre-registered one, and it never blocks
// a closed input however large.
func TestCountedHarmNeverBlocksAClosedInput(t *testing.T) {
	rec := recWithStats(kindClosedBlock, map[string]uint64{
		statStaleOutcomeLost: 7, statEstablishedInferred: 9, statInsertFailE2big: 4,
		statStartedReserveFail: 3, statRetransmitReserveFail: 2, statOutcomeDropped: 5,
	})
	rec.DeadJoin.Dead, rec.DeadJoin.DeadUnclaimed = 6, 6
	for _, kind := range []string{kindClosedBlock, kindExcludedBlock} {
		res := agentGateReasons(kind, rec)
		if res.blocks() {
			t.Fatalf("%s: counted harm blocked: %+v", kind, res.Findings)
		}
		got := map[string]int64{}
		for _, m := range res.Counted {
			got[m.Item] = m.N
		}
		want := map[string]int64{
			statStaleOutcomeLost: 7, statEstablishedInferred: 9, statInsertFailE2big: 4, itemRingDrops: 10, itemDeadUnclaimed: 6,
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s: counted %v, want %v", kind, got, want)
		}
		if c := res.connections(); c == nil || *c != 1000 {
			t.Errorf("%s: connections %v", kind, c)
		}
	}
	// The same harm blocks the fixed-rate claim input, once per item.
	res := agentGateReasons(kindFixedBlock, rec)
	items := map[string]bool{}
	for _, f := range res.Findings {
		items[f.Item] = true
	}
	for _, want := range []string{statStaleOutcomeLost, statInsertFailE2big, itemDeadUnclaimed} {
		if !items[want] {
			t.Errorf("fixed: %s did not block: %+v", want, res.Findings)
		}
	}
	if items[statEstablishedInferred] || items[itemRingDrops] {
		t.Errorf("fixed: reported items blocked: %+v", res.Findings)
	}
}

// --- old-schema reports -----------------------------------------------------

// oldSchemaRecords reads the pinned pre-fix reports' agent records: coo blocks 2
// and 3 (R = 680 and 548) and the loss repeats (R = 1, 0, 0).
func oldSchemaCoo(t *testing.T) map[int]*onArmResult {
	t.Helper()
	var coo struct {
		Blocks []struct {
			Index int `json:"index"`
			Arms  []struct {
				Label string       `json:"label"`
				Agent *onArmResult `json:"agent"`
			} `json:"arms"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal(readFixture(t, "pre_fix_coo.json", sumCooFixture), &coo); err != nil {
		t.Fatal(err)
	}
	out := map[int]*onArmResult{}
	for _, b := range coo.Blocks {
		for _, a := range b.Arms {
			if a.Label == "on" && a.Agent != nil {
				out[b.Index] = a.Agent
			}
		}
	}
	return out
}

// preFixLossReport is the pinned pre-fix loss run with its schema label moved to
// the current rate-sweep version so the loader reads it. The accounting in it is
// still the old one, which is what the tests using it are about.
func preFixLossReport(t *testing.T) []byte {
	t.Helper()
	raw := readFixture(t, "pre_fix_loss.json", sumLossFixture)
	old := []byte(`"schema_version": 2,`)
	if !bytes.Contains(raw, old) {
		t.Fatal("pre_fix_loss.json has no schema_version 2 to move")
	}
	return bytes.Replace(raw, old, []byte(fmt.Sprintf(`"schema_version": %d,`, rateSweepSchemaVersion)), 1)
}

func oldSchemaLoss(t *testing.T) []runResult {
	t.Helper()
	l, err := parseRateSweepBytes("pre_fix_loss.json", preFixLossReport(t))
	if err != nil {
		t.Fatal(err)
	}
	var runs []runResult
	for _, p := range l.Points {
		runs = append(runs, p.Runs...)
	}
	if len(runs) != 3 {
		t.Fatalf("%d runs", len(runs))
	}
	return runs
}

// The report analysis calls legacyAccounting for an old-schema record: R != 0 is
// agent_residual, labelled as an upper bound with the terms the schema lacks;
// R = 0 with a term missing is inputs missing.
func TestOldSchemaRecordsThroughTheMapper(t *testing.T) {
	const label = "upper bound, missing: [started_reserve_failed (ring_reserve_failed total used), stale_outcome_lost, insert_fail_e2big, U]"
	coo := oldSchemaCoo(t)
	for _, c := range []struct {
		block int
		r     int64
	}{{2, 680}, {3, 548}} {
		g := coo[c.block]
		if !agentRecordForArm(g, nil).legacy() {
			t.Fatalf("block %d is not recognized as an old schema", c.block)
		}
		for _, k := range mapperKinds {
			res := agentGateReasons(k.kind, agentRecordForArm(g, nil))
			var found *agentFinding
			for i, f := range res.Findings {
				if f.Code == codeAgentResidual {
					found = &res.Findings[i]
				}
			}
			if found == nil {
				t.Fatalf("block %d %s: no agent_residual in %+v", c.block, k.kind, res.Findings)
			}
			if want := fmt.Sprintf("R=%d, %s", c.r, label); found.Detail != want {
				t.Errorf("block %d %s: detail %q, want %q", c.block, k.kind, found.Detail, want)
			}
			// R != 0 is the finding; the missing terms are not reported twice.
			if slices.ContainsFunc(res.Findings, func(f agentFinding) bool { return f.Code == codeAgentInputsMissing }) {
				t.Errorf("block %d %s: a residual was also reported as inputs missing: %+v", c.block, k.kind, res.Findings)
			}
		}
	}

	runs := oldSchemaLoss(t)
	res := agentGateReasons(kindLossRun, agentRecordForRepeat(runs[0]))
	if f := findingFor(res, codeAgentResidual); f == nil || f.Detail != "R=1, "+label {
		t.Errorf("loss repeat 0: %+v", res.Findings)
	}
	for i := 1; i <= 2; i++ {
		res := agentGateReasons(kindLossRun, agentRecordForRepeat(runs[i]))
		f := findingFor(res, codeAgentInputsMissing)
		if f == nil || !strings.Contains(f.Detail, "R = 0 but old-schema terms are missing") {
			t.Errorf("loss repeat %d: %+v", i, res.Findings)
		}
		if findingFor(res, codeAgentResidual) != nil {
			t.Errorf("loss repeat %d: R is 0", i)
		}
	}

	// An old-schema record with no /metrics at all has nothing to compute R from.
	res = agentGateReasons(kindFixedBlock, agentRecord{Loss: &agentLossFields{}})
	if findingFor(res, codeAgentInputsMissing) == nil {
		t.Errorf("no metrics: %+v", res.Findings)
	}
}

func findingFor(res agentGateResult, code string) *agentFinding {
	for i := range res.Findings {
		if res.Findings[i].Code == code {
			return &res.Findings[i]
		}
	}
	return nil
}

// --- the negative control, end to end ----------------------------------------

// TestNegativeControlPreFixReportsFailTheVerdict runs the pinned pre-fix reports
// through overhead-report. The pre-fix coo agent records are put on the on arms
// of blocks 2 and 3 of a clean fixed on-off report (their daemon build and
// configuration are replaced by the fixture's, which the pre-fix build lacks a
// revision for), and the pre-fix loss run is the loss input. The verdict must
// fail with agent_residual: R = 680 and 548 on the blocks and 1 on the loss
// repeat.
func TestNegativeControlPreFixReportsFailTheVerdict(t *testing.T) {
	coo := oldSchemaCoo(t)
	on, aa := ohrFixedPair(t, func(r *overheadReport) {
		for _, idx := range []int{2, 3} {
			a := ohrArmByLabel(r, idx, "on")
			clean := a.Agent
			pre := *coo[idx]
			pre.Build, pre.Config = clean.Build, clean.Config
			a.Agent = &pre
			a.GroundTruthCPU = nil // the old schema has none
		}
	}, nil)
	loss := lossRunFromFixture(t)
	v, err := ohrBuildLoss(t, on, aa, nil, nil, nil, loss, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	if v.Publishable {
		t.Fatal("the pre-fix reports gave a publishable verdict")
	}

	// The CPU blocks.
	want := map[int]string{2: "R=680", 3: "R=548"}
	for idx, r := range want {
		var found bool
		for _, f := range v.BlockFailures {
			if f.Block == idx && f.Code == codeAgentResidual && f.Cause == causeAgent {
				found = true
			}
		}
		if !found {
			t.Errorf("block %d: no %s block failure in %+v", idx, codeAgentResidual, v.BlockFailures)
		}
		reg := regateInput(on, roleFixedOnOff).Input.Rep.Blocks[idx]
		if reg.Status != blockInvalid {
			t.Errorf("block %d status %q", idx, reg.Status)
		}
		var detail string
		for _, ir := range reg.InvalidReasons {
			if ir.Code == codeAgentResidual {
				detail = ir.Detail
			}
		}
		if !strings.Contains(detail, r+", upper bound, missing: [") {
			t.Errorf("block %d residual detail %q lacks %q and the upper-bound label", idx, detail, r)
		}
		if !hasReason(v.Unpublishable, agentFailure(on.Path, idx, "on", codeAgentResidual, causeAgent)) {
			t.Errorf("block %d: the verdict lacks the agent_residual failure: %v", idx, v.Unpublishable)
		}
	}

	// The loss run: repeat 0 has R = 1; repeats 1 and 2 are R = 0 with terms
	// missing.
	var residual, missing string
	for _, r := range v.Loss.Unpublishable {
		switch code, _ := parseReasonCode(r); code {
		case codeAgentResidual:
			residual = r
		case codeAgentInputsMissing:
			missing = r
		}
	}
	if !strings.Contains(residual, "repeat 0: R: R=1, upper bound, missing:") {
		t.Errorf("loss section residual reason %q", residual)
	}
	if !strings.Contains(missing, "repeat 1") || !strings.Contains(missing, "repeat 2") {
		t.Errorf("loss section missing-inputs reason %q", missing)
	}
	if v.Loss.Publishable {
		t.Error("the pre-fix loss run is publishable")
	}
	if got := v.Loss.Repeats[0].AgentGateCodes; !slices.Contains(got, codeAgentResidual) {
		t.Errorf("repeat 0 agent gate codes %v", got)
	}
}

// lossRunFromFixture loads the pinned pre-fix loss report as a loss run. Its
// provenance is replaced by the clean fixtures' so the identity checks pass;
// everything the agent rules read is the fixture's own.
func lossRunFromFixture(t *testing.T) *lossRunInput {
	t.Helper()
	path := ohrLossFile(t, rateSweepReport{}, nil)
	if err := os.WriteFile(path, preFixLossReport(t), 0o644); err != nil {
		t.Fatal(err)
	}
	l, err := loadLossRunInput(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Rep.Provenance = ohrLossReport().Provenance
	return &l
}

// The mapper's findings reach the collector's no_unexplained flag: the items the
// older conditions do not name are blockers, named code:item, and a census that
// was not taken blocks.
func TestClaimBlockersIncludeTheAgentRules(t *testing.T) {
	clean := agentGateReasons(kindLossRun, cleanAgentRecord(kindLossRun))
	in := cleanClaim()
	in.Agent = &clean
	if b := claimBlockers(in); len(b) != 0 {
		t.Fatalf("clean: %v", b)
	}
	for _, c := range []struct {
		name string
		rec  func() agentRecord
		want []string
	}{
		{"R", func() agentRecord {
			r := cleanAgentRecord(kindLossRun)
			post := map[string]uint64{}
			for k, v := range r.CensusPost.Counters {
				post[k] = v
			}
			post[statOutcomeEmitted]--
			r.CensusPost = cleanCensus(post)
			return r
		}, []string{"agent_residual:R"}},
		{"stale_outcome_lost", func() agentRecord { return recWithStats(kindLossRun, map[string]uint64{statStaleOutcomeLost: 1}) }, []string{"agent_harm_unlisted:stale_outcome_lost"}},
		{"ground truth", func() agentRecord {
			r := cleanAgentRecord(kindLossRun)
			r.GT = &groundTruthResult{Status: gtFail, Failures: []string{gtFailMisattribution}}
			return r
		}, []string{"ground_truth_mismatch:ground_truth"}},
		{"census not taken (no --daemon-socket)", func() agentRecord {
			r := cleanAgentRecord(kindLossRun)
			r.CensusPre, r.CensusPost, r.Accounting = &censusRecord{Status: censusStatusNotTaken}, &censusRecord{Status: censusStatusNotTaken}, nil
			return r
		}, []string{"agent_inputs_missing:inputs"}},
		// Named by an older condition, so not listed twice.
		{"pipeline residual", func() agentRecord {
			r := cleanAgentRecord(kindLossRun)
			r.Loss.PipelineResidual = 3
			return r
		}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := agentGateReasons(kindLossRun, c.rec())
			in := cleanClaim()
			in.Agent = &g
			if got := claimBlockers(in); !slices.Equal(got, c.want) && !(len(got) == 0 && len(c.want) == 0) {
				t.Errorf("blockers %v, want %v", got, c.want)
			}
		})
	}
}
