package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// streamCounts is a stream join of c connects that all succeeded, with w started
// events lacking an outcome, v outcomes lacking a started event and z connects
// with neither; every other dial has an established outcome.
func streamCounts(c, w, v, z int64) gtCounts {
	return gtCounts{C: c, S: c, Stream: &gtStreamCounts{W: w, V: v, Z: z, ME: c - w - z}}
}

func TestCompletenessJointBudget(t *testing.T) {
	loss := func(srf, od, gqo int64) gtTerms {
		return gtTerms{StartedReserveFailed: srf, OutcomeDropped: od, QueueOverflow: gqo}
	}
	cases := []struct {
		name  string
		c     gtCounts
		terms gtTerms
		pass  bool
	}{
		// One queue overflow can account for one lost event, not one of each.
		{"queue overflow cannot cover a lost started event and a lost outcome", streamCounts(100, 1, 1, 0), loss(0, 0, 1), false},
		{"queue overflow covers one lost outcome", streamCounts(100, 1, 0, 0), loss(0, 0, 1), true},
		{"outcome_dropped covers a lost outcome", streamCounts(100, 1, 0, 0), loss(0, 1, 0), true},
		{"a lost outcome with no counted loss fails", streamCounts(100, 1, 0, 0), loss(0, 0, 0), false},
		{"started_reserve_failed covers a lost started event", streamCounts(100, 0, 1, 0), loss(1, 0, 0), true},
		{"one started and one outcome each have a term", streamCounts(100, 1, 1, 0), loss(1, 1, 0), true},
		{"a connect with neither event needs both budgets", streamCounts(100, 0, 0, 1), loss(1, 0, 0), false},
		{"a connect with neither event covered by both", streamCounts(100, 0, 0, 1), loss(1, 1, 0), true},
	}
	for _, tc := range cases {
		for _, kind := range []string{kindLossRun, kindFixedBlock} {
			if pass, detail := gtCompleteness(kind, tc.c, tc.terms); pass != tc.pass {
				t.Errorf("%s (%s): pass %v detail %v, want %v", tc.name, kind, pass, detail, tc.pass)
			}
		}
	}

	// The failed connects no failure outcome accounts for are lost outcomes too.
	c := gtCounts{C: 102, S: 100, Stream: &gtStreamCounts{ME: 100, SetupErrors: 1}}
	if pass, _ := gtCompleteness(kindLossRun, c, gtTerms{}); pass {
		t.Error("a failed connect with no failure outcome passed with no counted loss")
	}
	if pass, detail := gtCompleteness(kindLossRun, c, loss(0, 1, 0)); !pass {
		t.Errorf("a failed connect covered by outcome_dropped: %v", detail)
	}
	// Dials without an established outcome (S - M_E) are lost outcomes.
	c = gtCounts{C: 100, S: 100, Stream: &gtStreamCounts{ME: 98}}
	if pass, _ := gtCompleteness(kindLossRun, c, loss(0, 1, 0)); pass {
		t.Error("two dials without an established outcome passed against one counted loss")
	}
}

// U, the census's change in unclaimed entries, is never a counted loss: a
// bracket whose lost outcome is explained only by U fails the check in every
// kind, strict or closed.
func TestCompletenessNeverCreditsUnclaimed(t *testing.T) {
	for _, k := range mapperKinds {
		rec := cleanAgentRecord(k.kind)
		post := statsWith(1000, nil)
		post[statOutcomeEmitted] = 999 // one outcome is held back in an unclaimed entry
		rec.CensusPost = cleanCensus(post)
		rec.CensusPost.Unclaimed = 1
		a := censusAccounting(rec.CensusPre, rec.CensusPost)
		rec.Accounting = &a
		if a.R == nil || *a.R != 0 {
			t.Fatalf("%s: the fixture must have R = 0, got %v", k.kind, a.R)
		}
		if k.kind == kindLossRun {
			rec.GT = &groundTruthResult{Status: gtPass, ConnectCalls: 1000, DialSuccesses: 1000, gtJoin: gtJoin{StartedUnlinked: 1, EstablishedMatchedDial: 999}}
		} else {
			rec.GTCPU.Check.ConnectCalls, rec.GTCPU.Check.Successes = 1000, 1000
			rec.GTCPU.Check.GeneratorAttempts, rec.GTCPU.Check.GeneratorEstablished = 1000, 999
		}
		res := agentGateReasons(k.kind, rec)
		f := findingFor(res, codeGroundTruthMismatch)
		if f == nil || f.Item != "ground_truth_completeness" {
			t.Errorf("%s: findings %+v, want a completeness finding", k.kind, res.Findings)
		}
	}
	// The terms the check reads leave out the decode and ring-read errors, the
	// edge overflow and U, which cannot move on a clean bracket.
	m := map[string]int64{
		statStartedReserveFail: 0, statOutcomeDropped: 0, itemQueueOverflow: 0, statStaleOutcomeLost: 0, statInsertFailE2big: 0, itemDeadUnclaimed: 0,
		"go_decode_errors": 5, "go_ring_read_errors": 3, "go_edge_cardinality_overflow": 2, termU: 4,
	}
	for _, k := range mapperKinds {
		terms, absent := gtTermsFor(k.kind, m)
		if len(absent) != 0 || terms != (gtTerms{}) {
			t.Errorf("%s: terms %+v absent %v", k.kind, terms, absent)
		}
		if pass, _ := gtCompleteness(k.kind, streamCounts(100, 1, 0, 0), terms); pass {
			t.Errorf("%s: a lost outcome passed", k.kind)
		}
	}
}

// A closed input's outcome budget holds the counted harm of its loss paths; a
// fixed-rate input's does not.
func TestCompletenessClosedBudgets(t *testing.T) {
	counts := streamCounts(100, 3, 0, 0)
	terms := gtTerms{StaleOutcomeLost: 1, InsertFailE2big: 1, DeadUnclaimed: 1}
	for _, kind := range []string{kindClosedBlock, kindExcludedBlock} {
		if pass, detail := gtCompleteness(kind, counts, terms); !pass {
			t.Errorf("%s: three lost outcomes within sol + e2big + du: %v", kind, detail)
		}
	}
	for _, kind := range []string{kindLossRun, kindFixedBlock} {
		if pass, _ := gtCompleteness(kind, counts, terms); pass {
			t.Errorf("%s: closed-load loss terms covered a strict kind", kind)
		}
	}
	// Strict kinds do not read the closed terms, so a bracket lacking them is not
	// missing anything.
	m := map[string]int64{statStartedReserveFail: 0, statOutcomeDropped: 0, itemQueueOverflow: 0}
	if _, absent := gtTermsFor(kindLossRun, m); len(absent) != 0 {
		t.Errorf("strict kind wants %v", absent)
	}
	if _, absent := gtTermsFor(kindClosedBlock, m); !slices.Equal(absent, []string{statStaleOutcomeLost, statInsertFailE2big, itemDeadUnclaimed}) {
		t.Errorf("closed kind absent terms %v", absent)
	}
}

func TestCompletenessCPUArm(t *testing.T) {
	arm := func(c, s, a, e, f int64) gtCounts {
		return gtCounts{C: c, S: s, Edges: &gtEdgeCounts{Attempts: a, Established: e, Failed: f}}
	}
	// A redial: 1001 connect calls for 1000 dials, one failed edge.
	if pass, detail := gtCompleteness(kindFixedBlock, arm(1001, 1000, 1001, 1000, 1), gtTerms{}); !pass {
		t.Errorf("redial arm: %v", detail)
	}
	// One attempt short, covered by started_reserve_failed.
	if pass, detail := gtCompleteness(kindFixedBlock, arm(1000, 1000, 999, 1000, 0), gtTerms{StartedReserveFailed: 1}); !pass {
		t.Errorf("srf 1 and one attempt short: %v", detail)
	}
	if pass, _ := gtCompleteness(kindFixedBlock, arm(1000, 1000, 999, 1000, 0), gtTerms{}); pass {
		t.Error("one attempt short with no counted loss passed")
	}
	// A queue overflow covers an attempt or an outcome, not both.
	if pass, _ := gtCompleteness(kindFixedBlock, arm(1000, 1000, 999, 999, 0), gtTerms{QueueOverflow: 1}); pass {
		t.Error("one queue overflow covered a missing attempt and a missing outcome")
	}
	if pass, detail := gtCompleteness(kindFixedBlock, arm(1000, 1000, 1000, 999, 0), gtTerms{QueueOverflow: 1}); !pass {
		t.Errorf("one queue overflow, one missing outcome: %v", detail)
	}
	// A failed connect whose edge is missing is an outcome the agent lost.
	if pass, _ := gtCompleteness(kindFixedBlock, arm(1001, 1000, 1001, 1000, 0), gtTerms{}); pass {
		t.Error("a failed connect with no failed edge passed with no counted loss")
	}
}

// A CPU arm's overcounts fail it in every kind, and an overflowed window is
// inputs missing, through the mapper.
func TestCPUArmChecksThroughTheMapper(t *testing.T) {
	over := checkCPUBlock(cpuInput([]gtEdge{genEdge(601, 600, 0)}))
	if over.Status != gtFail || !slices.Contains(over.Failures, gtFailAttemptsOvercount) {
		t.Fatalf("check = %+v", over)
	}
	for _, k := range mapperKinds {
		if k.kind == kindLossRun {
			continue
		}
		rec := cleanAgentRecord(k.kind)
		rec.GTCPU = &cpuArmGroundTruth{Status: over.Status, InputsMissing: []string{}, Check: &over}
		checkMapper(t, k.kind, xBlock(codeGroundTruthMismatch), "", agentGateReasons(k.kind, rec))

		rec = cleanAgentRecord(k.kind)
		rec.GTCPU = &cpuArmGroundTruth{Status: gtInputsMissing, InputsMissing: []string{gtMissEdgeOverflow}}
		res := agentGateReasons(k.kind, rec)
		checkMapper(t, k.kind, xBlock(codeAgentInputsMissing), "", res)
		if !strings.Contains(strings.Join(res.Missing, ";"), gtMissEdgeOverflow) {
			t.Errorf("%s: missing %v", k.kind, res.Missing)
		}
	}
}

// The mapper recomputes completeness from the recorded counts: a passing
// result whose counts fail the check is a ground_truth_mismatch, and the same
// counts covered by a counted loss pass.
func TestMapperRecomputesCompleteness(t *testing.T) {
	for _, k := range mapperKinds {
		rec := cleanAgentRecord(k.kind)
		if k.kind == kindLossRun {
			rec.GT = &groundTruthResult{Status: gtPass, ConnectCalls: 100, DialSuccesses: 100, gtJoin: gtJoin{StartedUnlinked: 3, EstablishedMatchedDial: 97}}
		} else {
			rec.GTCPU.Check.ConnectCalls, rec.GTCPU.Check.Successes = 100, 100
			rec.GTCPU.Check.GeneratorAttempts, rec.GTCPU.Check.GeneratorEstablished = 100, 97
		}
		res := agentGateReasons(k.kind, rec)
		f := findingFor(res, codeGroundTruthMismatch)
		if f == nil || f.Item != "ground_truth_completeness" {
			t.Errorf("%s: findings %+v", k.kind, res.Findings)
		}
		covered := recWithStats(k.kind, map[string]uint64{statOutcomeDropped: 3})
		covered.GT, covered.GTCPU = rec.GT, rec.GTCPU
		if res := agentGateReasons(k.kind, covered); findingFor(res, codeGroundTruthMismatch) != nil {
			t.Errorf("%s: counted losses did not cover the shortfall: %+v", k.kind, res.Findings)
		}
	}
}

// A term a kind's budget needs that the bracket lacks is a missing input.
func TestCompletenessTermMissingIsInputsMissing(t *testing.T) {
	for _, kind := range []string{kindLossRun, kindClosedBlock} {
		var missing []string
		res := agentGateResult{Measures: map[string]int64{statOutcomeDropped: 0}}
		completenessFinding(kind, streamCounts(10, 0, 0, 0), &res, func(f string, a ...any) { missing = append(missing, fmt.Sprintf(f, a...)) })
		if !slices.Contains(missing, "completeness_term_missing:"+statStartedReserveFail) || len(res.Findings) != 0 {
			t.Errorf("%s: missing %v findings %+v", kind, missing, res.Findings)
		}
	}
}

// A recorded pass is not trusted over the recorded counts: a pass with a
// misattribution, misclassification, one-to-one violation, negative Z,
// established-after-dial-error or more failure outcomes than failed connects
// is not a result the checks can have produced.
func TestMapperDistrustsRecordedPass(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(g *groundTruthResult)
	}{
		{"misattributed", func(g *groundTruthResult) { g.Misattributed = 1 }},
		{"misclassified", func(g *groundTruthResult) { g.Misclassified = 1 }},
		{"one-to-one", func(g *groundTruthResult) { g.OneToOneViolations = 1 }},
		{"negative Z", func(g *groundTruthResult) { g.NeitherEvent = -1 }},
		{"established after dial error", func(g *groundTruthResult) { g.EstablishedAfterDialError = 1 }},
		{"failure outcomes over failed connects", func(g *groundTruthResult) { g.SetupErrors, g.PostConnectFailures = 3, 3 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := cleanAgentRecord(kindLossRun)
			rec.GT = &groundTruthResult{Status: gtPass, ConnectCalls: 100, DialSuccesses: 95, gtJoin: gtJoin{EstablishedMatchedDial: 95, SetupErrors: 3, PostConnectFailures: 2}}
			c.edit(rec.GT)
			res := agentGateReasons(kindLossRun, rec)
			f := findingFor(res, codeAgentImpossible)
			if f == nil || f.Item != "ground_truth_status" || !strings.Contains(f.Detail, "recorded status is pass") {
				t.Fatalf("findings %+v", res.Findings)
			}
			if len(res.Findings) != 1 {
				t.Fatalf("findings %+v: the contradiction should stand alone", res.Findings)
			}
		})
	}
	// The same record without the edit is clean: the failure outcomes equal the
	// failed connects.
	rec := cleanAgentRecord(kindLossRun)
	rec.GT = &groundTruthResult{Status: gtPass, ConnectCalls: 100, DialSuccesses: 95, gtJoin: gtJoin{EstablishedMatchedDial: 95, SetupErrors: 3, PostConnectFailures: 2}}
	if res := agentGateReasons(kindLossRun, rec); len(res.Findings) != 0 {
		t.Fatalf("findings %+v", res.Findings)
	}
}

// More successes than connect calls cannot be read as a shortfall: the mapper
// treats it as a missing input, for a stream result and a CPU arm alike.
func TestMapperSuccessesAboveConnectCallsIsInputsMissing(t *testing.T) {
	for _, k := range mapperKinds {
		rec := cleanAgentRecord(k.kind)
		if k.kind == kindLossRun {
			rec.GT = &groundTruthResult{Status: gtPass, ConnectCalls: 1000, DialSuccesses: 1005, gtJoin: gtJoin{EstablishedMatchedDial: 1005}}
		} else {
			rec.GTCPU.Check.ConnectCalls, rec.GTCPU.Check.Successes = 1000, 1005
			rec.GTCPU.Check.GeneratorAttempts, rec.GTCPU.Check.GeneratorEstablished = 1000, 1000
		}
		res := agentGateReasons(k.kind, rec)
		checkMapper(t, k.kind, xBlock(codeAgentInputsMissing), "", res)
		if !strings.Contains(strings.Join(res.Missing, ";"), gtMissCountsInconsist) {
			t.Errorf("%s: missing %v", k.kind, res.Missing)
		}
	}
}
