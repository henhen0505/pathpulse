package main

// Rules the mapper and the summary apply to a record's own consistency: sum
// identities read from the census snapshots, the fexit-miss bound, unavailable
// counters, the skipped-work bound's arithmetic, and the counted-harm rows'
// connection counts.

import (
	"math"
	"slices"
	"strings"
	"testing"
)

// itemsOf lists the items of a result's findings that carry code.
func itemsOf(res agentGateResult, code string) []string {
	var out []string
	for _, f := range res.Findings {
		if f.Code == code {
			out = append(out, f.Item)
		}
	}
	return out
}

// Each sum identity is read from a census's counters, not from the change over
// the bracket and not from what the daemon says: breaking one in either census
// is agent_impossible under sum_checks in every kind.
func TestSumIdentitiesAreReadFromEachCensusSnapshot(t *testing.T) {
	breaks := []struct {
		name string
		stat string
	}{
		{"insert_fail total", statInsertFail},
		{"metadata_miss total", statMetadataMiss},
		{"ring_reserve_failed total", statRingReserveFailed},
		{"a part", statInsertFailLock},
	}
	for _, k := range mapperKinds {
		for _, b := range breaks {
			for _, which := range []string{"pre", "post"} {
				rec := cleanAgentRecord(k.kind)
				c := rec.CensusPost
				if which == "pre" {
					c = rec.CensusPre
				}
				c.Counters[b.stat]++
				res := agentGateReasons(k.kind, rec)
				if !slices.Contains(itemsOf(res, codeAgentImpossible), "sum_checks") {
					t.Errorf("%s: %s broken in the %s census: findings %+v", k.kind, b.name, which, res.Findings)
				}
			}
		}
	}
}

// The identity holds on the snapshot even when the bracket's change does not
// show it: a pre census that already broke one is caught though the deltas agree.
func TestSumIdentityIsNotAChangeOverTheBracket(t *testing.T) {
	rec := cleanAgentRecord(kindFixedBlock)
	rec.CensusPre.Counters[statMetadataMiss] = 5
	rec.CensusPost.Counters[statMetadataMiss] = 5
	if !slices.Contains(itemsOf(agentGateReasons(kindFixedBlock, rec), codeAgentImpossible), "sum_checks") {
		t.Error("a snapshot that breaks an identity in both censuses was not caught")
	}
}

// The repair and vanished-lookup stats are in no identity: moving them alone
// raises their own findings and never sum_checks.
func TestNewestStatsEnterNoSumIdentity(t *testing.T) {
	for _, k := range mapperKinds {
		rec := recWithStats(k.kind, map[string]uint64{statConnectRepairSkipped: 2, statInsertLookupVanished: 3})
		res := agentGateReasons(k.kind, rec)
		if slices.Contains(itemsOf(res, codeAgentImpossible), "sum_checks") {
			t.Errorf("%s: sum_checks fired on stats outside every identity: %+v", k.kind, res.Findings)
		}
		if f := findingFor(res, codeHostTCPRepair); f == nil {
			t.Errorf("%s: no repair finding", k.kind)
		}
		if !slices.Contains(itemsOf(res, codeAgentImpossible), statInsertLookupVanished) {
			t.Errorf("%s: no vanished-lookup finding: %+v", k.kind, res.Findings)
		}
	}
}

// The insert_fail total is zero-gated at the fixed rate and a volume in a closed
// input, whatever its buckets say.
func TestInsertFailTotalRule(t *testing.T) {
	a, b := actBlock, actVolume
	r := statRuleByName[statInsertFail]
	if r.fixed != a || r.closed != b || r.code != codeAgentHarmUnlisted {
		t.Errorf("rule %+v", r)
	}
}

// A fexit with no entry is an insert that failed or a connect whose fentry never
// ran: anything beyond that is impossible, in every kind.
func TestMetadataMissFexitBound(t *testing.T) {
	for _, k := range mapperKinds {
		for _, c := range []struct {
			name     string
			stats    map[string]uint64
			entry    int64
			wantFind bool
		}{
			{"no miss", nil, 0, false},
			{"covered by insert failures", map[string]uint64{statMetadataMissFexit: 3, statInsertFailE2big: 3}, 0, false},
			{"covered by connect_entry misses", map[string]uint64{statMetadataMissFexit: 3}, 3, false},
			{"covered by both", map[string]uint64{statMetadataMissFexit: 5, statInsertFailE2big: 2}, 3, false},
			{"one over", map[string]uint64{statMetadataMissFexit: 6, statInsertFailE2big: 2}, 3, true},
			{"uncovered", map[string]uint64{statMetadataMissFexit: 1}, 0, true},
		} {
			rec := recWithStats(k.kind, c.stats)
			rec.Recursion.MissesConnectEntry = c.entry
			res := agentGateReasons(k.kind, rec)
			got := slices.Contains(itemsOf(res, codeAgentImpossible), statMetadataMissFexit)
			if got != c.wantFind {
				t.Errorf("%s %s: finding %v, want %v (%+v)", k.kind, c.name, got, c.wantFind, res.Findings)
			}
		}
	}
}

// Unavailable recursion counters are inputs missing in every kind that carries
// an agent record: skipped program runs cannot be counted without them.
func TestUnavailableRecursionIsInputsMissingInEveryKind(t *testing.T) {
	for _, k := range mapperKinds {
		rec := cleanAgentRecord(k.kind)
		rec.Recursion = recursionResult{}
		res := agentGateReasons(k.kind, rec)
		if !slices.Contains(itemsOf(res, codeAgentInputsMissing), "inputs") || len(res.Missing) != 1 || !strings.Contains(res.Missing[0], "recursion") {
			t.Errorf("%s: missing %v findings %+v", k.kind, res.Missing, res.Findings)
		}
	}
	// An agent-free input carries no agent record at all.
	if res := agentGateReasons(kindAgentFree, cleanAgentRecord(kindFixedBlock)); len(itemsOf(res, codeAgentInputsMissing)) != 0 {
		t.Errorf("agent-free: %+v", res.Findings)
	}
}

// go_edge_cardinality_overflow is a counter the gate must see.
func TestEdgeOverflowMustBeInTheMetrics(t *testing.T) {
	for _, k := range mapperKinds {
		rec := cleanAgentRecord(k.kind)
		delete(rec.MetricsPost, "go_edge_cardinality_overflow")
		res := agentGateReasons(k.kind, rec)
		if len(res.Missing) != 1 || !strings.Contains(res.Missing[0], "go_edge_cardinality_overflow") {
			t.Errorf("%s: missing %v", k.kind, res.Missing)
		}
	}
}

// Edge overflow is lost work at the fixed rate, so it is priced with the rest.
func TestEdgeOverflowIsInTheLostEvents(t *testing.T) {
	rep := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas[:2], nil)
	g := ohrOnArm(&rep, 0)
	g.MetricsPost["go_edge_cardinality_overflow"] = 7
	costs, why := bpfCostsFor(*ohrCostDefault(t), 1000)
	if why != "" {
		t.Fatal(why)
	}
	blk, why := skippedWorkBlockBound(rep.Blocks[0], &costs)
	if why != "" {
		t.Fatal(why)
	}
	if blk.LostByKind["go_edge_cardinality_overflow"] != 7 || blk.LostEvents != 7 {
		t.Errorf("lost %d by kind %v", blk.LostEvents, blk.LostByKind)
	}
	delete(g.MetricsPost, "go_edge_cardinality_overflow")
	if _, why := skippedWorkBlockBound(rep.Blocks[0], &costs); !strings.Contains(why, itemEdgeOverflow) {
		t.Errorf("a missing measure: %q", why)
	}
}

// Credited against the generator's own connects: F, C and F - C.
func TestGeneratorConnectsAreShownWithTheHookConnects(t *testing.T) {
	// The clean CPU record's census saw 1000 connects.
	cpu := cleanAgentRecord(kindFixedBlock)
	cpu.GTCPU.Check.ConnectCalls = 940
	res := agentGateReasons(kindFixedBlock, cpu)
	if res.GeneratorConnects == nil || *res.GeneratorConnects != 940 || res.connections() == nil || *res.otherConnects() != 60 {
		t.Errorf("cpu arm: C %v F %v other %v", res.GeneratorConnects, res.connections(), res.otherConnects())
	}
	row := harmRow(roleFixedOnOff, "block 0 arm on", blockValid, res)
	if row.Connections == nil || *row.Connections != 1000 || *row.GeneratorConnects != 940 || *row.OtherConnects != 60 {
		t.Errorf("row %+v", row)
	}
	// The per-connection rate keeps the hook's connects as its denominator.
	rec := recWithStats(kindClosedBlock, map[string]uint64{statStaleOutcomeLost: 4})
	rec.GTCPU.Check.ConnectCalls = 900
	row = harmRow(roleClosedOnOff, "block 0 arm on", blockValid, agentGateReasons(kindClosedBlock, rec))
	if got := row.PerConnection[statStaleOutcomeLost]; !near2(got, 4.0/1000, 1e-12) {
		t.Errorf("per-connection %v, want 4/1000", got)
	}

	loss := cleanAgentRecord(kindLossRun)
	loss.GT.ConnectCalls = 990
	res = agentGateReasons(kindLossRun, loss)
	if res.GeneratorConnects == nil || *res.GeneratorConnects != 990 || *res.otherConnects() != 10 {
		t.Errorf("loss run: C %v other %v", res.GeneratorConnects, res.otherConnects())
	}

	// No counted ground-truth result, no C and no F - C.
	for name, mut := range map[string]func(*agentRecord){
		"cpu inputs missing": func(r *agentRecord) {
			r.GTCPU = &cpuArmGroundTruth{Status: gtInputsMissing, InputsMissing: []string{gtMissArmOverlap}}
		},
		"cpu not recorded": func(r *agentRecord) { r.GTCPU = nil },
		"cpu no check":     func(r *agentRecord) { r.GTCPU.Check = nil },
	} {
		r := cleanAgentRecord(kindFixedBlock)
		mut(&r)
		res := agentGateReasons(kindFixedBlock, r)
		if res.GeneratorConnects != nil || res.otherConnects() != nil {
			t.Errorf("%s: C %v other %v", name, res.GeneratorConnects, res.otherConnects())
		}
	}
	r := cleanAgentRecord(kindLossRun)
	r.GT.Diagnostic = true
	if res := agentGateReasons(kindLossRun, r); res.GeneratorConnects != nil {
		t.Errorf("a diagnostic result gave C %v", *res.GeneratorConnects)
	}
}

// consistentSkippedWork is a computed bound of pct in two blocks, one per order
// group, priced at 5000 ns an event over 30 s windows.
func consistentSkippedWork(pct float64) *skippedWorkResult {
	const window, eventNS = 30.0, 5000.0
	lost := int64(math.Round(pct / 100 * window * 1e9 / eventNS))
	block := func(i int) skippedWorkBlock {
		cost := float64(lost) * eventNS
		return skippedWorkBlock{
			Block: i, WindowSeconds: window, MissesByProgram: map[string]int64{},
			LostEvents: lost, LostByKind: map[string]int64{"ring_drops": lost}, LostCostNS: cost,
			BoundPct: 100 * cost / (window * 1e9),
		}
	}
	b0, b1 := block(0), block(1)
	return &skippedWorkResult{
		Status: skippedWorkStatusComputed, Formula: skippedWorkFormula, Blocks: []skippedWorkBlock{b0, b1}, BoundPct: (b0.BoundPct + b1.BoundPct) / 2,
		Costs:        &bpfCosts{EventNS: eventNS, ProgramNS: map[string]*float64{}},
		SumTestFirst: b0.BoundPct, SumTestSecond: b1.BoundPct, NTestFirst: 1, NTestSecond: 1,
	}
}

func consistentHeadline(pct float64) headlineResult {
	return headlineResult{
		SkippedWorkBoundPct: ptr(pct), SkippedWork: consistentSkippedWork(pct),
		CrossoverCI: &crossoverCI{SkippedWorkPct: pct}, SignFlipCI: &signFlipCI{SkippedWorkPct: pct},
	}
}

func TestSkippedWorkChecks(t *testing.T) {
	if got := skippedWorkChecks("v.json", consistentHeadline(0.25)); len(got) != 0 {
		t.Fatalf("a consistent bound was refused: %v", got)
	}
	// Bound 0 with no blocks is the carried form of an uncomputable bound.
	if got := skippedWorkChecks("v.json", headlineResult{SkippedWorkBoundPct: ptr(0.0), SkippedWork: ptr(noSkippedWork(rateAdjustment{}))}); len(got) != 0 {
		t.Errorf("a zero bound with no blocks was refused: %v", got)
	}
	// With programs priced: misses at their recorded costs.
	priced := consistentHeadline(0)
	w := priced.SkippedWork
	entry := 500.0
	w.Costs.ProgramNS["connect_entry"] = &entry
	for i := range w.Blocks {
		w.Blocks[i].MissesByProgram = map[string]int64{"connect_entry": 3000}
		w.Blocks[i].LostEvents, w.Blocks[i].LostByKind, w.Blocks[i].LostCostNS = 0, map[string]int64{}, 0
		w.Blocks[i].MissCostNS = 3000 * entry
		w.Blocks[i].BoundPct = 100 * (3000 * entry) / (30 * 1e9)
	}
	w.BoundPct = w.Blocks[0].BoundPct
	w.SumTestFirst, w.SumTestSecond = w.BoundPct, w.BoundPct
	priced.SkippedWorkBoundPct, priced.CrossoverCI.SkippedWorkPct, priced.SignFlipCI.SkippedWorkPct = ptr(w.BoundPct), w.BoundPct, w.BoundPct
	if got := skippedWorkChecks("v.json", priced); len(got) != 0 {
		t.Errorf("priced misses were refused: %v", got)
	}

	for _, c := range []struct {
		name string
		mut  func(*headlineResult)
		want string
	}{
		{"headline differs from the result", func(c *headlineResult) { c.SkippedWorkBoundPct = ptr(0.3) }, "is not the result's bound_pct"},
		{"result is not the block mean", func(c *headlineResult) { c.SkippedWork.BoundPct = 0.3; c.SkippedWorkBoundPct = ptr(0.3) }, "is not the mean"},
		{"a block's bound is not its terms", func(c *headlineResult) { c.SkippedWork.Blocks[0].BoundPct = 0.2 }, "from its terms"},
		{"lost events are not their parts", func(c *headlineResult) { c.SkippedWork.Blocks[1].LostEvents++ }, "is not the sum"},
		{"lost cost is not events times c_e", func(c *headlineResult) { c.SkippedWork.Blocks[0].LostCostNS *= 2 }, "lost_events_cost_ns"},
		{"miss cost is not misses times c_p", func(c *headlineResult) { c.SkippedWork.Blocks[0].MissCostNS = 9 }, "misses_cost_ns"},
		{"a miss with no recorded cost", func(c *headlineResult) { c.SkippedWork.Blocks[0].MissesByProgram["retransmit"] = 4 }, "no recorded cost"},
		{"no costs", func(c *headlineResult) { c.SkippedWork.Costs = nil }, "no costs"},
		{"no window", func(c *headlineResult) { c.SkippedWork.Blocks[0].WindowSeconds = 0 }, "window_seconds"},
		{"crossover is not the group mean", func(c *headlineResult) { c.CrossoverCI.SkippedWorkPct = 0.2 }, "group-weighted mean"},
		{"sign-flip differs", func(c *headlineResult) { c.SignFlipCI.SkippedWorkPct = 0.2 }, "sign-flip"},
		{"groups hold more blocks than the result", func(c *headlineResult) { c.SkippedWork.NTestSecond = 5 }, "order groups"},
		{"no blocks, a bound", func(c *headlineResult) {
			c.SkippedWork.Blocks, c.SkippedWork.NTestFirst, c.SkippedWork.NTestSecond = nil, 0, 0
		}, "with no blocks"},
		{"not computed, a bound", func(c *headlineResult) { c.SkippedWork.Status = skippedWorkStatusBadCalibration }, "was not computed"},
	} {
		h := consistentHeadline(0.25)
		c.mut(&h)
		if got := skippedWorkChecks("v.json", h); !hasReason(got, c.want) {
			t.Errorf("%s: checks %v lack %q", c.name, got, c.want)
		}
	}
}

func TestHarmRowChecks(t *testing.T) {
	f, c, o := int64(1000), int64(940), int64(60)
	good := agentHarmRow{Role: "r", Where: "w", Kind: kindFixedBlock, Connections: &f, GeneratorConnects: &c, OtherConnects: &o}
	if got := harmRowChecks("v.json", []agentHarmRow{good}); len(got) != 0 {
		t.Errorf("a consistent row was refused: %v", got)
	}
	bad := good
	wrong := int64(59)
	bad.OtherConnects = &wrong
	if got := harmRowChecks("v.json", []agentHarmRow{bad}); !hasReason(got, "connects_not_generated") {
		t.Errorf("F - C: %v", got)
	}
	bad = good
	bad.OtherConnects = nil
	if got := harmRowChecks("v.json", []agentHarmRow{bad}); !hasReason(got, "connects_not_generated") {
		t.Errorf("F - C absent: %v", got)
	}
	bad = good
	bad.Kind = "made_up"
	if got := harmRowChecks("v.json", []agentHarmRow{bad}); !hasReason(got, "has kind") {
		t.Errorf("kind: %v", got)
	}
}
