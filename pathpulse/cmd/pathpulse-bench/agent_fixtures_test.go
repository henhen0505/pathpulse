package main

// Fixtures for the agent gates: clean census, accounting, dead-join, ground
// truth and cost-calibration records that pass every rule, so a test edits the
// one thing it is about.

import (
	"testing"
)

// cleanCounters is a census counter snapshot after n connects: every connect
// inserted, emitted a start and an outcome and was deleted.
func cleanCounters(n uint64) map[string]uint64 {
	c := map[string]uint64{}
	for _, name := range allStatNames {
		c[name] = 0
	}
	for _, name := range []string{statStartedEmitted, statInsertOK, statOutcomeEmitted, statMetadataDeleteOK, statFentryEntered} {
		c[name] = n
	}
	return c
}

// cleanCensus is a usable census with the given counters.
func cleanCensus(counters map[string]uint64) *censusRecord {
	return &censusRecord{Status: censusStatusOK, Attempts: 1, Counters: counters, ByFlag: map[string]uint64{}}
}

// cleanEvidence is the accounting evidence of a bracket of n connects with R = 0.
func cleanEvidence(n uint64) accountingEvidence {
	pre, post := cleanCensus(cleanCounters(0)), cleanCensus(cleanCounters(n))
	a := censusAccounting(pre, post)
	settle := minCensusSettleMS + 500
	return accountingEvidence{
		CensusPre: pre, CensusPost: post, Accounting: &a,
		DeadJoin:       &deadJoinResult{Status: deadJoinOK, Attempts: 1, Scope: deadJoinScope},
		CensusSettleMS: &settle, LoadDrained: true,
	}
}

// cleanMetrics is the /metrics pair of a bracket: the go-side counters the
// rules read, flat.
func cleanMetrics() (pre, post map[string]uint64) {
	m := func() map[string]uint64 {
		return map[string]uint64{"go_queue_overflow": 0, "go_edge_cardinality_overflow": 0, "go_internal_inconsistency": 0, "go_events_processed": 0}
	}
	return m(), m()
}

func cleanGTCPU() *cpuArmGroundTruth {
	return &cpuArmGroundTruth{Status: gtPass, InputsMissing: []string{}, Check: &cpuBlockGroundTruth{Status: gtPass, InputsMissing: []string{}, Failures: []string{}}}
}

func cleanGTLoss() *groundTruthResult {
	return &groundTruthResult{Status: gtPass, InputsMissing: []string{}, Failures: []string{}, gtJoin: gtJoin{}}
}

// cleanAgentRecord is a complete record of a new-schema bracket that every
// rule passes, for the given input kind (a loss run carries loss ground truth,
// the others CPU ground truth).
func cleanAgentRecord(kind string) agentRecord {
	ev := cleanEvidence(1000)
	pre, post := cleanMetrics()
	rec := agentRecord{
		Accounting: ev.Accounting, CensusPre: ev.CensusPre, CensusPost: ev.CensusPost, DeadJoin: ev.DeadJoin,
		CensusSettleMS: ev.CensusSettleMS, LoadDrained: ev.LoadDrained,
		MetricsPre: pre, MetricsPost: post,
		Recursion: recursionResult{Available: true},
		Loss:      &agentLossFields{},
	}
	if kind == kindLossRun {
		rec.GT = cleanGTLoss()
	} else {
		rec.GTCPU = cleanGTCPU()
	}
	return rec
}

// statsWith returns census counters for a bracket of n connects with the given
// leaf stats set, and every total and compensating counter moved so that H and
// R stay 0 and the sum identities hold: a test then sees only the finding it
// is about. Stats given in o that are totals (metadata_insert_fail,
// ring_reserve_failed, metadata_miss) are overwritten by their parts.
func statsWith(n uint64, o map[string]uint64) map[string]uint64 {
	c := cleanCounters(0)
	for k, v := range o {
		c[k] = v
	}
	c[statInsertFail] = c[statInsertFailE2big] + c[statInsertFailLock] + c[statInsertFailOther]
	c[statMetadataMiss] = c[statMetadataMissFexit] + c[statMetadataMissRetrans]
	c[statRingReserveFailed] = c[statStartedReserveFail] + c[statRetransmitReserveFail]
	c[statStartedEmitted] = n - c[statStartedReserveFail]
	c[statInsertOK] = n - c[statInsertFail]
	c[statOutcomeEmitted] = n - c[statOutcomeDropped] - c[statStaleOutcomeLost] - c[statInsertFailE2big]
	c[statFentryEntered] = n
	c[statMetadataDeleteOK] = c[statInsertOK]
	return c
}

// recWithStats is cleanAgentRecord with the post-bracket counters replaced.
func recWithStats(kind string, o map[string]uint64) agentRecord {
	rec := cleanAgentRecord(kind)
	rec.CensusPost = cleanCensus(statsWith(1000, o))
	a := censusAccounting(rec.CensusPre, rec.CensusPost)
	rec.Accounting = &a
	return rec
}

// ohrCostDefault is a calibration report that prices every program at the
// fixed rate: 1000/s, three repeats of 30 s, costs below.
func ohrCostDefault(t *testing.T) *bpfCostInput {
	t.Helper()
	return ohrCostWith(t, nil)
}

// Costs the default calibration measures.
const (
	ohrCostEntryNS  = 500.0
	ohrCostExitNS   = 500.0
	ohrCostStateNS  = 300.0
	ohrCostRetransN = 400.0
	// ohrCostEventNS: 1% of one CPU over 30 s is 3e8 ns, over 60,000 events.
	ohrCostEventNS = 5000.0
)

// ohrCostRepeat is one repeat: 30,000 runs of each connect and state program,
// 10 retransmit runs, 60,000 events, the agent at 1% of one CPU for 30 s.
func ohrCostRepeat(i int) runResult {
	pre := map[string]uint64{"bpf_stats_enabled": 1, "live_subscribers": 0, "go_events_processed": 100}
	post := map[string]uint64{"bpf_stats_enabled": 1, "live_subscribers": 0, "go_events_processed": 100 + 60000}
	for p, c := range map[string]struct {
		runs uint64
		ns   float64
	}{
		"connect_entry": {30000, ohrCostEntryNS}, "connect_exit": {30000, ohrCostExitNS},
		"state_change": {30000, ohrCostStateNS}, "state_change_b": {30000, ohrCostStateNS}, "retransmit": {10, ohrCostRetransN},
	} {
		pre["bpf_run_cnt_"+p], pre["bpf_run_time_ns_"+p] = 7, 7
		post["bpf_run_cnt_"+p] = 7 + c.runs
		post["bpf_run_time_ns_"+p] = 7 + uint64(float64(c.runs)*c.ns)
	}
	return runResult{
		RunIndex: i, MetricsInnerPre: pre, MetricsInnerPost: post,
		Warmup: 5, Steady: 30, Cooldown: 5,
		throughput:          throughput{SteadyMeasuredSeconds: 30},
		InnerBracketSeconds: 30, CPUBracketSeconds: 30,
		AgentProcessCPUPctMean: 1.0,
	}
}

// ohrCostReport is the calibration report the default fixtures use, before it
// is written.
func ohrCostReport() rateSweepReport {
	prov := ohrReport(overheadOnOff, "fixed:1000", nil, nil).Provenance
	prov.Host.BPFStatsEnabled = "1"
	prov.BenchConfig = map[string]any{"rates": []int{1000}, "repeats": 3, "quick": false, "self_target": true, "cost_calibration": true, "top_poll_interval_ms": 100}
	prov.DaemonConfig = daemonConfig{
		Flags:              []string{"/usr/local/bin/pathpulse", "run", "--http", "127.0.0.1:7780"},
		RingPollIntervalMS: ptr(uint64(shippedRingPollMS)),
	}
	rep := rateSweepReport{
		reportHeader:  reportHeader{Complete: true, Provenance: prov},
		SchemaVersion: rateSweepSchemaVersion, Mode: "rate-sweep",
	}
	pt := ratePointResult{TargetRatePerSec: 1000}
	for i := 0; i < 3; i++ {
		pt.Runs = append(pt.Runs, ohrCostRepeat(i))
	}
	rep.Points = append(rep.Points, pt)
	return rep
}

// ohrCostWith builds the calibration report, lets edit change it, and loads it
// through the real loader.
func ohrCostWith(t *testing.T, edit func(*rateSweepReport)) *bpfCostInput {
	t.Helper()
	rep := ohrCostReport()
	if edit != nil {
		edit(&rep)
	}
	c, err := loadBPFCostInput(ohrLossFile(t, rep, nil))
	if err != nil {
		t.Fatal(err)
	}
	return &c
}

// ohrCostCfg is the rate-sweep configuration that wrote a cost calibration.
func ohrCostCfg(c *bpfCostInput) rateSweepConfig {
	cfg := rateSweepConfig{Out: c.Path, Provenance: c.Rep.Provenance, CostCalibration: true}
	for _, p := range c.Rep.Points {
		cfg.Rates = append(cfg.Rates, p.TargetRatePerSec)
	}
	return cfg
}

// tryRecordCost ledgers the cost calibration as a complete cost-calibration
// rate-sweep and patches its recorded ledger reference.
func (b *ohrBook) tryRecordCost(c *bpfCostInput) error {
	run, err := beginLedgerRun(b.path, ohrCostCfg(c).ledgerStart())
	if err != nil {
		return err
	}
	ohrPatchRef(&c.Rep.LedgerRef, run)
	runs := 0
	for _, p := range c.Rep.Points {
		runs += len(p.Runs)
	}
	return run.finish(endComplete, c.Path, ledgerCounts{Points: intPtr(len(c.Rep.Points)), Runs: intPtr(runs)}, nil)
}

func (b *ohrBook) recordCost(c *bpfCostInput) {
	b.t.Helper()
	if err := b.tryRecordCost(c); err != nil {
		b.t.Fatal(err)
	}
}
