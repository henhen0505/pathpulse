package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"pathpulse/internal/aggregate"
)

// These tests run the real measurement loops against a fake daemon, with
// the test process itself standing in for the agent PID (its /proc entries
// are readable without privilege). Each takes about one 1s sampling tick.

func skipIfShort(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("runs at least one 1s sampling tick")
	}
}

func selfTarget(t *testing.T) string {
	t.Helper()
	addr, stop, err := startSelfTarget()
	if err != nil {
		t.Fatalf("startSelfTarget: %v", err)
	}
	t.Cleanup(func() { _ = stop() })
	return addr
}

func quickRateConfig(d *fakeDaemon, target string) rateSweepConfig {
	return rateSweepConfig{
		AgentPID:    os.Getpid(),
		MetricsAddr: d.URL(),
		Target:      target,
		Warmup:      20 * time.Millisecond,
		Steady:      500 * time.Millisecond,
		Cooldown:    20 * time.Millisecond,
		ClkTck:      100,
		Comm:        stubComm,
	}
}

// checkRunSamples verifies the per-run CPU/RSS summary fields are derived
// from the reported samples.
func checkRunSamples(t *testing.T, res runResult) {
	t.Helper()
	if len(res.AgentProcessCPUPctSamples) == 0 {
		t.Fatal("no cpu samples")
	}
	if len(res.RSSUserspaceBytesSamples) != len(res.AgentProcessCPUPctSamples) {
		t.Errorf("%d rss samples vs %d cpu samples, want one of each per tick", len(res.RSSUserspaceBytesSamples), len(res.AgentProcessCPUPctSamples))
	}
	for _, pct := range res.AgentProcessCPUPctSamples {
		if pct < 0 {
			t.Errorf("negative cpu sample %v", pct)
		}
	}
	if res.AgentProcessCPUPctP50 != percentile(res.AgentProcessCPUPctSamples, 50) || res.AgentProcessCPUPctP95 != percentile(res.AgentProcessCPUPctSamples, 95) {
		t.Errorf("cpu p50/p95 = %v/%v, want percentiles of %v", res.AgentProcessCPUPctP50, res.AgentProcessCPUPctP95, res.AgentProcessCPUPctSamples)
	}
	if res.AgentProcessCPUPctMean < 0 || math.IsNaN(res.AgentProcessCPUPctMean) || math.IsInf(res.AgentProcessCPUPctMean, 0) {
		t.Errorf("cpu mean = %v, want a finite non-negative value", res.AgentProcessCPUPctMean)
	}
	if res.VmHWMBytes < res.RSSUserspacePeakBytes {
		t.Errorf("VmHWM %d below the sampled rss peak %d; the high-water mark cannot be lower", res.VmHWMBytes, res.RSSUserspacePeakBytes)
	}
	var peak uint64
	for _, rss := range res.RSSUserspaceBytesSamples {
		if rss > peak {
			peak = rss
		}
	}
	if peak == 0 || res.RSSUserspacePeakBytes != peak {
		t.Errorf("rss peak = %d, want max of samples %v (non-zero)", res.RSSUserspacePeakBytes, res.RSSUserspaceBytesSamples)
	}
	if res.BPFKernelMemSource == "bpftool" {
		t.Errorf("BPF memory source = bpftool, but PATH has no bpftool")
	}
	if res.BPFKernelMemSource == "unavailable" && (res.BPFKernelMemBytes != 0 || res.BPFKernelMemWarning == "") {
		t.Errorf("unavailable BPF memory reported as %d bytes with warning %q", res.BPFKernelMemBytes, res.BPFKernelMemWarning)
	}
}

// counterSet builds one scripted /metrics body for the run sequence.
func counterSet(started, outcome, retransmit, ringFail, outcomeDropped, queueOverflow, processed, insertOk, insertFail uint64) map[string]uint64 {
	return allCounters(map[string]uint64{
		"bpf_connect_started_emitted": started,
		"bpf_outcome_emitted":         outcome,
		"bpf_retransmit_emitted":      retransmit,
		"bpf_ring_reserve_failed":     ringFail,
		// Every scripted ring failure is a connect_started one.
		"bpf_started_reserve_failed": ringFail,
		"bpf_outcome_dropped":        outcomeDropped,
		"go_queue_overflow":          queueOverflow,
		"go_events_processed":        processed,
		"bpf_metadata_insert_ok":     insertOk,
		"bpf_metadata_insert_fail":   insertFail,
	})
}

// risingMetrics serves a daemon whose connect_started counter climbs for the
// first few reads and whose other counters never move, so the event-loss
// denominator is positive and the drain is immediately stable.
func risingMetrics(call int) fakeReply {
	return okReply(allCounters(map[string]uint64{"bpf_connect_started_emitted": 10 * uint64(min(call, 3)),
		"uptime_seconds": stubDaemonUptime + uint64(call),
	}))
}

// TestRunRatePointAccounting pins the run sequence and the loss items. The
// scripted /metrics reads, in the order the run must take them, are:
//
//	0 idle start, 1 outer pre, 2 inner pre, 3 inner post,
//	4 and 5 drain polls (go_events_processed unchanged), 6 outer post.
func TestRunRatePointAccounting(t *testing.T) {
	skipIfShort(t)
	fastSequence(t)
	fakePATH(t, map[string]string{}) // no bpftool: BPF memory source is deterministic
	target := selfTarget(t)
	host, port := splitTarget(t, target)

	//                              started outcome retrans ring drop queue processed ok  fail
	idleStart := counterSet(100, 50, 4, 1, 2, 3, 150, 100, 0)
	outerPre := counterSet(102, 50, 4, 1, 2, 3, 156, 100, 0)
	innerPre := counterSet(110, 54, 5, 1, 2, 3, 160, 108, 0)
	innerPost := counterSet(210, 150, 9, 4, 4, 7, 330, 205, 5)
	drain1 := counterSet(210, 150, 9, 4, 4, 7, 340, 205, 5)
	drain2 := counterSet(210, 150, 9, 4, 4, 7, 340, 205, 5)
	outerPost := counterSet(215, 155, 10, 5, 6, 8, 345, 300, 7)
	outerPost["go_decode_errors"], outerPost["go_ring_read_errors"] = 2, 1
	innerPre["go_ring_polls"], innerPost["go_ring_polls"] = 10, 40

	const baseline, observed = 40, 5
	top := func(call int) fakeReply {
		attempts := uint64(baseline) // already in the window at Prime: must be netted out
		if call > 0 {
			attempts += observed
		}
		return okReply(topBody(1_000,
			rankedEdge(host, port, 1, attempts),
			rankedEdge(host, port+1, 1, 100_000), // another destination: ignored
		))
	}
	d := newFakeDaemon(t, script(t, "metrics",
		okReply(idleStart), okReply(outerPre), okReply(innerPre), okReply(innerPost),
		okReply(drain1), okReply(drain2), okReply(outerPost)), top)

	res, err := runRatePoint(context.Background(), quickRateConfig(d, target), 200, 2, target)
	if err != nil {
		t.Fatalf("runRatePoint: %v", err)
	}

	metricsCalls, topCalls := d.calls()
	if metricsCalls != 7 {
		t.Errorf("/metrics fetched %d times, want 7", metricsCalls)
	}
	if topCalls < 2 {
		t.Fatalf("/api/v1/top fetched %d times, want Prime plus at least one Poll", topCalls)
	}
	// Three reads before the top prime, then top reads (prime, polls, final
	// poll) with no /metrics read among them, then inner post, two drain
	// polls and outer post.
	if want := "MMM" + strings.Repeat("T", topCalls) + "MMMM"; d.readOrder() != want {
		t.Errorf("read order = %q, want %q", d.readOrder(), want)
	}

	if res.RunIndex != 2 || res.Warmup != 0.02 || res.Steady != 0.5 || res.Cooldown != 0.02 {
		t.Errorf("run header = (%d, %v, %v, %v), want (2, 0.02, 0.5, 0.02)", res.RunIndex, res.Warmup, res.Steady, res.Cooldown)
	}
	if res.GeneratorDialErrors != 0 || res.GeneratorPreconnectErrors != 0 {
		t.Errorf("dial errors = %d, pre-connect = %d against the self target, want 0 and 0", res.GeneratorDialErrors, res.GeneratorPreconnectErrors)
	}
	if !res.GeneratorDrained || !res.DrainStable {
		t.Errorf("generator drained %v, drain stable %v, want both true", res.GeneratorDrained, res.DrainStable)
	}
	if res.ObservedAttemptsFullWindow != observed {
		t.Errorf("ObservedAttemptsFullWindow = %d, want %d", res.ObservedAttemptsFullWindow, observed)
	}

	// Outer bracket: outerPre -> outerPost.
	if res.EventLossNumerator != 4+4+5 || res.EventLossDenominator != 113+105+6+4+4 {
		t.Errorf("event loss = %d / %d, want 13 / 232", res.EventLossNumerator, res.EventLossDenominator)
	}
	if want := 13.0 / 232.0; res.EventLossFraction != want {
		t.Errorf("EventLossFraction = %v, want %v", res.EventLossFraction, want)
	}
	if want := int64(113 + 105 + 6 - 189 - 5 - 2); res.PipelineResidual != want {
		t.Errorf("PipelineResidual = %d, want %d", res.PipelineResidual, want)
	}
	if res.MetadataInsertOkDelta != 200 || res.MetadataInsertFailDelta != 7 {
		t.Errorf("insert deltas = (ok %d, fail %d), want (200, 7)", res.MetadataInsertOkDelta, res.MetadataInsertFailDelta)
	}
	if res.GeneratorTotalAttempts < res.GeneratorN {
		t.Errorf("GeneratorTotalAttempts = %d below the steady-phase GeneratorN = %d", res.GeneratorTotalAttempts, res.GeneratorN)
	}
	// fentryRuns = started +113 and started_reserve_failed +4; the insert
	// counters (+207) are not part of it.
	if want := int64(res.GeneratorTotalAttempts) - 117; res.HookGap != want {
		t.Errorf("HookGap = %d, want G_total(%d) - 0 - 117 = %d", res.HookGap, res.GeneratorTotalAttempts, want)
	}
	if res.DecodeErrorsDelta != 2 || res.RingReadErrorsDelta != 1 {
		t.Errorf("error deltas = (decode %d, ring read %d), want (2, 1)", res.DecodeErrorsDelta, res.RingReadErrorsDelta)
	}
	for _, b := range []string{"decode_errors", "ring_read_errors"} {
		if !slices.Contains(res.NoUnexplainedLossBlockers, b) {
			t.Errorf("blockers %v lack %q", res.NoUnexplainedLossBlockers, b)
		}
	}
	if want := 30 / res.SteadyMeasuredSeconds; res.RingPollIntervalMS != 1 || res.RingPollsPerSec != want {
		t.Errorf("ring poll interval %d ms, polls/s %v, want 1 and %v", res.RingPollIntervalMS, res.RingPollsPerSec, want)
	}
	// Inner bracket: innerPre -> innerPost. emitted +200, processed +170, overflow +4.
	if res.BacklogChangeEventsSteady != 200-170-4 {
		t.Errorf("BacklogChangeEventsSteady = %d, want 26", res.BacklogChangeEventsSteady)
	}

	// Idle: 2 started connects over the idle window, scaled to the bracket.
	if got := res.IdleConnectRatePerSec * res.IdleSeconds; math.Abs(got-2) > 1e-9 {
		t.Errorf("idle rate x idle seconds = %v, want 2", got)
	}
	if res.IdleSeconds < idleDuration.Seconds() || res.OuterBracketSeconds < res.Steady {
		t.Errorf("idle seconds %v, outer bracket %v: shorter than the phases they cover", res.IdleSeconds, res.OuterBracketSeconds)
	}
	if want := res.IdleConnectRatePerSec * res.OuterBracketSeconds; res.IdleBackgroundConnectsEstimate != want {
		t.Errorf("IdleBackgroundConnectsEstimate = %v, want rate x outer bracket = %v", res.IdleBackgroundConnectsEstimate, want)
	}

	// Clean-interval accounting. The scripted window never rotates, so every
	// poll interval is clean and the whole steady phase is covered.
	if res.GeneratorN <= observed+6 {
		t.Fatalf("GeneratorN = %d; too few attempts at 200/s to check the unclamped formula", res.GeneratorN)
	}
	if res.GeneratorNClean != res.GeneratorN || res.Coverage != 1 {
		t.Errorf("generator_n_clean %d coverage %v, want %d and 1", res.GeneratorNClean, res.Coverage, res.GeneratorN)
	}
	if res.ObservedAttemptsClean != observed || res.ForeignAttemptsClean != 0 {
		t.Errorf("observed clean %d foreign %d, want %d and 0", res.ObservedAttemptsClean, res.ForeignAttemptsClean, observed)
	}
	if res.WindowRotations != 0 || res.WindowsCompletedDelta != 0 || res.RotationMismatch {
		t.Errorf("rotations %d windows delta %d mismatch %v, want 0 0 false", res.WindowRotations, res.WindowsCompletedDelta, res.RotationMismatch)
	}
	if want := int64(res.GeneratorN) - observed; res.MissingAttemptsClean != want {
		t.Errorf("MissingAttemptsClean = %d, want %d", res.MissingAttemptsClean, want)
	}
	// Inner bracket: started_reserve_failed +3, queue overflow +4.
	if res.ConnectPathRingFailures != 3 || res.DeltaGoQueueOverflow != 4 || res.DeltaGoEdgeCardOverflow != 0 || res.ExplainedClean != 7 {
		t.Errorf("connect-path %d queue %d edge %d explained %d, want 3 4 0 7",
			res.ConnectPathRingFailures, res.DeltaGoQueueOverflow, res.DeltaGoEdgeCardOverflow, res.ExplainedClean)
	}
	if want := res.MissingAttemptsClean - 7; res.UnexplainedCleanLowerBound != want {
		t.Errorf("UnexplainedCleanLowerBound = %d, want %d", res.UnexplainedCleanLowerBound, want)
	}
	if res.LossStatus != lossNotEvaluated {
		t.Errorf("LossStatus = %q, want %q without a tolerance", res.LossStatus, lossNotEvaluated)
	}
	if !res.Available || res.NoUnexplainedLossSupported || len(res.NoUnexplainedLossBlockers) == 0 {
		t.Errorf("recursion available %v, flag %v, blockers %v: the scripted loss must block the claim", res.Available, res.NoUnexplainedLossSupported, res.NoUnexplainedLossBlockers)
	}
	checkThroughput(t, res, 200)
	checkObserverFields(t, res, topCalls)
	if !reflect.DeepEqual(res.MetricsInnerPre, innerPre) || !reflect.DeepEqual(res.MetricsInnerPost, innerPost) ||
		!reflect.DeepEqual(res.MetricsOuterPre, outerPre) || !reflect.DeepEqual(res.MetricsOuterPost, outerPost) {
		t.Errorf("metrics snapshots not reported as fetched: %v %v %v %v", res.MetricsInnerPre, res.MetricsInnerPost, res.MetricsOuterPre, res.MetricsOuterPost)
	}
	checkRunSamples(t, res)
}

// A pipeline that never goes quiet is recorded, not fatal, and the run still
// reports its loss items.
func TestRunRatePointDrainNeverStable(t *testing.T) {
	skipIfShort(t)
	fastSequence(t)
	fakePATH(t, map[string]string{})
	target := selfTarget(t)

	// processed moves on every read, so the drain loop hits its limit.
	metrics := func(call int) fakeReply {
		return okReply(allCounters(map[string]uint64{
			"bpf_connect_started_emitted": 10 * uint64(call),
			"go_events_processed":         10 * uint64(call),
		}))
	}
	d := newFakeDaemon(t, metrics, func(int) fakeReply { return okReply(topBody(1_000)) })

	res, err := runRatePoint(context.Background(), quickRateConfig(d, target), 100, 0, target)
	if err != nil {
		t.Fatalf("runRatePoint: %v", err)
	}
	if res.DrainStable {
		t.Error("DrainStable = true with go_events_processed moving on every read")
	}
}

func TestRunRatePointContamination(t *testing.T) {
	skipIfShort(t)
	fastSequence(t)
	fakePATH(t, map[string]string{})
	target := selfTarget(t)
	host, port := splitTarget(t, target)

	foreign := rankedEdge(host, port, 7, 4)
	foreign.Key.Command = "curl"

	tests := []struct {
		name         string
		edges        []aggregate.RankedEdge
		wantForeign  uint64
		wantObserved uint64
	}{
		{"more own attempts than dials", []aggregate.RankedEdge{rankedEdge(host, port, 99, 1_000_000)}, 0, 1_000_000},
		{"another comm dials the destination", []aggregate.RankedEdge{foreign}, 4, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			top := func(call int) fakeReply {
				if call == 0 {
					return okReply(topBody(1_000))
				}
				return okReply(topBody(1_000, tt.edges...))
			}
			d := newFakeDaemon(t, risingMetrics, top)
			cfg := quickRateConfig(d, target)
			cfg.LossTolerance, cfg.HasLossTolerance = 3, true

			res, err := runRatePoint(context.Background(), cfg, 200, 0, target)
			if err != nil {
				t.Fatalf("runRatePoint: %v", err)
			}
			if res.ObservedAttemptsClean != tt.wantObserved || res.ForeignAttemptsClean != tt.wantForeign {
				t.Fatalf("observed clean %d foreign clean %d, want %d and %d", res.ObservedAttemptsClean, res.ForeignAttemptsClean, tt.wantObserved, tt.wantForeign)
			}
			if res.LossStatus != lossContaminated || res.NoUnexplainedLossSupported {
				t.Errorf("LossStatus %q flag %v, want contaminated and false", res.LossStatus, res.NoUnexplainedLossSupported)
			}
		})
	}
}

// A window that rotates at one poll drops that interval from both clean
// totals, counts one rotation, and leaves the throughput labels tied to the
// measured steady seconds.
func TestRunRatePointRotation(t *testing.T) {
	skipIfShort(t)
	fastSequence(t)
	fakePATH(t, map[string]string{})
	target := selfTarget(t)
	host, port := splitTarget(t, target)

	const rotateAt = 3
	top := func(call int) fakeReply {
		window := uint64(1_000)
		if call >= rotateAt {
			window = 2_000
		}
		return okReply(topBody(window, rankedEdge(host, port, 1, uint64(call))))
	}
	// Inner pre is read 3rd, inner post 4th; one window completes between.
	metrics := script(t, "metrics",
		okReply(allCounters(nil)), okReply(allCounters(nil)), okReply(allCounters(nil)),
		okReply(allCounters(map[string]uint64{"go_aggregator_windows_completed": 1, "bpf_connect_started_emitted": 10})),
		okReply(allCounters(map[string]uint64{"go_aggregator_windows_completed": 1, "bpf_connect_started_emitted": 10})),
		okReply(allCounters(map[string]uint64{"go_aggregator_windows_completed": 1, "bpf_connect_started_emitted": 10})),
		okReply(allCounters(map[string]uint64{"go_aggregator_windows_completed": 1, "bpf_connect_started_emitted": 10})))
	d := newFakeDaemon(t, metrics, top)

	res, err := runRatePoint(context.Background(), quickRateConfig(d, target), 200, 0, target)
	if err != nil {
		t.Fatalf("runRatePoint: %v", err)
	}
	if res.WindowRotations != 1 || res.WindowsCompletedDelta != 1 || res.RotationMismatch {
		t.Errorf("rotations %d windows delta %d mismatch %v, want 1 1 false", res.WindowRotations, res.WindowsCompletedDelta, res.RotationMismatch)
	}
	if res.GeneratorNClean >= res.GeneratorN {
		t.Errorf("GeneratorNClean = %d, want below GeneratorN = %d", res.GeneratorNClean, res.GeneratorN)
	}
	if res.Coverage <= 0 || res.Coverage >= 1 {
		t.Errorf("Coverage = %v, want strictly between 0 and 1", res.Coverage)
	}
	checkThroughput(t, res, 200)
}

// A failed /api/v1/top poll must fail the run, not silently undercount
// observed_attempts (which would inflate unexplained loss).
func TestRunRatePointTopPollFailure(t *testing.T) {
	skipIfShort(t)
	fastSequence(t)
	fakePATH(t, map[string]string{})
	target := selfTarget(t)
	top := func(call int) fakeReply {
		if call == 0 {
			return okReply(topBody(1_000))
		}
		return errReply(http.StatusServiceUnavailable)
	}
	// Only the three pre-steady /metrics reads are scripted: the run must
	// stop before the inner-post fetch.
	d := newFakeDaemon(t, script(t, "metrics", okReply(allCounters(nil)), okReply(allCounters(nil)), okReply(allCounters(nil))), top)

	_, err := runRatePoint(context.Background(), quickRateConfig(d, target), 100, 0, target)
	if err == nil || !strings.Contains(err.Error(), "top sample") {
		t.Fatalf("runRatePoint error = %v, want a top sample error", err)
	}
}

// The agent exiting mid-run must fail the run rather than report the dead
// process's frozen counters.
func TestRunRatePointAgentExits(t *testing.T) {
	skipIfShort(t)
	fastSequence(t)
	target := selfTarget(t)

	agent := exec.Command("sleep", "60")
	if err := agent.Start(); err != nil {
		t.Skipf("start stand-in agent: %v", err)
	}
	var once sync.Once
	killAgent := func() {
		once.Do(func() {
			_ = agent.Process.Kill()
			_ = agent.Wait()
		})
	}
	t.Cleanup(killAgent)

	// sampler.Prime runs after cpu.Prime, so killing the agent in the first
	// /api/v1/top request lands between priming and the first CPU sample.
	top := func(call int) fakeReply {
		if call == 0 {
			killAgent()
		}
		return okReply(topBody(1_000))
	}
	d := newFakeDaemon(t, constMetrics, top)
	cfg := quickRateConfig(d, target)
	cfg.AgentPID = agent.Process.Pid

	_, err := runRatePoint(context.Background(), cfg, 100, 0, target)
	if err == nil || !strings.Contains(err.Error(), "cpu sample") {
		t.Fatalf("runRatePoint error = %v, want a cpu sample error", err)
	}
}

func TestRunRatePointNoSamples(t *testing.T) {
	fastSequence(t)
	target := selfTarget(t)
	healthyTop := func(int) fakeReply { return okReply(topBody(1_000)) }
	d := newFakeDaemon(t, constMetrics, healthyTop)
	cfg := quickRateConfig(d, target)
	cfg.Steady = 0

	_, err := runRatePoint(context.Background(), cfg, 100, 0, target)
	if err == nil || !strings.Contains(err.Error(), "no samples") {
		t.Fatalf("runRatePoint error = %v, want a no samples error", err)
	}
}

func TestRunRatePointSetupErrors(t *testing.T) {
	fastSequence(t)
	target := selfTarget(t)
	down := httptest.NewServer(http.NotFoundHandler())
	downURL := down.URL
	down.Close()

	healthyTop := func(int) fakeReply { return okReply(topBody(1_000)) }
	healthyMetrics := constMetrics

	tests := []struct {
		name     string
		metrics  func(int) fakeReply
		top      func(int) fakeReply
		pid      int
		addr     string // overrides the fake daemon URL when set
		cancel   bool
		wantErr  string
		wantKind error
	}{
		{name: "daemon not running", addr: downURL, wantErr: "idle-start metrics fetch"},
		{name: "metrics unavailable", metrics: func(int) fakeReply { return errReply(http.StatusServiceUnavailable) }, top: healthyTop, wantErr: "idle-start metrics fetch"},
		{name: "counter missing", metrics: func(int) fakeReply { return okReply(map[string]uint64{"uptime_seconds": 1}) }, top: healthyTop, wantErr: "bpf_connect_started_emitted"},
		{name: "agent pid gone", metrics: healthyMetrics, top: healthyTop, pid: missingPID, wantErr: "priming cpu sampler"},
		{name: "top unavailable", metrics: healthyMetrics, top: func(int) fakeReply { return errReply(http.StatusServiceUnavailable) }, wantErr: "priming top sampler"},
		{name: "no window open at prime", metrics: healthyMetrics, top: func(int) fakeReply { return okReply(topBody(0)) }, wantErr: "start_ns=0"},
		{name: "canceled during warmup", metrics: healthyMetrics, top: healthyTop, cancel: true, wantKind: context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := newFakeDaemon(t, tt.metrics, tt.top)
			cfg := quickRateConfig(d, target)
			cfg.Warmup = time.Millisecond
			if tt.addr != "" {
				cfg.MetricsAddr = tt.addr
			}
			if tt.pid != 0 {
				cfg.AgentPID = tt.pid
			}
			ctx := context.Background()
			if tt.cancel {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
				cfg.Warmup = time.Hour
			}

			_, err := runRatePoint(ctx, cfg, 100, 0, target)
			if tt.wantKind != nil {
				if !errors.Is(err, tt.wantKind) {
					t.Fatalf("error = %v, want %v", err, tt.wantKind)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

// End to end through flag parsing, --quick overrides, median-of-medians and
// the JSON report file.
func TestRateSweepCmdReport(t *testing.T) {
	skipIfShort(t)
	shortPhases(t)
	fastSequence(t)
	fakePATH(t, map[string]string{}) // no getconf (CLK_TCK falls back to 100), no bpftool
	stubIdentity(t)

	// Call 0 is the identity check; each run then reads 7 times (idle start,
	// outer pre, inner pre, inner post, two drain polls, outer post).
	// bpf_ring_reserve_failed rises by 1 per read, so the inner bracket sees
	// 1. started rises by 10 over the first three reads of a run and then holds,
	// so the loss denominator is positive and the drain settles. go_ring_polls
	// rises by 5 per read.
	metrics := func(call int) fakeReply {
		return okReply(allCounters(map[string]uint64{
			"bpf_ring_reserve_failed":     uint64(call),
			"go_ring_polls":               5 * uint64(call),
			"bpf_connect_started_emitted": 10 * uint64(min(max(call-1, 0)%7, 3)),
			"uptime_seconds":              stubDaemonUptime + uint64(call),
		}))
	}
	top := func(int) fakeReply { return okReply(topBody(1_000)) }
	d := newFakeDaemon(t, metrics, top)
	out := filepath.Join(t.TempDir(), "rate.json")
	useTempCommandLedger(t)

	err := runRateSweepCmd(context.Background(), []string{
		"--agent-pid", strconv.Itoa(os.Getpid()),
		"--http", d.URL() + "/",
		"--rates", "150",
		"--repeats", "2",
		"--loss-tolerance", "3",
		"--quick",
		"--warmup", "10ms",
		"--steady", "500ms",
		"--cooldown", "10ms",
		"--out", out,
	})
	if err != nil {
		t.Fatalf("runRateSweepCmd: %v", err)
	}

	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	var report rateSweepReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("decode report: %v", err)
	}

	if report.Mode != "rate-sweep" || !report.Quick || report.AgentPID != os.Getpid() || report.ClkTck != defaultClkTck {
		t.Errorf("report header = mode %q quick %v pid %d clk %d", report.Mode, report.Quick, report.AgentPID, report.ClkTck)
	}
	if host, _ := splitTarget(t, report.Target); host != "127.0.0.1" {
		t.Errorf("Target = %q, want the self-hosted 127.0.0.1 listener", report.Target)
	}
	if report.AssumptionNote != soleInitiatorAssumption {
		t.Error("AssumptionNote missing from report")
	}
	if len(report.Points) != 1 || report.Points[0].TargetRatePerSec != 150 {
		t.Fatalf("points = %+v, want one point at 150/s", report.Points)
	}
	point := report.Points[0]
	// Explicit --repeats/--warmup/--steady/--cooldown win over --quick.
	if len(point.Runs) != 2 {
		t.Fatalf("runs = %d, want 2", len(point.Runs))
	}

	if report.CPUScopeNote != cpuScopeNote {
		t.Errorf("CPUScopeNote = %q, want %q", report.CPUScopeNote, cpuScopeNote)
	}
	var means, p50s, p95s []float64
	var maxPeak, maxHWM uint64
	for i, run := range point.Runs {
		if run.RunIndex != i || run.Warmup != 0.01 || run.Steady != 0.5 || run.Cooldown != 0.01 {
			t.Errorf("run %d header = (%d, %v, %v, %v), want (%d, 0.01, 0.5, 0.01)", i, run.RunIndex, run.Warmup, run.Steady, run.Cooldown, i)
		}
		if run.ObservedAttemptsClean != 0 || run.MissingAttemptsClean != int64(run.GeneratorNClean) {
			t.Errorf("run %d: observed clean %d missing clean %d generator clean %d, want 0 and generator clean", i, run.ObservedAttemptsClean, run.MissingAttemptsClean, run.GeneratorNClean)
		}
		if run.RingPollIntervalMS != 1 || run.RingPollsPerSec != 5/run.SteadyMeasuredSeconds {
			t.Errorf("run %d: ring poll interval %d ms, polls/s %v, want 1 and %v", i, run.RingPollIntervalMS, run.RingPollsPerSec, 5/run.SteadyMeasuredSeconds)
		}
		if run.DecodeErrorsDelta != 0 || run.RingReadErrorsDelta != 0 {
			t.Errorf("run %d: error deltas = (%d, %d), want 0", i, run.DecodeErrorsDelta, run.RingReadErrorsDelta)
		}
		checkThroughput(t, run, 150)
		checkRunSamples(t, run)
		means = append(means, run.AgentProcessCPUPctMean)
		p50s = append(p50s, run.AgentProcessCPUPctP50)
		p95s = append(p95s, run.AgentProcessCPUPctP95)
		maxPeak = max(maxPeak, run.RSSUserspacePeakBytes)
		maxHWM = max(maxHWM, run.VmHWMBytes)
	}
	if point.AgentProcessCPUPctMeanRunMedian != medianFloat64(means) || point.AgentProcessCPUPctP50RunMedian != medianFloat64(p50s) || point.AgentProcessCPUPctP95RunMedian != medianFloat64(p95s) {
		t.Errorf("run medians = (%v, %v, %v), want medians of %v, %v, %v",
			point.AgentProcessCPUPctMeanRunMedian, point.AgentProcessCPUPctP50RunMedian, point.AgentProcessCPUPctP95RunMedian, means, p50s, p95s)
	}
	if report.LossTolerance == nil || *report.LossTolerance != 3 {
		t.Errorf("report loss_tolerance = %v, want 3", report.LossTolerance)
	}
	if point.NoUnexplainedLossSupported {
		t.Error("point flag true although every scripted run has loss")
	}
	var attempts []float64
	allOn := true
	for _, run := range point.Runs {
		attempts = append(attempts, run.AchievedAttemptsPerSec)
		allOn = allOn && run.OnTarget
	}
	if point.AchievedAttemptsPerSecRunMedian != medianFloat64(attempts) || point.OnTarget != allOn {
		t.Errorf("point median %v on_target %v, want %v and %v", point.AchievedAttemptsPerSecRunMedian, point.OnTarget, medianFloat64(attempts), allOn)
	}
	if point.MaxRSSPeakBytes != maxPeak || point.VmHWMBytes != maxHWM {
		t.Errorf("rss = (max peak %d, vmhwm %d), want (%d, %d)", point.MaxRSSPeakBytes, point.VmHWMBytes, maxPeak, maxHWM)
	}
	if metricsCalls, _ := d.calls(); metricsCalls != 15 {
		t.Errorf("/metrics fetched %d times, want 15 (identity check, then 7 reads per run)", metricsCalls)
	}
}

func TestRunCardinalityPoint(t *testing.T) {
	skipIfShort(t)
	a, acceptedA := countingListener(t)
	b, acceptedB := countingListener(t)
	dead := closedAddr(t)

	pre := allCounters(map[string]uint64{"go_edge_cardinality_overflow": 4})
	post := allCounters(map[string]uint64{"go_edge_cardinality_overflow": 21})
	d := newFakeDaemon(t, script(t, "metrics", okReply(pre), okReply(post)), nil)
	client := &http.Client{Timeout: 5 * time.Second}

	res, err := runCardinalityPoint(context.Background(), client, d.URL(), os.Getpid(), 100,
		[]string{a, b, dead}, 1000, 10*time.Millisecond)
	if err != nil {
		t.Fatalf("runCardinalityPoint: %v", err)
	}
	if res.GeneratorN != 3 || res.GeneratorDialErrors != 1 {
		t.Errorf("generator = (%d attempts, %d errors), want (3, 1)", res.GeneratorN, res.GeneratorDialErrors)
	}
	if res.DeltaEdgeCardinalityOverflow != 17 {
		t.Errorf("DeltaEdgeCardinalityOverflow = %d, want 17", res.DeltaEdgeCardinalityOverflow)
	}
	if res.HoldSeconds != 0.01 {
		t.Errorf("HoldSeconds = %v, want 0.01", res.HoldSeconds)
	}
	if res.AchievedAttemptsPerSec <= 0 || res.AchievedAttemptsPerSec > 1100 {
		t.Errorf("AchievedAttemptsPerSec = %v, want in (0, 1100] (attempts over the time the dialer ran, requested 1000/s)", res.AchievedAttemptsPerSec)
	}
	if len(res.RSSUserspaceBytesSamples) == 0 {
		t.Fatal("no rss samples")
	}
	var peak uint64
	for _, rss := range res.RSSUserspaceBytesSamples {
		if rss > peak {
			peak = rss
		}
	}
	if peak == 0 || res.RSSUserspacePeakBytes != peak {
		t.Errorf("rss peak = %d, want max of %v", res.RSSUserspacePeakBytes, res.RSSUserspaceBytesSamples)
	}
	if !reflect.DeepEqual(res.MetricsPre, pre) || !reflect.DeepEqual(res.MetricsPost, post) {
		t.Errorf("metrics snapshots not reported as fetched: pre %v post %v", res.MetricsPre, res.MetricsPost)
	}
	waitAccepts(t, acceptedA, 1, "target a")
	waitAccepts(t, acceptedB, 1, "target b")
}

func TestRunCardinalityPointCanceledMidList(t *testing.T) {
	skipIfShort(t)
	dead := closedAddr(t)
	targets := make([]string, 10000)
	for i := range targets {
		targets[i] = dead
	}
	d := newFakeDaemon(t, script(t, "metrics", okReply(allCounters(nil)), okReply(allCounters(map[string]uint64{"uptime_seconds": stubDaemonUptime + 2}))), nil)
	client := &http.Client{Timeout: 5 * time.Second}

	// 10000 targets at 2000/s would take 5s; a 1.5s hold cancels the dialer
	// well before the list is exhausted.
	res, err := runCardinalityPoint(context.Background(), client, d.URL(), os.Getpid(), 100, targets, 2000, 1500*time.Millisecond)
	if err != nil {
		t.Fatalf("runCardinalityPoint: %v", err)
	}
	if res.GeneratorN == 0 || res.GeneratorN >= uint64(len(targets)) {
		t.Fatalf("GeneratorN = %d, want in (0, %d): the dialer should have been cancelled mid-list", res.GeneratorN, len(targets))
	}
	if res.GeneratorDialErrors != res.GeneratorN {
		t.Errorf("GeneratorDialErrors = %d, want %d (every dial hits a closed port and must be drained before counting)", res.GeneratorDialErrors, res.GeneratorN)
	}
}

func TestRunCardinalityPointErrors(t *testing.T) {
	client := &http.Client{Timeout: 5 * time.Second}
	target := selfTarget(t)

	t.Run("metrics unavailable", func(t *testing.T) {
		d := newFakeDaemon(t, script(t, "metrics", errReply(http.StatusServiceUnavailable)), nil)
		_, err := runCardinalityPoint(context.Background(), client, d.URL(), os.Getpid(), 100, []string{target}, 100, time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "pre metrics fetch") {
			t.Fatalf("error = %v, want pre metrics fetch error", err)
		}
	})

	t.Run("agent pid gone", func(t *testing.T) {
		skipIfShort(t)
		d := newFakeDaemon(t, script(t, "metrics", okReply(allCounters(nil))), nil)
		_, err := runCardinalityPoint(context.Background(), client, d.URL(), missingPID, 100, []string{target}, 100, time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "rss sample") {
			t.Fatalf("error = %v, want rss sample error", err)
		}
	})
}

func TestCardinalitySweepCmdReport(t *testing.T) {
	skipIfShort(t)
	fakePATH(t, map[string]string{}) // no getconf: CLK_TCK falls back to 100
	stubIdentity(t)
	target, accepted := countingListener(t)
	_, port := splitTarget(t, target)

	const windowNS = uint64(250 * time.Millisecond)
	top := func(int) fakeReply { return okReply(topBounds(5_000_000_000, 5_000_000_000+windowNS)) }
	metrics := script(t, "metrics",
		okReply(allCounters(nil)), // identity check
		okReply(allCounters(nil)),
		okReply(allCounters(nil)),
	)
	d := newFakeDaemon(t, metrics, top)
	out := filepath.Join(t.TempDir(), "card.json")

	err := runCardinalitySweepCmd(context.Background(), []string{
		"--agent-pid", strconv.Itoa(os.Getpid()),
		"--http", d.URL(),
		"--cardinalities", "1",
		"--base-port", strconv.Itoa(int(port)),
		"--num-ips", "1",
		"--hold", "10ms",
		"--out", out,
	})
	if err != nil {
		t.Fatalf("runCardinalitySweepCmd: %v", err)
	}

	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	var report cardinalitySweepReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if report.Mode != "cardinality-sweep" || report.ClkTck != defaultClkTck || report.DefaultMaxEdges != 10000 {
		t.Errorf("report header = mode %q clk %d maxEdges %d", report.Mode, report.ClkTck, report.DefaultMaxEdges)
	}
	if !report.Complete || report.Provenance.StartedAt == "" || report.Provenance.EndedAt == "" || report.Provenance.BenchConfig == nil {
		t.Errorf("report header = complete %v, provenance %+v; want complete with timestamps and bench config", report.Complete, report.Provenance)
	}
	if report.WindowSeconds != 0.25 {
		t.Errorf("WindowSeconds = %v, want 0.25 (from the daemon's window bounds)", report.WindowSeconds)
	}
	// Auto-selected rate: int(maxCardinality / windowSeconds * 1.2) + 1 = int(4.8) + 1.
	if report.ConnRatePerSec != 5 {
		t.Errorf("ConnRatePerSec = %d, want 5", report.ConnRatePerSec)
	}
	if len(report.Points) != 1 {
		t.Fatalf("points = %d, want 1", len(report.Points))
	}
	p := report.Points[0]
	if p.Cardinality != 1 || p.GeneratorN != 1 || p.GeneratorDialErrors != 0 {
		t.Errorf("point = cardinality %d, generator %d, errors %d; want 1, 1, 0", p.Cardinality, p.GeneratorN, p.GeneratorDialErrors)
	}
	fc := report.FlatteningCheck
	if fc.Applicable || fc.RSSAtHighestBytes != p.RSSUserspacePeakBytes {
		t.Errorf("flattening check = %+v, want not applicable with highest = %d", fc, p.RSSUserspacePeakBytes)
	}
	waitAccepts(t, accepted, 1, "base-port listener")
}

func TestCardinalitySweepCmdDestinationSpace(t *testing.T) {
	stubIdentity(t)
	top := func(int) fakeReply { return okReply(topBody(1_000)) }
	d := newFakeDaemon(t, script(t, "metrics", okReply(allCounters(nil))), top)
	err := runCardinalitySweepCmd(context.Background(), []string{
		"--agent-pid", strconv.Itoa(os.Getpid()),
		"--http", d.URL(),
		"--cardinalities", "2",
		"--base-port", "65535",
		"--num-ips", "1",
		"--rate", "1000",
		"--out", filepath.Join(t.TempDir(), "unused.json"),
	})
	if err == nil || !strings.Contains(err.Error(), "exceeds available destination space 1") {
		t.Fatalf("error = %v, want destination space error", err)
	}
}

// --target localhost:N must be dialed and matched by its numeric address,
// and the report must carry that numeric form.
func TestRateSweepCmdNormalizesTarget(t *testing.T) {
	skipIfShort(t)
	shortPhases(t)
	fastSequence(t)
	fakePATH(t, map[string]string{})
	stubIdentity(t)
	listener, _ := countingListener(t)
	_, port := splitTarget(t, listener)
	numeric := fmt.Sprintf("127.0.0.1:%d", port)

	top := func(int) fakeReply { return okReply(topBody(1_000)) }
	d := newFakeDaemon(t, risingMetrics, top)
	out := filepath.Join(t.TempDir(), "rate.json")
	useTempCommandLedger(t)

	err := runRateSweepCmd(context.Background(), []string{
		"--agent-pid", strconv.Itoa(os.Getpid()),
		"--http", d.URL(),
		"--target", fmt.Sprintf("localhost:%d", port),
		"--rates", "100", "--repeats", "1",
		"--warmup", "10ms", "--steady", "300ms", "--cooldown", "10ms",
		"--out", out,
	})
	if err != nil {
		t.Fatalf("runRateSweepCmd: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	var report rateSweepReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if report.Target != numeric {
		t.Errorf("report.Target = %q, want %q", report.Target, numeric)
	}
}

func TestRateSweepCmdRejectsBadTargetAndAgent(t *testing.T) {
	stubIdentity(t)
	top := func(int) fakeReply { return okReply(topBody(1_000)) }
	healthy := func(int) fakeReply { return okReply(allCounters(nil)) }
	args := func(d *fakeDaemon, extra ...string) []string {
		return append([]string{"--agent-pid", "1", "--http", d.URL(), "--out", filepath.Join(t.TempDir(), "x.json")}, extra...)
	}

	t.Run("ipv6 target", func(t *testing.T) {
		d := newFakeDaemon(t, healthy, top)
		err := runRateSweepCmd(context.Background(), args(d, "--target", "[::1]:9000"))
		if err == nil || !strings.Contains(err.Error(), "--target") {
			t.Fatalf("error = %v, want a --target error", err)
		}
	})
	t.Run("wrong process", func(t *testing.T) {
		agentProc.comm = func(int) (string, error) { return "sudo", nil }
		d := newFakeDaemon(t, healthy, top)
		err := runRateSweepCmd(context.Background(), args(d))
		if err == nil || !strings.Contains(err.Error(), "pgrep -x pathpulse") {
			t.Fatalf("error = %v, want the pgrep hint", err)
		}
	})
}

// checkThroughput verifies the achieved-load labels follow the measured
// steady seconds, which are at least the configured steady phase.
func checkThroughput(t *testing.T, res runResult, target int) {
	t.Helper()
	if res.SteadyMeasuredSeconds < res.Steady {
		t.Errorf("SteadyMeasuredSeconds = %v below the configured %v", res.SteadyMeasuredSeconds, res.Steady)
	}
	// The CPU span lies inside the span between the inner /metrics reads, which
	// the cost calibration's events are counted over.
	if res.CPUBracketSeconds < res.Steady || res.InnerBracketSeconds < res.CPUBracketSeconds {
		t.Errorf("CPU bracket %v and inner bracket %v around a steady phase of %v", res.CPUBracketSeconds, res.InnerBracketSeconds, res.Steady)
	}
	if want := float64(res.GeneratorN) / res.SteadyMeasuredSeconds; res.AchievedAttemptsPerSec != want {
		t.Errorf("AchievedAttemptsPerSec = %v, want generator_n / steady_measured_seconds = %v", res.AchievedAttemptsPerSec, want)
	}
	if want := float64(res.GeneratorN-res.GeneratorDialErrors) / res.SteadyMeasuredSeconds; res.AchievedSuccessfulPerSec != want {
		t.Errorf("AchievedSuccessfulPerSec = %v, want %v", res.AchievedSuccessfulPerSec, want)
	}
	if res.TopPollIntervalMS != float64(topSamplerPollInterval.Milliseconds()) {
		t.Errorf("TopPollIntervalMS = %v, want %v", res.TopPollIntervalMS, topSamplerPollInterval.Milliseconds())
	}
}

// The dialer stops when its list runs out, so the achieved rate is judged
// over the time it actually ran, not the whole hold.
func TestRunCardinalityPointListExhaustedEarly(t *testing.T) {
	skipIfShort(t)
	a, _ := countingListener(t)
	targets := make([]string, 50)
	for i := range targets {
		targets[i] = a
	}
	d := newFakeDaemon(t, script(t, "metrics", okReply(allCounters(nil)), okReply(allCounters(map[string]uint64{"uptime_seconds": stubDaemonUptime + 2}))), nil)
	client := &http.Client{Timeout: 5 * time.Second}

	// 50 targets at 500/s take 0.1s; the hold lasts over a second.
	res, err := runCardinalityPoint(context.Background(), client, d.URL(), os.Getpid(), 100, targets, 500, 1200*time.Millisecond)
	if err != nil {
		t.Fatalf("runCardinalityPoint: %v", err)
	}
	if res.GeneratorN != 50 {
		t.Fatalf("GeneratorN = %d, want 50", res.GeneratorN)
	}
	if res.AchievedAttemptsPerSec < 250 || res.AchievedAttemptsPerSec > 600 {
		t.Errorf("AchievedAttemptsPerSec = %v, want near the 500/s request, not 50 / hold", res.AchievedAttemptsPerSec)
	}
}

// checkObserverFields verifies the observer, CPU baseline, poll-count and
// uptime fields of a run whose fake daemon served topCalls /top reads (the
// Prime plus every Poll).
func checkObserverFields(t *testing.T, res runResult, topCalls int) {
	t.Helper()
	if res.ObserverConnects < 0 {
		t.Errorf("ObserverConnects = %d, want non-negative", res.ObserverConnects)
	}
	if want := float64(res.HookGap+res.ObserverConnects) + res.IdleBackgroundConnectsEstimate; res.MissedHookEstimate != want {
		t.Errorf("MissedHookEstimate = %v, want hook_gap + observer_connects + idle estimate = %v", res.MissedHookEstimate, want)
	}
	for name, v := range map[string]float64{"idle": res.AgentProcessCPUPctIdle, "observer only": res.AgentProcessCPUPctObserverOnly} {
		if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
			t.Errorf("%s cpu = %v, want a finite non-negative value", name, v)
		}
	}
	if res.TopPolls != topCalls-1 || res.TopPolls < 1 {
		t.Errorf("TopPolls = %d, want %d (top reads less the prime)", res.TopPolls, topCalls-1)
	}
	if res.AgentUptimeSeconds != stubDaemonUptime {
		t.Errorf("AgentUptimeSeconds = %d, want %d", res.AgentUptimeSeconds, stubDaemonUptime)
	}
}

// With the observer window on, /top is polled with no generator running and
// the window's CPU is reported; the observer's connects are counted.
func TestRunRatePointObserverWindow(t *testing.T) {
	skipIfShort(t)
	fastSequence(t)
	observerDuration = 400 * time.Millisecond
	fakePATH(t, map[string]string{})
	target := selfTarget(t)
	host, port := splitTarget(t, target)

	top := func(int) fakeReply { return okReply(topBody(1_000, rankedEdge(host, port, 1, 0))) }
	d := newFakeDaemon(t, risingMetrics, top)

	res, err := runRatePoint(context.Background(), quickRateConfig(d, target), 100, 0, target)
	if err != nil {
		t.Fatalf("runRatePoint: %v", err)
	}
	_, topCalls := d.calls()
	// 400ms at 100ms is about 4 polls before the steady phase starts.
	if topCalls < res.TopPolls+1+3 {
		t.Errorf("top reads = %d with %d steady polls, want at least 3 more from the observer window", topCalls, res.TopPolls)
	}
	if res.AgentProcessCPUPctObserverOnly < 0 || math.IsNaN(res.AgentProcessCPUPctObserverOnly) {
		t.Errorf("observer-only cpu = %v", res.AgentProcessCPUPctObserverOnly)
	}
}

func TestCountingClientCountsDials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "{}") }))
	defer srv.Close()
	client, counter, closeIdle := newCountingClient(time.Second)
	get := func() {
		resp, err := client.Get(srv.URL)
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		drainAndClose(resp.Body)
	}
	get()
	get()
	if got := counter.Count(); got != 1 {
		t.Errorf("dials after two sequential requests = %d, want 1 (connection reused)", got)
	}
	closeIdle()
	get()
	if got := counter.Count(); got != 2 {
		t.Errorf("dials after closing idle connections = %d, want 2", got)
	}
}

// A daemon that ignores ?sync=1, or answers 503, must fail the run at the
// first read instead of measuring against lagging counters.
func TestRunRatePointSyncFailures(t *testing.T) {
	skipIfShort(t)
	tests := []struct {
		name     string
		unsynced bool
		metrics  func(int) fakeReply
		wantErr  string
	}{
		{name: "no synced header", unsynced: true, metrics: constMetrics, wantErr: syncedHeader},
		{name: "503", metrics: func(int) fakeReply { return errReply(http.StatusServiceUnavailable) }, wantErr: "status 503"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fastSequence(t)
			fakePATH(t, map[string]string{})
			target := selfTarget(t)
			d := newFakeDaemon(t, tt.metrics, func(int) fakeReply { return okReply(topBody(1_000)) })
			d.unsynced = tt.unsynced
			_, err := runRatePoint(context.Background(), quickRateConfig(d, target), 100, 0, target)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("runRatePoint error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

// An unsynced /api/v1/top reply must also fail the run.
func TestRunRatePointUnsyncedTop(t *testing.T) {
	skipIfShort(t)
	fastSequence(t)
	fakePATH(t, map[string]string{})
	target := selfTarget(t)
	d := newFakeDaemon(t, risingMetrics, func(int) fakeReply { return okReply(topBody(1_000)) })
	d.topUnsynced = true
	_, err := runRatePoint(context.Background(), quickRateConfig(d, target), 100, 0, target)
	if err == nil || !strings.Contains(err.Error(), syncedHeader) {
		t.Fatalf("runRatePoint error = %v, want containing %q", err, syncedHeader)
	}
}

// A daemon missing any of the new keys must fail the run, whichever stage
// reads it first.
func TestRunRatePointMissingNewKeys(t *testing.T) {
	skipIfShort(t)
	for _, key := range []string{"go_decode_errors", "go_ring_read_errors", "go_ring_polls", "ring_poll_interval_ms"} {
		t.Run(key, func(t *testing.T) {
			fastSequence(t)
			fakePATH(t, map[string]string{})
			target := selfTarget(t)
			metrics := func(call int) fakeReply {
				m := allCounters(map[string]uint64{"bpf_connect_started_emitted": 10 * uint64(min(call, 3))})
				delete(m, key)
				return okReply(m)
			}
			d := newFakeDaemon(t, metrics, func(int) fakeReply { return okReply(topBody(1_000)) })
			_, err := runRatePoint(context.Background(), quickRateConfig(d, target), 100, 0, target)
			if err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("runRatePoint error = %v, want containing %q", err, key)
			}
		})
	}
}

// A repeat waits out the census settle after its generator drains, then records
// how long it waited.
func TestRunRatePointSettlesBeforeTheClosingCensus(t *testing.T) {
	skipIfShort(t)
	fastSequence(t)
	fakePATH(t, map[string]string{})
	target := selfTarget(t)
	d := newFakeDaemon(t, risingMetrics, func(int) fakeReply { return okReply(topBody(1_000)) })
	fake := &settleFake{ns: uint64(time.Second)}
	cfg := quickRateConfig(d, target)
	cfg.settleClock = fake.clock()

	res, err := runRatePoint(context.Background(), cfg, 200, 0, target)
	if err != nil {
		t.Fatalf("runRatePoint: %v", err)
	}
	if !slices.Equal(fake.sleeps, []time.Duration{censusSettle}) {
		t.Errorf("settle sleeps = %v, want [%v]", fake.sleeps, censusSettle)
	}
	if res.CensusSettleMS == nil || *res.CensusSettleMS != minCensusSettleMS || res.LoadDrained != res.GeneratorDrained || !res.LoadDrained {
		t.Errorf("settle %v, load drained %v, generator drained %v", res.CensusSettleMS, res.LoadDrained, res.GeneratorDrained)
	}
}
