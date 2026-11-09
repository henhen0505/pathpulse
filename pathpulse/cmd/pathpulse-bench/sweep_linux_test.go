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
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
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

// TestRunRatePointAccounting pins the event-loss formula documented in
// accounting.go:
//
//	total_explained = d(bpf_ring_reserve_failed) + d(go_queue_overflow)
//	unexplained     = max(0, generator_n - observed_attempts - total_explained)
//
// with bpf_metadata_insert_fail and bpf_outcome_dropped reported but
// excluded.
func TestRunRatePointAccounting(t *testing.T) {
	skipIfShort(t)
	fakePATH(t, map[string]string{}) // no bpftool: BPF memory source is deterministic
	target := selfTarget(t)
	host, port := splitTarget(t, target)

	pre := allCounters(map[string]uint64{
		"bpf_ring_reserve_failed":  10,
		"go_queue_overflow":        5,
		"bpf_metadata_insert_fail": 3,
		"bpf_outcome_dropped":      7,
		"go_events_processed":      1000,
	})
	post := allCounters(map[string]uint64{
		"bpf_ring_reserve_failed":  13,
		"go_queue_overflow":        9,
		"bpf_metadata_insert_fail": 100,
		"bpf_outcome_dropped":      50,
		"go_events_processed":      9000,
	})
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
	d := newFakeDaemon(t, script(t, "metrics", okReply(pre), okReply(post)), top)

	res, err := runRatePoint(context.Background(), quickRateConfig(d, target), 200, 2, target)
	if err != nil {
		t.Fatalf("runRatePoint: %v", err)
	}

	metricsCalls, topCalls := d.calls()
	if metricsCalls != 2 {
		t.Errorf("/metrics fetched %d times, want 2 (pre and post)", metricsCalls)
	}
	if topCalls < 2 {
		t.Fatalf("/api/v1/top fetched %d times, want Prime plus at least one Poll", topCalls)
	}

	if res.RunIndex != 2 || res.Warmup != 0.02 || res.Steady != 0.5 || res.Cooldown != 0.02 {
		t.Errorf("run header = (%d, %v, %v, %v), want (2, 0.02, 0.5, 0.02)", res.RunIndex, res.Warmup, res.Steady, res.Cooldown)
	}
	if res.GeneratorDialErrors != 0 {
		t.Errorf("GeneratorDialErrors = %d against the self target, want 0", res.GeneratorDialErrors)
	}
	if res.ObservedAttempts != observed {
		t.Errorf("ObservedAttempts = %d, want %d", res.ObservedAttempts, observed)
	}

	wantDeltas := [4]int64{3, 97, 4, 43}
	gotDeltas := [4]int64{res.DeltaRingReserveFailed, res.DeltaMetadataInsertFail, res.DeltaGoQueueOverflow, res.DeltaOutcomeDropped}
	if gotDeltas != wantDeltas {
		t.Errorf("deltas (ring, meta, queue, outcome) = %v, want %v", gotDeltas, wantDeltas)
	}
	if res.TotalExplained != 3+4 {
		t.Errorf("TotalExplained = %d, want 7 (ring + queue only)", res.TotalExplained)
	}

	if res.GeneratorN <= observed+7 {
		t.Fatalf("GeneratorN = %d; too few attempts at 200/s to check the unclamped formula", res.GeneratorN)
	}
	if want := int64(res.GeneratorN) - observed - 7; res.Unexplained != want {
		t.Errorf("Unexplained = %d, want generator_n(%d) - observed(%d) - explained(7) = %d", res.Unexplained, res.GeneratorN, observed, want)
	}
	if res.ContaminationWarning {
		t.Error("ContaminationWarning set with observed < generator_n")
	}
	if !reflect.DeepEqual(res.MetricsPre, pre) || !reflect.DeepEqual(res.MetricsPost, post) {
		t.Errorf("metrics snapshots not reported as fetched: pre %v post %v", res.MetricsPre, res.MetricsPost)
	}
	checkRunSamples(t, res)
}

func TestRunRatePointContamination(t *testing.T) {
	skipIfShort(t)
	fakePATH(t, map[string]string{})
	target := selfTarget(t)
	host, port := splitTarget(t, target)

	same := allCounters(map[string]uint64{"bpf_ring_reserve_failed": 2, "go_queue_overflow": 2})
	top := func(call int) fakeReply {
		if call == 0 {
			return okReply(topBody(1_000))
		}
		// Far more attempts to our destination than we could have made.
		return okReply(topBody(1_000, rankedEdge(host, port, 99, 1_000_000)))
	}
	d := newFakeDaemon(t, script(t, "metrics", okReply(same), okReply(same)), top)

	res, err := runRatePoint(context.Background(), quickRateConfig(d, target), 200, 0, target)
	if err != nil {
		t.Fatalf("runRatePoint: %v", err)
	}
	if res.ObservedAttempts != 1_000_000 {
		t.Fatalf("ObservedAttempts = %d, want 1000000", res.ObservedAttempts)
	}
	if !res.ContaminationWarning {
		t.Error("ContaminationWarning not set with observed > generator_n")
	}
	if res.TotalExplained != 0 {
		t.Errorf("TotalExplained = %d, want 0", res.TotalExplained)
	}
	if res.Unexplained != 0 {
		t.Errorf("Unexplained = %d, want 0 (clamped)", res.Unexplained)
	}
}

// A failed /api/v1/top poll must fail the run, not silently undercount
// observed_attempts (which would inflate unexplained loss).
func TestRunRatePointTopPollFailure(t *testing.T) {
	skipIfShort(t)
	fakePATH(t, map[string]string{})
	target := selfTarget(t)
	top := func(call int) fakeReply {
		if call == 0 {
			return okReply(topBody(1_000))
		}
		return errReply(http.StatusServiceUnavailable)
	}
	// Only the pre-window /metrics fetch is scripted: the run must stop
	// before the post-window fetch.
	d := newFakeDaemon(t, script(t, "metrics", okReply(map[string]uint64{})), top)

	_, err := runRatePoint(context.Background(), quickRateConfig(d, target), 100, 0, target)
	if err == nil || !strings.Contains(err.Error(), "top sample") {
		t.Fatalf("runRatePoint error = %v, want a top sample error", err)
	}
}

// The agent exiting mid-run must fail the run rather than report the dead
// process's frozen counters.
func TestRunRatePointAgentExits(t *testing.T) {
	skipIfShort(t)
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
	d := newFakeDaemon(t, script(t, "metrics", okReply(map[string]uint64{})), top)
	cfg := quickRateConfig(d, target)
	cfg.AgentPID = agent.Process.Pid

	_, err := runRatePoint(context.Background(), cfg, 100, 0, target)
	if err == nil || !strings.Contains(err.Error(), "cpu sample") {
		t.Fatalf("runRatePoint error = %v, want a cpu sample error", err)
	}
}

func TestRunRatePointNoSamples(t *testing.T) {
	target := selfTarget(t)
	healthyTop := func(int) fakeReply { return okReply(topBody(1_000)) }
	d := newFakeDaemon(t, script(t, "metrics", okReply(map[string]uint64{}), okReply(map[string]uint64{})), healthyTop)
	cfg := quickRateConfig(d, target)
	cfg.Steady = 0

	_, err := runRatePoint(context.Background(), cfg, 100, 0, target)
	if err == nil || !strings.Contains(err.Error(), "no samples") {
		t.Fatalf("runRatePoint error = %v, want a no samples error", err)
	}
}

func TestRunRatePointSetupErrors(t *testing.T) {
	target := selfTarget(t)
	down := httptest.NewServer(http.NotFoundHandler())
	downURL := down.URL
	down.Close()

	healthyTop := func(int) fakeReply { return okReply(topBody(1_000)) }
	healthyMetrics := func(int) fakeReply { return okReply(map[string]uint64{}) }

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
		{name: "daemon not running", addr: downURL, wantErr: "pre-window metrics fetch"},
		{name: "metrics unavailable", metrics: func(int) fakeReply { return errReply(http.StatusServiceUnavailable) }, top: healthyTop, wantErr: "pre-window metrics fetch"},
		{name: "agent pid gone", metrics: healthyMetrics, top: healthyTop, pid: missingPID, wantErr: "priming cpu sampler"},
		{name: "top unavailable", metrics: healthyMetrics, top: func(int) fakeReply { return errReply(http.StatusServiceUnavailable) }, wantErr: "priming top sampler"},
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
	fakePATH(t, map[string]string{}) // no getconf (CLK_TCK falls back to 100), no bpftool
	stubIdentity(t)

	// Call 0 is the identity check. bpf_ring_reserve_failed then rises by 1
	// between every pre/post pair (calls 1,2 and 3,4).
	metrics := func(call int) fakeReply {
		return okReply(allCounters(map[string]uint64{"bpf_ring_reserve_failed": uint64(call)}))
	}
	top := func(int) fakeReply { return okReply(topBody(1_000)) }
	d := newFakeDaemon(t, metrics, top)
	out := filepath.Join(t.TempDir(), "rate.json")

	err := runRateSweepCmd(context.Background(), []string{
		"--agent-pid", strconv.Itoa(os.Getpid()),
		"--http", d.URL() + "/",
		"--rates", "150",
		"--repeats", "2",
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
		if run.DeltaRingReserveFailed != 1 || run.TotalExplained != 1 {
			t.Errorf("run %d: ring delta %d, total explained %d, want 1 and 1", i, run.DeltaRingReserveFailed, run.TotalExplained)
		}
		if run.ObservedAttempts != 0 || run.Unexplained != int64(run.GeneratorN)-1 {
			t.Errorf("run %d: observed %d unexplained %d generator %d, want 0 and generator-1", i, run.ObservedAttempts, run.Unexplained, run.GeneratorN)
		}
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
	if point.MaxRSSPeakBytes != maxPeak || point.VmHWMBytes != maxHWM {
		t.Errorf("rss = (max peak %d, vmhwm %d), want (%d, %d)", point.MaxRSSPeakBytes, point.VmHWMBytes, maxPeak, maxHWM)
	}
	if metricsCalls, _ := d.calls(); metricsCalls != 5 {
		t.Errorf("/metrics fetched %d times, want 5 (identity check, then pre and post per run)", metricsCalls)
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
	if want := float64(res.GeneratorN) / res.HoldSeconds; res.AchievedAttemptsPerSec <= 0 || res.AchievedAttemptsPerSec > want {
		t.Errorf("AchievedAttemptsPerSec = %v, want in (0, %v] (attempts over elapsed dialing time)", res.AchievedAttemptsPerSec, want)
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
	fakePATH(t, map[string]string{})
	stubIdentity(t)
	listener, _ := countingListener(t)
	_, port := splitTarget(t, listener)
	numeric := fmt.Sprintf("127.0.0.1:%d", port)

	top := func(int) fakeReply { return okReply(topBody(1_000)) }
	d := newFakeDaemon(t, func(int) fakeReply { return okReply(allCounters(nil)) }, top)
	out := filepath.Join(t.TempDir(), "rate.json")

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
