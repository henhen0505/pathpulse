package main

// ground-truth: a closed-load run against an already-running daemon that joins
// the daemon's live stream to the generator's own dial records and writes the
// ground_truth section (groundtruth.go). It is a diagnostic: it never feeds a
// claim.
//
// It is also the live negative control for the checker. The pre-fix agent
// (commit 76350ba) lost 680 and 548 outcomes at closed load with 0 counted
// losses, so against it the completeness check must FAIL; a checker that
// passes there is blind. To run it:
//
//	mkdir -p /tmp/pp-prefix
//	git worktree add ../../pp-prefix 76350ba
//	(cd ../../pp-prefix/pathpulse && CGO_ENABLED=0 go build -trimpath -o /tmp/pp-prefix/pathpulse ./cmd/pathpulse)
//	sudo /tmp/pp-prefix/pathpulse run --socket /tmp/pp-prefix/pp.sock --http 127.0.0.1:7791 &
//	sudo ./bin/pathpulse-bench ground-truth --agent-pid "$(pgrep -nx pathpulse)" \
//	    --http http://127.0.0.1:7791 --daemon-socket /tmp/pp-prefix/pp.sock --workers 32 --duration 30s
//
// The binary must be named "pathpulse": the identity check matches the comm.
// The pre-fix agent has no census and no stale_outcome_lost or
// insert_fail_e2big counters; the run records those terms as missing and
// counts them 0, which is exactly the pre-fix state. Run the same command
// against the fixed agent for the post-fix reading.
//
// The exit status is non-zero unless the status is pass and the completeness
// check passes, so the expected pre-fix result is a non-zero exit with the
// report's completeness section failed. The run is judged as a closed load
// (gtCompleteness with kindClosedBlock); a loss term the agent lacks counts 0.

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	groundTruthSchemaVersion = 3
	gtDefaultDialCap         = 1 << 20 // 24 MiB of records
	gtDefaultMaxEvents       = 4 << 20
)

type groundTruthConfig struct {
	AgentPID     int
	MetricsAddr  string
	DaemonSocket string
	Workers      int
	NumIPs       int
	Duration     time.Duration
	DialCap      int
	MaxEvents    int
	Comm         string
	ClkTck       int64
	Out          string
	InstanceType string
	Provenance   provenance
	// censusFor returns the census source for a socket path; nil means the live one.
	censusFor func(socketPath string) censusSource
	// settleClock is the clock the closing census settles on; the zero value
	// records no settle.
	settleClock settleClock
}

type groundTruthReport struct {
	reportHeader
	SchemaVersion int    `json:"schema_version"`
	Mode          string `json:"mode"`
	AgentPID      int    `json:"agent_pid"`
	GeneratedAt   string `json:"generated_at"`
	Target        string `json:"target"`
	Workers       int    `json:"workers"`
	// Diagnostic is always true: this run tolerates counters a pre-fix agent
	// lacks, so its result is a negative-control reading, never a claim input.
	Diagnostic bool `json:"diagnostic"`

	Attempts   uint64  `json:"generator_attempts"`
	DialErrors uint64  `json:"generator_dial_errors"`
	Preconnect uint64  `json:"generator_preconnect_errors"`
	DialSecs   float64 `json:"dial_seconds"`

	MetricsPre  map[string]uint64 `json:"metrics_pre"`
	MetricsPost map[string]uint64 `json:"metrics_post"`
	accountingEvidence

	GroundTruth  *groundTruthResult   `json:"ground_truth"`
	Completeness gtCompletenessRecord `json:"completeness"`
	Pass         bool                 `json:"pass"`
}

// settled is whether the closing census was read at least the settle after the
// load drained, which the census needs to see the load's last connects.
func (r groundTruthReport) settled() bool {
	return r.CensusSettleMS != nil && *r.CensusSettleMS >= minCensusSettleMS && r.LoadDrained
}

// gtCompletenessRecord is the run's completeness check as a closed load: the
// terms it read (missing ones counted 0) and which of them were missing.
type gtCompletenessRecord struct {
	Pass    bool     `json:"pass"`
	Detail  []string `json:"detail"`
	Terms   gtTerms  `json:"terms"`
	Missing []string `json:"missing_terms"`
}

// closedLoopMeasures reads the completeness terms of a bracket from its
// /metrics snapshots and dead-entry join. A term that cannot be read is absent.
func closedLoopMeasures(pre, post map[string]uint64, dead *deadJoinResult) map[string]int64 {
	m := map[string]int64{}
	for _, name := range []string{statStartedReserveFail, statOutcomeDropped, statStaleOutcomeLost, statInsertFailE2big} {
		if d, err := counterDelta(pre, post, metricsStatPrefix+name); err == nil {
			m[name] = d
		}
	}
	if d, err := counterDelta(pre, post, "go_queue_overflow"); err == nil {
		m[itemQueueOverflow] = d
	}
	if dead != nil && dead.Status == deadJoinOK {
		m[itemDeadUnclaimed] = int64(dead.DeadUnclaimed)
	}
	return m
}

func runGroundTruthCmd(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("ground-truth", flag.ContinueOnError)
	agentPID := flags.Int("agent-pid", 0, "PID of the running `pathpulse run` daemon (required)")
	metricsAddr := flags.String("http", "http://127.0.0.1:7780", "pathpulse run's HTTP base URL")
	daemonSocket := flags.String("daemon-socket", "", "the daemon's --socket path: the live stream and the census are read on it (required)")
	workers := flags.Int("workers", 32, "closed-load worker goroutines")
	numIPs := flags.Int("num-ips", 1, "loopback addresses dialed (127.0.0.1..N)")
	duration := flags.Duration("duration", 20*time.Second, "how long the load runs")
	dialCap := flags.Int("max-dial-records", gtDefaultDialCap, "dial records kept (24 bytes each); more dials than this mark the run truncated")
	maxEvents := flags.Int("max-events", gtDefaultMaxEvents, "stream events buffered; more mark the run truncated")
	instanceType := flags.String("instance-type", "", "instance type of this host, recorded verbatim in the report provenance")
	out := flags.String("out", "", "output JSON path (default: pathpulse-bench-ground-truth-<timestamp>.json)")
	const usage = "usage: pathpulse-bench ground-truth --agent-pid PID --daemon-socket path [--http url] [--workers N] [--num-ips N] [--duration d] [--max-dial-records N] [--max-events N] [--instance-type s] [--out path]"
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%s: %w", usage, err)
	}
	switch {
	case *agentPID <= 0:
		return fmt.Errorf("%s: --agent-pid is required", usage)
	case *daemonSocket == "":
		return fmt.Errorf("%s: --daemon-socket is required", usage)
	case *workers < 1 || *workers > maxWorkers:
		return fmt.Errorf("--workers: %d is outside 1..%d", *workers, maxWorkers)
	case *duration < time.Second:
		return fmt.Errorf("--duration: %v is below 1s", *duration)
	case *dialCap < 1 || *maxEvents < 1:
		return fmt.Errorf("--max-dial-records and --max-events must be at least 1")
	}
	if err := requireClocksource(readSysfs); err != nil {
		return err
	}
	if err := requireDaemonEndpoint(*metricsAddr); err != nil {
		return err
	}
	base := strings.TrimRight(*metricsAddr, "/")
	clkTck := detectClkTck()
	client := &http.Client{Timeout: 5 * time.Second}
	daemonMetrics, err := verifyAgent(client, base, *agentPID, clkTck)
	if err != nil {
		return err
	}
	comm, err := selfComm()
	if err != nil {
		return fmt.Errorf("reading own comm: %w", err)
	}
	target, stopTarget, err := startSelfTargetIPs(*numIPs)
	if err != nil {
		return fmt.Errorf("starting self-target listener: %w", err)
	}
	defer func() { _ = stopTarget() }()
	if err := rejectDaemonTarget(target, base); err != nil {
		return err
	}
	if *out == "" {
		*out = fmt.Sprintf("pathpulse-bench-ground-truth-%s.json", time.Now().Format("20060102-150405"))
	}
	benchConfig := map[string]any{
		"workers": *workers, "num_ips": *numIPs, "duration_seconds": duration.Seconds(), "http": base,
		"daemon_socket": *daemonSocket, "max_dial_records": *dialCap, "max_events": *maxEvents, "target": target,
	}
	cfg := groundTruthConfig{
		AgentPID: *agentPID, MetricsAddr: base, DaemonSocket: *daemonSocket, Workers: *workers, NumIPs: *numIPs,
		Duration: *duration, DialCap: *dialCap, MaxEvents: *maxEvents, Comm: comm, ClkTck: clkTck, Out: *out,
		InstanceType: *instanceType,
		settleClock:  liveSettleClock(),
		Provenance:   collectProvenance(liveProvenance, *agentPID, daemonMetrics, *instanceType, benchConfig),
	}
	rep, err := runGroundTruth(ctx, cfg, target)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "pathpulse-bench: wrote %s\n", cfg.Out)
	gt := rep.GroundTruth
	fmt.Fprintf(os.Stderr, "pathpulse-bench: ground truth %s: failures %v, inputs missing %v; connects %d, successes %d, started without outcome %d, outcomes without started %d, neither %d\n",
		gt.Status, gt.Failures, gt.InputsMissing, gt.ConnectCalls, gt.DialSuccesses, gt.StartedUnlinked, gt.OutcomesUnlinked, gt.NeitherEvent)
	if !rep.Completeness.Pass {
		fmt.Fprintf(os.Stderr, "pathpulse-bench: completeness failed: %s\n", strings.Join(rep.Completeness.Detail, "; "))
	}
	if msg := subscriberDropsNotice(gt, "lower --workers (the default is set from the VM pilot)"); msg != "" {
		fmt.Fprintf(os.Stderr, "pathpulse-bench: %s\n", msg)
	}
	if !rep.settled() {
		fmt.Fprintf(os.Stderr, "pathpulse-bench: the closing census was not taken at least %d ms after the load drained\n", minCensusSettleMS)
	}
	if !rep.Pass {
		return fmt.Errorf("ground truth status is %s, completeness pass is %v, census settled is %v", gt.Status, rep.Completeness.Pass, rep.settled())
	}
	return nil
}

// runGroundTruth runs the closed load against target (the self-target's
// 127.0.0.1 address) and returns the report, already written to cfg.Out.
func runGroundTruth(ctx context.Context, cfg groundTruthConfig, target string) (groundTruthReport, error) {
	if err := refuseExistingOutput(cfg.Out); err != nil {
		return groundTruthReport{}, err
	}
	targets, err := closedTargets(target, cfg.NumIPs)
	if err != nil {
		return groundTruthReport{}, err
	}
	client, benchConns, closeIdle := newCountingClient(5 * time.Second)
	defer closeIdle()
	fetch := func() (map[string]uint64, error) { return fetchMetrics(client, cfg.MetricsAddr) }

	census := liveCensusSource(cfg.DaemonSocket)
	if cfg.censusFor != nil {
		census = cfg.censusFor(cfg.DaemonSocket)
	}
	var evidence accountingEvidence
	evidence.CensusPre = census.pre(ctx)
	pre, err := fetch()
	if err != nil {
		return groundTruthReport{}, fmt.Errorf("pre metrics fetch: %w", err)
	}
	sess := startGTSession(ctx, gtOptions{
		Socket: cfg.DaemonSocket, Comm: cfg.Comm, Targets: targets,
		DialCap: cfg.DialCap, MaxEvents: cfg.MaxEvents, Diagnostic: true,
		BenchConnects: benchConns.Count, DaemonEndpoint: daemonEndpoint(cfg.MetricsAddr),
	}, fetch)
	defer sess.abort()
	if err := sess.Err(); err != nil {
		return groundTruthReport{}, fmt.Errorf("live stream: %w", err)
	}

	load := newClosedLoopDialer(targets, cfg.Workers)
	load.log = sess.Log()
	t0 := time.Now()
	stop := load.Start(ctx)
	defer stop()
	select {
	case <-time.After(cfg.Duration):
	case <-ctx.Done():
		return groundTruthReport{}, ctx.Err()
	}
	stop()
	dialSeconds := time.Since(t0).Seconds()
	drained := load.Wait(5 * time.Second)
	settling := censusSettling{Clock: cfg.settleClock, DrainEndNS: cfg.settleClock.nowNS(), Drained: drained}
	stable, err := waitDrain(ctx, fetch)
	if err != nil {
		return groundTruthReport{}, err
	}
	if !stable {
		fmt.Fprintf(os.Stderr, "pathpulse-bench: WARNING: pipeline counters still changing after %v drain limit\n", drainLimit)
	}
	sess.quiesce(ctx)
	if err := settling.wait(ctx); err != nil {
		return groundTruthReport{}, err
	}
	post, err := fetch()
	if err != nil {
		return groundTruthReport{}, fmt.Errorf("post metrics fetch: %w", err)
	}
	evidence.closeAccounting(ctx, census, settling)
	counts := load.Snapshot()
	gt := sess.finish(gtFinish{
		MetricsPre: pre, MetricsPost: post, Drained: drained && stable, RunSeconds: dialSeconds,
	})
	terms, absent := gtTermsFor(kindClosedBlock, closedLoopMeasures(pre, post, evidence.DeadJoin))
	completePass, detail := gtCompleteness(kindClosedBlock, gt.counts(), terms)
	detail, absent = append([]string{}, detail...), append([]string{}, absent...)

	rep := groundTruthReport{
		reportHeader:  reportHeader{Provenance: cfg.Provenance, Complete: true},
		SchemaVersion: groundTruthSchemaVersion, Mode: "ground-truth-diagnostic", AgentPID: cfg.AgentPID,
		GeneratedAt: time.Now().Format(time.RFC3339), Target: target, Workers: cfg.Workers, Diagnostic: true,
		Attempts: counts.Attempts, DialErrors: counts.Errors, Preconnect: counts.Preconnect, DialSecs: dialSeconds,
		MetricsPre: pre, MetricsPost: post, accountingEvidence: evidence, GroundTruth: gt,
		Completeness: gtCompletenessRecord{Pass: completePass, Detail: detail, Terms: terms, Missing: absent},
	}
	rep.Pass = gt.Status == gtPass && completePass && rep.settled()
	finishProvenance(&rep.Provenance, liveProvenance)
	if err := writeFinal(cfg.Out, rep); err != nil {
		return rep, err
	}
	return rep, nil
}
