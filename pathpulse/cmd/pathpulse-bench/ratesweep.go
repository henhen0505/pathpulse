package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

var defaultRates = []int{100, 250, 500, 750, 1000, 1500, 2000}
var quickRates = []int{100, 250}

// topSamplerPollInterval is deliberately faster than the 1s cpu/rss
// sampling cadence -- see its use in runRatePoint for why.
const topSamplerPollInterval = 100 * time.Millisecond

// rateSweepConfig holds everything one rate-sweep invocation needs, already
// resolved (quick-mode substitution applied) so runRatePoint never has to
// re-derive it.
type rateSweepConfig struct {
	AgentPID    int
	MetricsAddr string
	Target      string
	Rates       []int
	Repeats     int
	Warmup      time.Duration
	Steady      time.Duration
	Cooldown    time.Duration
	Quick       bool
	Out         string
	// LedgerPath is the run ledger; it is required and cannot be disabled.
	LedgerPath string
	ClkTck     int64
	Comm       string // this tool's own comm, matched against the daemon's edges

	// LossTolerance is the pre-set threshold, in attempts; without it the loss
	// status is not_evaluated.
	LossTolerance    int64
	HasLossTolerance bool

	// CostCalibration makes this the BPF cost calibration run: the claim role
	// that prices the work the agent left undone. It pins the run's shape
	// (requireCostCalibration).
	CostCalibration bool
	// SelfTarget is true when the target is the listener this tool started.
	SelfTarget bool

	// InstanceType is the operator-supplied instance type, recorded verbatim.
	InstanceType string
	// Provenance is stamped into the report header.
	Provenance provenance
	// readFile reads the sysctl the loss-run precondition checks; nil means
	// os.ReadFile.
	readFile func(string) ([]byte, error)
	// runPoint runs one repeat; nil means runRatePoint.
	runPoint func(ctx context.Context, cfg rateSweepConfig, rate, runIndex int, destKey string) (runResult, error)
	// healthRead is the one-shot daemon read taken when the sweep fails; nil
	// means a /metrics fetch from MetricsAddr.
	healthRead func() error
	// DaemonSocket is the daemon's --socket path, which the census is requested
	// on. Empty records not_taken censuses, so H and R are inputs missing.
	DaemonSocket string
	// censusFor returns the census source for a socket path; nil means the
	// live one.
	censusFor func(socketPath string) censusSource
	// settleClock is the clock the closing census settles on; the zero value
	// records no settle.
	settleClock settleClock
}

func (cfg rateSweepConfig) census() censusSource {
	if cfg.censusFor != nil {
		return cfg.censusFor(cfg.DaemonSocket)
	}
	return liveCensusSource(cfg.DaemonSocket)
}

// failHealthTimeout bounds the daemon read taken on the failure path.
const failHealthTimeout = 5 * time.Second

// daemonHealth is the one-shot read of the external daemon on the failure
// path. The sweep does not stop the daemon, so this only shows whether it still
// answers.
type daemonHealth struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

func (cfg rateSweepConfig) readDaemonHealth() *daemonHealth {
	read := cfg.healthRead
	if read == nil {
		client := &http.Client{Timeout: failHealthTimeout}
		read = func() error {
			_, err := fetchMetrics(client, cfg.MetricsAddr)
			return err
		}
	}
	if err := read(); err != nil {
		return &daemonHealth{Error: err.Error()}
	}
	return &daemonHealth{OK: true}
}

func runRateSweepCmd(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("rate-sweep", flag.ContinueOnError)
	agentPID := flags.Int("agent-pid", 0, "PID of the running `pathpulse run` daemon (required)")
	metricsAddr := flags.String("http", "http://127.0.0.1:7780", "pathpulse run's HTTP base URL")
	daemonSocket := flags.String("daemon-socket", "", "the daemon's --socket path; the census (exact accounting) is requested on it. Without it H and R are recorded as inputs missing")
	target := flags.String("target", "", "TCP target ip:port to dial; if empty, pathpulse-bench starts its own accept-and-close listener on 127.0.0.1")
	ratesFlag := flags.String("rates", intsToCSV(defaultRates), "comma-separated conn/s rate points")
	repeats := flags.Int("repeats", 3, "repeats per rate point (median of per-run medians is reported)")
	warmup := flags.Duration("warmup", 5*time.Second, "warmup phase duration (unmeasured)")
	steady := flags.Duration("steady", 30*time.Second, "steady-state phase duration (measured)")
	cooldown := flags.Duration("cooldown", 5*time.Second, "cooldown phase duration (unmeasured)")
	quick := flags.Bool("quick", false, "fast correctness-check path: 2 rate points x 1 run x 5s steady, unless overridden by explicit flags above")
	lossTol := flags.Int64("loss-tolerance", 0, "pre-set loss threshold in attempts (no default; without it loss_status is not_evaluated)")
	costCalibration := flags.Bool("cost-calibration", false, "make this the BPF cost calibration run: needs kernel.bpf_stats_enabled=1, the fixed on-off rate, 3 repeats of 5s/30s/5s, the self-target, a daemon with no live subscriber, and no --quick or --loss-tolerance")
	instanceType := flags.String("instance-type", "", "instance type of this host, recorded verbatim in the report provenance")
	out := flags.String("out", "", "output JSON path (default: pathpulse-bench-rate-sweep-<timestamp>.json)")
	const usage = "usage: pathpulse-bench rate-sweep --agent-pid PID [--http url] [--daemon-socket path] [--target ip:port] [--rates csv] [--repeats N] [--warmup d] [--steady d] [--cooldown d] [--quick] [--loss-tolerance N] [--cost-calibration] [--instance-type s] [--out path]"
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%s: %w", usage, err)
	}
	if *agentPID <= 0 {
		return fmt.Errorf("%s: --agent-pid is required", usage)
	}

	if flagWasSet(flags, "loss-tolerance") && *lossTol < 0 {
		return fmt.Errorf("%s: --loss-tolerance: %d must not be negative", usage, *lossTol)
	}

	cfg := rateSweepConfig{
		AgentPID:         *agentPID,
		MetricsAddr:      strings.TrimRight(*metricsAddr, "/"),
		DaemonSocket:     *daemonSocket,
		Target:           *target,
		Repeats:          *repeats,
		Warmup:           *warmup,
		Steady:           *steady,
		Cooldown:         *cooldown,
		Quick:            *quick,
		Out:              *out,
		LedgerPath:       commandLedgerPath,
		InstanceType:     *instanceType,
		ClkTck:           detectClkTck(),
		LossTolerance:    *lossTol,
		HasLossTolerance: flagWasSet(flags, "loss-tolerance"),
		CostCalibration:  *costCalibration,
		settleClock:      liveSettleClock(),
	}

	rates, err := parseCSVInts(*ratesFlag)
	if err != nil {
		return fmt.Errorf("--rates: %w", err)
	}
	cfg.Rates = rates

	if cfg.Quick {
		if !flagWasSet(flags, "rates") {
			cfg.Rates = quickRates
		}
		if !flagWasSet(flags, "repeats") {
			cfg.Repeats = 1
		}
		if !flagWasSet(flags, "warmup") {
			cfg.Warmup = 1 * time.Second
		}
		if !flagWasSet(flags, "steady") {
			cfg.Steady = 5 * time.Second
		}
		if !flagWasSet(flags, "cooldown") {
			cfg.Cooldown = 1 * time.Second
		}
	}

	if err := validateRateSweepConfig(cfg); err != nil {
		return err
	}

	client := &http.Client{Timeout: 5 * time.Second}
	daemonMetrics, err := verifyAgent(client, cfg.MetricsAddr, cfg.AgentPID, cfg.ClkTck)
	if err != nil {
		return err
	}
	if cfg.CostCalibration {
		if err := requireNoSubscribers(daemonMetrics); err != nil {
			return fmt.Errorf("--cost-calibration: %w", err)
		}
	}
	comm, err := selfComm()
	if err != nil {
		return fmt.Errorf("reading own comm: %w", err)
	}
	cfg.Comm = comm

	if cfg.Target != "" {
		target, err := normalizeTarget(cfg.Target)
		if err != nil {
			return err
		}
		if err := rejectDaemonTarget(target, cfg.MetricsAddr); err != nil {
			return err
		}
		cfg.Target = target
	} else {
		addr, stop, err := startSelfTarget()
		if err != nil {
			return fmt.Errorf("starting self-target listener: %w", err)
		}
		defer stop()
		cfg.Target = addr
		cfg.SelfTarget = true
		fmt.Fprintf(os.Stderr, "pathpulse-bench: no --target given; dialing self-hosted listener at %s\n", cfg.Target)
	}

	if cfg.Out == "" {
		cfg.Out = fmt.Sprintf("pathpulse-bench-rate-sweep-%s.json", time.Now().Format("20060102-150405"))
	}

	cfg.Provenance = collectProvenance(liveProvenance, cfg.AgentPID, daemonMetrics, cfg.InstanceType, rateBenchConfig(cfg))

	if _, err := runRateSweep(ctx, cfg); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "pathpulse-bench: wrote %s\n", cfg.Out)
	return nil
}

// rateBenchConfig is the resolved flag values a rate sweep ran with.
func rateBenchConfig(cfg rateSweepConfig) map[string]any {
	c := map[string]any{
		"rates":            cfg.Rates,
		"repeats":          cfg.Repeats,
		"warmup_seconds":   cfg.Warmup.Seconds(),
		"steady_seconds":   cfg.Steady.Seconds(),
		"cooldown_seconds": cfg.Cooldown.Seconds(),
		"quick":            cfg.Quick,
		"target":           cfg.Target,
		"http":             cfg.MetricsAddr,
		"daemon_socket":    cfg.DaemonSocket,
		"self_target":      cfg.SelfTarget,
		"cost_calibration": cfg.CostCalibration,
	}
	// The observer's poll interval is recorded because a published loss run
	// must have run with the 10 Hz /top observer.
	c["top_poll_interval_ms"] = topSamplerPollInterval.Milliseconds()
	if cfg.HasLossTolerance {
		c["loss_tolerance"] = cfg.LossTolerance
	}
	return c
}

type runResult struct {
	RunIndex int     `json:"run_index"`
	Warmup   float64 `json:"warmup_seconds"`
	Steady   float64 `json:"steady_seconds"`
	Cooldown float64 `json:"cooldown_seconds"`

	GeneratorN          uint64 `json:"generator_n"`
	GeneratorDialErrors uint64 `json:"generator_dial_errors"`
	// GeneratorPreconnectErrors counts dial errors raised at socket(2), where
	// the connect hook never ran, over the generator's whole life (which lies
	// inside the outer bracket). It is a subset of the dial errors.
	GeneratorPreconnectErrors uint64 `json:"generator_preconnect_errors"`
	// GeneratorTotalAttempts is the generator's attempts over the whole
	// outer bracket (item 3's G_total); generator_n covers the steady phase.
	GeneratorTotalAttempts uint64 `json:"generator_total_attempts"`
	// GeneratorDrained is false if dials were still in flight when the
	// generator's drain timeout expired.
	GeneratorDrained bool `json:"generator_drained"`
	// PacerStats: the window is the steady phase, the total the generator's
	// whole life.
	PacerStats
	// The TIME_WAIT counter deltas cover the generator's whole life (the outer
	// bracket). They are diagnostics; the fixed-rate loss run reads them to
	// decide whether TIME_WAIT overflow is in play.
	twDeltas
	// ObservedAttemptsFullWindow is the diagnostic whole-window sum. It loses
	// the dials that land in a window after its last poll before a rotation,
	// so it is biased low; use observed_attempts_clean.
	ObservedAttemptsFullWindow uint64 `json:"observed_attempts_full_window"`

	// MetricsInnerPre and MetricsInnerPost bracket the steady phase (the inner
	// bracket); MetricsOuterPre and MetricsOuterPost bracket the whole run
	// from before the generator started to after the pipeline drained.
	MetricsInnerPre  map[string]uint64 `json:"metrics_inner_pre"`
	MetricsInnerPost map[string]uint64 `json:"metrics_inner_post"`
	MetricsOuterPre  map[string]uint64 `json:"metrics_outer_pre"`
	MetricsOuterPost map[string]uint64 `json:"metrics_outer_post"`

	OuterBracketSeconds float64 `json:"outer_bracket_seconds"`
	// InnerBracketSeconds is the time between the inner pre and post /metrics
	// reads, which count the events; CPUBracketSeconds is the span the CPU
	// figure covers (the sampler's prime to its last sample). The cost
	// calibration prices CPU per event, so it needs the two to line up.
	InnerBracketSeconds float64 `json:"inner_bracket_seconds"`
	CPUBracketSeconds   float64 `json:"cpu_bracket_seconds"`
	// IdleConnectRatePerSec is the daemon's connect_started rate with the
	// generator stopped, measured over IdleSeconds before the outer bracket
	// opened. IdleBackgroundConnectsEstimate is that rate times the outer
	// bracket's length: how many background connects could be hiding in the
	// hook-gap figure.
	IdleSeconds                    float64 `json:"idle_seconds"`
	IdleConnectRatePerSec          float64 `json:"idle_connect_rate_per_sec"`
	IdleBackgroundConnectsEstimate float64 `json:"idle_background_connects_estimate"`
	// DrainStable is false if the emitted, processed, overflow, decode-error
	// or ring-read-error counters were still moving when the drain limit
	// passed; the pipeline residual is not trustworthy then.
	DrainStable bool `json:"drain_stable"`

	// ObserverConnects counts the bench's own HTTP connects to the daemon over
	// the outer bracket; the hook counts them host-wide. Since hook_gap is
	// missed hooks minus observer connects minus background connects,
	// MissedHookEstimate adds both back: hook_gap + observer_connects + the
	// idle background estimate. It cannot resolve fewer missed hooks than the
	// background count, which is itself an estimate.
	ObserverConnects int64 `json:"observer_connects"`
	// RingPollIntervalMS is the daemon's ring_poll_interval_ms gauge at inner
	// post; RingPollsPerSec is the go_ring_polls delta over the steady phase
	// divided by its measured length.
	RingPollIntervalMS uint64  `json:"ring_poll_interval_ms"`
	RingPollsPerSec    float64 `json:"ring_polls_per_sec"`
	MissedHookEstimate float64 `json:"missed_hook_estimate"`

	// Agent CPU% from cumulative ticks: idle (no generator, no observer),
	// observer only (/top polling, no generator; 0 when the window is skipped),
	// and the steady-phase mean is agent_process_cpu_pct_mean.
	AgentProcessCPUPctIdle         float64 `json:"agent_process_cpu_pct_idle"`
	AgentProcessCPUPctObserverOnly float64 `json:"agent_process_cpu_pct_observer_only"`

	// TopPolls is the number of /top polls the steady-phase sampler made; at
	// top_poll_interval_ms it shows stalls. AgentUptimeSeconds is the daemon
	// uptime at inner post, because vmhwm_bytes is a lifetime peak.
	TopPolls           int    `json:"top_polls"`
	AgentUptimeSeconds uint64 `json:"agent_uptime_seconds"`

	lossResult
	cleanResult
	recursionResult
	throughput
	// The census at the outer bracket's start and end, the dead-entry join, and
	// H and R from the two censuses (census_pre, census_post, dead_join,
	// exact_accounting). Recorded only; no claim blocker reads it yet.
	accountingEvidence

	// GroundTruth is the generator ground-truth check of a loss run (a run with
	// --loss-tolerance): the live stream joined to the generator's own dial
	// records. Recorded only; nothing reads its status yet. Other runs omit it.
	GroundTruth *groundTruthResult `json:"ground_truth,omitempty"`

	// NoUnexplainedLossSupported is true only when every listed condition
	// holds; NoUnexplainedLossBlockers names the ones that failed.
	NoUnexplainedLossSupported bool     `json:"no_unexplained_loss_supported"`
	NoUnexplainedLossBlockers  []string `json:"no_unexplained_loss_blockers"`

	// AgentProcessCPUPctMean is the headline CPU figure: cumulative ticks
	// over the whole steady phase. The per-second samples are quantized to
	// 1/CLK_TCK of a second and are kept as diagnostics, with their p50 and
	// p95.
	AgentProcessCPUPctSamples []float64 `json:"agent_process_cpu_pct_samples"`
	AgentProcessCPUPctMean    float64   `json:"agent_process_cpu_pct_mean"`
	AgentProcessCPUPctP50     float64   `json:"agent_process_cpu_pct_p50"`
	AgentProcessCPUPctP95     float64   `json:"agent_process_cpu_pct_p95"`

	RSSUserspaceBytesSamples []uint64 `json:"rss_userspace_bytes_samples"`
	RSSUserspacePeakBytes    uint64   `json:"rss_userspace_peak_bytes"`
	// VmHWMBytes is the kernel's lifetime RSS high-water mark at the end of
	// the steady phase; it catches peaks between the 1 Hz samples but covers
	// every earlier run too, so it is only per-rate when rates ascend.
	VmHWMBytes uint64 `json:"vmhwm_bytes"`

	BPFKernelMemBytes   uint64 `json:"bpf_kernel_mem_bytes"`
	BPFKernelMemSource  string `json:"bpf_kernel_mem_source"`
	BPFKernelMemWarning string `json:"bpf_kernel_mem_warning,omitempty"`

	// Steal is the /proc/stat steal-time delta over the measured steady phase,
	// for excluding runs on a noisy host.
	Steal stealResult `json:"steal"`
}

type ratePointResult struct {
	TargetRatePerSec int         `json:"target_rate_per_sec"`
	Runs             []runResult `json:"runs"`

	AgentProcessCPUPctMeanRunMedian float64 `json:"agent_process_cpu_pct_mean_run_median"`
	AgentProcessCPUPctP50RunMedian  float64 `json:"agent_process_cpu_pct_p50_run_median"`
	AgentProcessCPUPctP95RunMedian  float64 `json:"agent_process_cpu_pct_p95_run_median"`

	MaxRSSPeakBytes uint64 `json:"max_rss_peak_bytes"`
	VmHWMBytes      uint64 `json:"vmhwm_bytes"`

	AchievedAttemptsPerSecRunMedian   float64 `json:"achieved_attempts_per_sec_run_median"`
	AchievedSuccessfulPerSecRunMedian float64 `json:"achieved_successful_per_sec_run_median"`
	// OnTarget and NoUnexplainedLossSupported hold only if every repeat's
	// does; there is no median of a claim.
	OnTarget                   bool     `json:"on_target"`
	NoUnexplainedLossSupported bool     `json:"no_unexplained_loss_supported"`
	NoUnexplainedLossBlockers  []string `json:"no_unexplained_loss_blockers"`
}

// aggregatePoint fills the point-level throughput medians and the all-repeats
// flags from point.Runs.
func aggregatePoint(point *ratePointResult) {
	var attempts, successful []float64
	point.OnTarget = len(point.Runs) > 0
	point.NoUnexplainedLossSupported = len(point.Runs) > 0
	point.NoUnexplainedLossBlockers = []string{}
	seen := map[string]bool{}
	for _, r := range point.Runs {
		attempts = append(attempts, r.AchievedAttemptsPerSec)
		successful = append(successful, r.AchievedSuccessfulPerSec)
		point.OnTarget = point.OnTarget && r.OnTarget
		point.NoUnexplainedLossSupported = point.NoUnexplainedLossSupported && r.NoUnexplainedLossSupported
		for _, b := range r.NoUnexplainedLossBlockers {
			if !seen[b] {
				seen[b] = true
				point.NoUnexplainedLossBlockers = append(point.NoUnexplainedLossBlockers, b)
			}
		}
	}
	point.AchievedAttemptsPerSecRunMedian = medianFloat64(attempts)
	point.AchievedSuccessfulPerSecRunMedian = medianFloat64(successful)
}

// incompleteRatePoint holds the finished repeats of the rate point that was
// running when the sweep stopped. It has no point-level aggregates: a median
// of an unfinished point is never reported.
type incompleteRatePoint struct {
	TargetRatePerSec int         `json:"target_rate_per_sec"`
	Runs             []runResult `json:"runs"`
}

// rateSweepSchemaVersion is the schema of the rate-sweep report. Version 2 adds
// schema_version itself, with the per-repeat pacer fields, TIME_WAIT deltas and
// ledger reference that overhead-report reads from the loss run. Version 3 adds
// the census settle (census_settle_ms) and the host clocksource, criu and
// AppArmor provenance. Version 4 adds the failed dial windows to the loss run's
// ground truth (failed_dials_recorded, failed_dial_records_truncated and
// established_after_dial_error_unchecked). Version 5 adds the cost calibration's
// pinned settings to bench_config (cost_calibration, self_target) and the inner
// and CPU bracket lengths of each repeat. Version 6 counts skipped retransmit
// runs (recursion_misses_retransmit) as lost events in the event-loss fraction.
const rateSweepSchemaVersion = 6

type rateSweepReport struct {
	reportHeader
	SchemaVersion   int                  `json:"schema_version"`
	IncompletePoint *incompleteRatePoint `json:"incomplete_point,omitempty"`
	// FailRepeatInFlight is set on a failure: true when a repeat was running,
	// false when the sweep stopped between repeats. FailDaemonHealth is the
	// one-shot daemon read taken right after.
	FailRepeatInFlight *bool         `json:"fail_repeat_in_flight,omitempty"`
	FailDaemonHealth   *daemonHealth `json:"fail_daemon_health,omitempty"`

	Mode           string            `json:"mode"`
	Quick          bool              `json:"quick"`
	AgentPID       int               `json:"agent_pid"`
	Target         string            `json:"target"`
	ClkTck         int64             `json:"clk_tck"`
	GeneratedAt    string            `json:"generated_at"`
	AssumptionNote string            `json:"assumption_note"`
	CPUScopeNote   string            `json:"cpu_scope_note"`
	LossTolerance  *int64            `json:"loss_tolerance,omitempty"`
	Points         []ratePointResult `json:"points"`
}

const cpuScopeNote = "agent process CPU, excludes BPF time, includes 10 Hz synced observer; not the overhead verdict"

const soleInitiatorAssumption = "This tool assumes it is the sole TCP initiator to its target destination(s) " +
	"during the measurement window. foreign_attempts_clean > 0, or missing_attempts_clean below -loss_tolerance, " +
	"means other traffic is contaminating the measurement (loss_status contaminated)."

func runRateSweep(ctx context.Context, cfg rateSweepConfig) (rateSweepReport, error) {
	if cfg.Out != "" {
		if err := refuseExistingOutput(cfg.Out); err != nil {
			return rateSweepReport{}, err
		}
	}
	destKey := cfg.Target
	runPoint := cfg.runPoint
	if runPoint == nil {
		runPoint = runRatePoint
	}
	read := cfg.readFile
	if read == nil {
		read = os.ReadFile
	}
	if err := requireCostCalibration(cfg, read); err != nil {
		return rateSweepReport{}, fmt.Errorf("--cost-calibration makes this the cost calibration run: %w", err)
	}
	// A rate-sweep with a loss tolerance is the loss-run role. The clocksource,
	// the daemon endpoint and the TIME_WAIT cap are checked before the ledger start line, so a misconfigured host refuses
	// without spending the role.
	if cfg.HasLossTolerance {
		if err := requireClocksource(read); err != nil {
			return rateSweepReport{}, fmt.Errorf("--loss-tolerance makes this the loss run: %w", err)
		}
		if err := requireDaemonEndpoint(cfg.MetricsAddr); err != nil {
			return rateSweepReport{}, fmt.Errorf("--loss-tolerance makes this the loss run: %w", err)
		}
		if err := requireTWBuckets(read, slices.Max(cfg.Rates), 0); err != nil {
			return rateSweepReport{}, fmt.Errorf("--loss-tolerance makes this the loss run: %w", err)
		}
	}
	run, err := beginLedgerRun(cfg.LedgerPath, cfg.ledgerStart())
	if err != nil {
		return rateSweepReport{}, err
	}
	report := rateSweepReport{
		reportHeader:   reportHeader{Provenance: cfg.Provenance, LedgerRef: run.ref()},
		SchemaVersion:  rateSweepSchemaVersion,
		Mode:           "rate-sweep",
		Quick:          cfg.Quick,
		AgentPID:       cfg.AgentPID,
		Target:         cfg.Target,
		ClkTck:         cfg.ClkTck,
		GeneratedAt:    time.Now().Format(time.RFC3339),
		AssumptionNote: soleInitiatorAssumption,
		CPUScopeNote:   cpuScopeNote,
	}

	if cfg.HasLossTolerance {
		tol := cfg.LossTolerance
		report.LossTolerance = &tol
	}

	if !ratesAscending(cfg.Rates) {
		fmt.Fprintf(os.Stderr, "pathpulse-bench: WARNING: rates %v are not ascending; vmhwm_bytes is a lifetime peak, so a lower rate after a higher one reports the earlier peak\n", cfg.Rates)
	}

	// runsDone counts every repeat finished, including those of a point the
	// sweep never completed, for the ledger end line.
	runsDone := 0

	// fail records where the sweep stopped and the finished repeats of the
	// unfinished point, writes the partial and returns cause.
	fail := func(rate, repeat int, inFlight bool, runs []runResult, cause error) (rateSweepReport, error) {
		report.recordFail(ctx, cause)
		report.FailRepeatInFlight = &inFlight
		report.FailDaemonHealth = cfg.readDaemonHealth()
		report.FailedAt = &failedAt{Mode: report.Mode, Rate: &rate, RepeatIndex: repeat}
		report.Error = cause.Error()
		report.IncompletePoint = &incompleteRatePoint{TargetRatePerSec: rate, Runs: append([]runResult{}, runs...)}
		return report, run.fail(cfg.Out, report, cause, ledgerCounts{Points: intPtr(len(report.Points)), Runs: intPtr(runsDone)})
	}

	for _, rate := range cfg.Rates {
		point := ratePointResult{TargetRatePerSec: rate}
		var cpuMeans, cpuP50s, cpuP95s []float64

		for i := 0; i < cfg.Repeats; i++ {
			if ctx.Err() != nil {
				return fail(rate, i, false, point.Runs, ctx.Err())
			}
			fmt.Fprintf(os.Stderr, "pathpulse-bench: rate=%d run=%d/%d\n", rate, i+1, cfg.Repeats)
			result, err := runPoint(ctx, cfg, rate, i, destKey)
			if err != nil {
				return fail(rate, i, true, point.Runs, fmt.Errorf("rate=%d run=%d: %w", rate, i, err))
			}
			if result.LossStatus == lossContaminated {
				fmt.Fprintf(os.Stderr, "pathpulse-bench: WARNING: rate=%d run=%d: loss_status is contaminated (foreign_attempts_clean %d, missing_attempts_clean %d) -- %s\n",
					rate, i, result.ForeignAttemptsClean, result.MissingAttemptsClean, soleInitiatorAssumption)
			}
			point.Runs = append(point.Runs, result)
			runsDone++
			cpuMeans = append(cpuMeans, result.AgentProcessCPUPctMean)
			cpuP50s = append(cpuP50s, result.AgentProcessCPUPctP50)
			cpuP95s = append(cpuP95s, result.AgentProcessCPUPctP95)
			point.MaxRSSPeakBytes = max(point.MaxRSSPeakBytes, result.RSSUserspacePeakBytes)
			point.VmHWMBytes = max(point.VmHWMBytes, result.VmHWMBytes)

			if i == cfg.Repeats-1 {
				point.AgentProcessCPUPctMeanRunMedian = medianFloat64(cpuMeans)
				point.AgentProcessCPUPctP50RunMedian = medianFloat64(cpuP50s)
				point.AgentProcessCPUPctP95RunMedian = medianFloat64(cpuP95s)
				aggregatePoint(&point)
				report.Points = append(report.Points, point)
				report.IncompletePoint = nil
			} else {
				report.IncompletePoint = &incompleteRatePoint{TargetRatePerSec: rate, Runs: append([]runResult{}, point.Runs...)}
			}
			if cfg.Out != "" {
				if err := writePartial(cfg.Out, report); err != nil {
					return report, run.abort(fmt.Errorf("checkpoint after rate=%d run=%d: %w", rate, i, err), ledgerCounts{Points: intPtr(len(report.Points)), Runs: intPtr(runsDone)})
				}
			}
		}
	}

	report.Complete = true
	report.IncompletePoint = nil
	finishProvenance(&report.Provenance, liveProvenance)
	if err := run.complete(cfg.Out, report, ledgerCounts{Points: intPtr(len(report.Points)), Runs: intPtr(runsDone)}); err != nil {
		return report, err
	}
	return report, nil
}

// ledgerStart describes this sweep for its ledger start line.
func (cfg rateSweepConfig) ledgerStart() ledgerStart {
	start := ledgerStart{
		Subcommand: "rate-sweep", Mode: "rate-sweep", Rates: cfg.Rates, Out: cfg.Out,
		BootID: cfg.Provenance.Host.BootID, MachineID: cfg.Provenance.Host.MachineID,
		BenchRevision: cfg.Provenance.BenchBinary.VCS.Revision,
	}
	if cfg.HasLossTolerance {
		tol := cfg.LossTolerance
		start.LossTolerance = &tol
	}
	start.CostCalibration = cfg.CostCalibration
	return start
}

func ratesAscending(rates []int) bool {
	for i := 1; i < len(rates); i++ {
		if rates[i] < rates[i-1] {
			return false
		}
	}
	return true
}

func runRatePoint(ctx context.Context, cfg rateSweepConfig, rate, runIndex int, destKey string) (runResult, error) {
	client, observer, closeIdle := newCountingClient(5 * time.Second)
	defer closeIdle()
	fetch := func() (map[string]uint64, error) { return fetchMetrics(client, cfg.MetricsAddr) }
	sleep := func(d time.Duration) error {
		select {
		case <-time.After(d):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	if cfg.Comm == "" {
		return runResult{}, fmt.Errorf("own comm is empty; cannot tell this tool's edges from other traffic")
	}

	// Observer-only read: /api/v1/top polled at the normal rate with no
	// generator, so the observer's own CPU cost is visible.
	observerCPU, err := observerOnlyCPU(ctx, client, cfg)
	if err != nil {
		return runResult{}, err
	}

	// Idle read: background traffic with no generator running and no observer.
	idleStart, err := fetch()
	if err != nil {
		return runResult{}, fmt.Errorf("idle-start metrics fetch: %w", err)
	}
	idleStartAt := time.Now()
	idleCPU := newCPUSampler(cfg.AgentPID, cfg.ClkTck)
	if err := idleCPU.Prime(); err != nil {
		return runResult{}, fmt.Errorf("priming cpu sampler (idle): %w", err)
	}
	if err := sleep(idleDuration); err != nil {
		return runResult{}, err
	}
	if _, err := idleCPU.Sample(); err != nil {
		return runResult{}, fmt.Errorf("idle cpu sample: %w", err)
	}
	idleCPUMean, err := idleCPU.Mean()
	if err != nil {
		return runResult{}, fmt.Errorf("idle cpu mean: %w", err)
	}
	outerPre, err := fetch()
	if err != nil {
		return runResult{}, fmt.Errorf("outer-pre metrics fetch: %w", err)
	}
	outerPreAt := time.Now()
	observerAtPre := observer.Count()
	idleElapsed := outerPreAt.Sub(idleStartAt)
	idleRate, err := idleConnectRate(idleStart, outerPre, idleElapsed)
	if err != nil {
		return runResult{}, err
	}

	// Quiescent point: the generator has not started. Never taken at the inner
	// bracket.
	censusSrc := cfg.census()
	var evidence accountingEvidence
	evidence.CensusPre = censusSrc.pre(ctx)

	// A loss run subscribes to the live stream before the generator starts and
	// records every dial. The subscriber is an extra consumer on the daemon, so
	// the run's CPU figures are not a CPU measurement.
	var gtSess *gtSession
	if cfg.HasLossTolerance {
		gtSess = startGTSession(ctx, gtOptions{
			Socket: cfg.DaemonSocket, Comm: cfg.Comm, Targets: []string{cfg.Target},
			DialCap:       gtDialCapFor(rate, cfg.Warmup+cfg.Steady+cfg.Cooldown),
			MaxEvents:     gtMaxEventsFor(rate, cfg.Warmup+cfg.Steady+cfg.Cooldown),
			BenchConnects: observer.Count, DaemonEndpoint: daemonEndpoint(cfg.MetricsAddr),
		}, fetch)
		defer gtSess.abort()
		if err := gtSess.Err(); err != nil {
			fmt.Fprintf(os.Stderr, "pathpulse-bench: WARNING: rate=%d run=%d: ground truth unavailable: %v\n", rate, runIndex, err)
		}
	}

	twStart := readTWCounters(os.ReadFile)
	gen := newRateGenerator(cfg.Target)
	gen.log = gtSess.Log()
	stopGen := startDialer(ctx, func(c context.Context) { gen.Run(c, rate) })
	defer stopGen()

	if err := sleep(cfg.Warmup); err != nil {
		return runResult{}, err
	}

	innerPre, err := fetch()
	if err != nil {
		return runResult{}, fmt.Errorf("inner-pre metrics fetch: %w", err)
	}
	innerPreAt := time.Now()

	cpu := newCPUSampler(cfg.AgentPID, cfg.ClkTck)
	if err := cpu.Prime(); err != nil {
		return runResult{}, fmt.Errorf("priming cpu sampler: %w", err)
	}

	attemptsAtStart, errsAtStart := gen.Snapshot()
	pacerAtStart := gen.PacerSnapshot()
	stealStart := readStealSample()
	gStartAt := time.Now()
	sampler := newTopSampler(client, cfg.MetricsAddr, cfg.Steady, map[string]bool{destKey: true}, cfg.Comm)
	if err := sampler.Prime(attemptsAtStart); err != nil {
		return runResult{}, fmt.Errorf("priming top sampler: %w", err)
	}

	// topSampler polls on its own faster ticker (topSamplerPollInterval),
	// independent of the 1s cpu/rss cadence below. The clean-interval totals
	// use only polls that fall in one aggregator window, so a rotation drops
	// that one interval (about topSamplerPollInterval of the steady phase)
	// from both the generator and observed counts; the poll interval is
	// reported as top_poll_interval_ms and bounds the coverage cost per
	// rotation.
	var samplerWG sync.WaitGroup
	var samplerErr error
	stopSampler := make(chan struct{})
	samplerWG.Add(1)
	go func() {
		defer samplerWG.Done()
		pollTicker := time.NewTicker(topSamplerPollInterval)
		defer pollTicker.Stop()
		for {
			select {
			case <-stopSampler:
				return
			case <-pollTicker.C:
				g, _ := gen.Snapshot()
				if err := sampler.Poll(g); err != nil {
					samplerErr = err
					return
				}
			}
		}
	}()

	var cpuSamples []float64
	var rssSamples []uint64
	var rssPeak uint64

	ticker := time.NewTicker(1 * time.Second)
	steadyDeadline := time.Now().Add(cfg.Steady)
	for time.Now().Before(steadyDeadline) {
		select {
		case <-ticker.C:
		case <-ctx.Done():
			ticker.Stop()
			close(stopSampler)
			samplerWG.Wait()
			return runResult{}, ctx.Err()
		}

		pct, err := cpu.Sample()
		if err != nil {
			ticker.Stop()
			close(stopSampler)
			samplerWG.Wait()
			return runResult{}, fmt.Errorf("cpu sample: %w", err)
		}
		cpuSamples = append(cpuSamples, pct)

		rss, err := readVmRSSBytes(cfg.AgentPID)
		if err != nil {
			ticker.Stop()
			close(stopSampler)
			samplerWG.Wait()
			return runResult{}, fmt.Errorf("rss sample: %w", err)
		}
		rssSamples = append(rssSamples, rss)
		if rss > rssPeak {
			rssPeak = rss
		}
	}
	ticker.Stop()
	close(stopSampler)
	samplerWG.Wait()
	if samplerErr != nil {
		return runResult{}, fmt.Errorf("top sample: %w", samplerErr)
	}
	if len(cpuSamples) == 0 || len(rssSamples) == 0 {
		return runResult{}, fmt.Errorf("no samples collected (cpu=%d rss=%d) in a %v steady phase", len(cpuSamples), len(rssSamples), cfg.Steady)
	}

	cpuMean, err := cpu.Mean()
	if err != nil {
		return runResult{}, fmt.Errorf("cpu mean: %w", err)
	}

	attemptsAtEnd, errsAtEnd := gen.Snapshot()
	pacerAtEnd := gen.PacerSnapshot()
	stealEnd := readStealSample()
	gEndAt := time.Now()
	if err := sampler.Poll(attemptsAtEnd); err != nil {
		return runResult{}, fmt.Errorf("final top sample: %w", err)
	}
	innerPost, err := fetch()
	if err != nil {
		return runResult{}, fmt.Errorf("inner-post metrics fetch: %w", err)
	}
	innerBracket := time.Since(innerPreAt)
	mem, err := readStatusMem(cfg.AgentPID)
	if err != nil {
		return runResult{}, fmt.Errorf("vmhwm read: %w", err)
	}
	observed := sampler.Finish()
	bpfBytes, bpfSource, bpfWarning := bpfKernelMemory(cfg.AgentPID)
	if bpfWarning != "" {
		fmt.Fprintf(os.Stderr, "pathpulse-bench: WARNING: rate=%d run=%d: %s\n", rate, runIndex, bpfWarning)
	}

	// Cooldown, stop the generator, wait for in-flight dials, then let the
	// daemon's pipeline drain before closing the outer bracket.
	if err := sleep(cfg.Cooldown); err != nil {
		return runResult{}, err
	}
	stopGen()
	genDrained := gen.Wait(5 * time.Second)
	settling := censusSettling{Clock: cfg.settleClock, DrainEndNS: cfg.settleClock.nowNS(), Drained: genDrained}
	if !genDrained {
		fmt.Fprintf(os.Stderr, "pathpulse-bench: WARNING: rate=%d run=%d: dials still in flight after 5s drain timeout\n", rate, runIndex)
	}
	drainStable, err := waitDrain(ctx, fetch)
	if err != nil {
		return runResult{}, err
	}
	if !drainStable {
		fmt.Fprintf(os.Stderr, "pathpulse-bench: WARNING: rate=%d run=%d: pipeline counters still changing after %v drain limit\n", rate, runIndex, drainLimit)
	}
	gtSess.quiesce(ctx)
	if err := settling.wait(ctx); err != nil {
		return runResult{}, err
	}
	outerPost, err := fetch()
	if err != nil {
		return runResult{}, fmt.Errorf("outer-post metrics fetch: %w", err)
	}
	outerElapsed := time.Since(outerPreAt)
	// Quiescent point: generator stopped and pipeline drained. Dump, census,
	// dump; then H and R from the two censuses.
	evidence.closeAccounting(ctx, censusSrc, settling)
	var groundTruth *groundTruthResult
	if gtSess != nil {
		groundTruth = gtSess.finish(gtFinish{
			MetricsPre: outerPre, MetricsPost: outerPost,
			Drained: genDrained, RunSeconds: outerElapsed.Seconds(),
		})
		if msg := subscriberDropsNotice(groundTruth, "lower the rate"); msg != "" {
			fmt.Fprintf(os.Stderr, "pathpulse-bench: WARNING: rate=%d run=%d: %s\n", rate, runIndex, msg)
		}
	}
	var tw twDeltas
	tw.recordTWDeltas(os.ReadFile, twStart)
	observerConnects := int64(observer.Count() - observerAtPre)

	generatorTotal, _ := gen.Snapshot()
	preconnect := gen.PreconnectErrors()
	var pacerStats PacerStats
	pacerStats.window(pacerAtStart, pacerAtEnd)
	pacerStats.TotalDropped = gen.PacerSnapshot().Dropped
	generatorN := attemptsAtEnd - attemptsAtStart
	dialErrors := errsAtEnd - errsAtStart

	if err := requireUptimeAdvanced(outerPre, outerPost, outerElapsed); err != nil {
		return runResult{}, err
	}
	ringIntervalMS, err := ringPollIntervalMS(innerPost)
	if err != nil {
		return runResult{}, err
	}
	ringPollsPerSec, err := ringPollRate(innerPre, innerPost, gEndAt.Sub(gStartAt))
	if err != nil {
		return runResult{}, err
	}
	loss, err := computeLoss(outerPre, outerPost, innerPre, innerPost, generatorTotal, preconnect)
	if err != nil {
		return runResult{}, err
	}

	clean, err := computeClean(sampler.own, sampler.foreign, generatorN, innerPre, innerPost)
	if err != nil {
		return runResult{}, err
	}
	clean.LossStatus = lossStatus(lossStatusInputs{
		Foreign:      clean.ForeignAttemptsClean,
		Missing:      clean.MissingAttemptsClean,
		LowerBound:   clean.UnexplainedCleanLowerBound,
		Coverage:     clean.Coverage,
		Backlog:      loss.BacklogChangeEventsSteady,
		Tolerance:    cfg.LossTolerance,
		HasTolerance: cfg.HasLossTolerance,
	})
	recursion := computeRecursion(outerPre, outerPost)
	tp, err := computeThroughput(generatorN, dialErrors, gEndAt.Sub(gStartAt).Seconds(), rate)
	if err != nil {
		return runResult{}, err
	}
	agentGate := agentGateReasons(kindLossRun, agentRecord{
		Accounting: evidence.Accounting, CensusPre: evidence.CensusPre, CensusPost: evidence.CensusPost, DeadJoin: evidence.DeadJoin,
		CensusSettleMS: evidence.CensusSettleMS, LoadDrained: evidence.LoadDrained,
		MetricsPre: outerPre, MetricsPost: outerPost, Recursion: recursion,
		Loss: &agentLossFields{
			PipelineResidual: loss.PipelineResidual, DecodeErrorsDelta: loss.DecodeErrorsDelta,
			RingReadErrorsDelta: loss.RingReadErrorsDelta, HookGap: loss.HookGap, MetadataInsertFailDelta: loss.MetadataInsertFailDelta,
		},
		GT: groundTruth,
	})
	blockers := claimBlockers(claimInputs{
		PipelineResidual:          loss.PipelineResidual,
		DecodeErrorsDelta:         loss.DecodeErrorsDelta,
		RingReadErrorsDelta:       loss.RingReadErrorsDelta,
		HookGap:                   loss.HookGap,
		ObserverConnects:          observerConnects,
		LossStatus:                clean.LossStatus,
		MetadataInsertFailDelta:   loss.MetadataInsertFailDelta,
		DrainStable:               drainStable,
		GeneratorDrained:          genDrained,
		GeneratorPreconnectErrors: preconnect,
		Coverage:                  clean.Coverage,
		RotationMismatch:          clean.RotationMismatch,
		Recursion:                 recursion,
		Agent:                     &agentGate,
	})

	return runResult{
		RunIndex:                       runIndex,
		Warmup:                         cfg.Warmup.Seconds(),
		Steady:                         cfg.Steady.Seconds(),
		Cooldown:                       cfg.Cooldown.Seconds(),
		GeneratorN:                     generatorN,
		GeneratorDialErrors:            dialErrors,
		GeneratorPreconnectErrors:      preconnect,
		GeneratorTotalAttempts:         generatorTotal,
		GeneratorDrained:               genDrained,
		PacerStats:                     pacerStats,
		twDeltas:                       tw,
		ObservedAttemptsFullWindow:     observed,
		MetricsInnerPre:                innerPre,
		MetricsInnerPost:               innerPost,
		MetricsOuterPre:                outerPre,
		MetricsOuterPost:               outerPost,
		OuterBracketSeconds:            outerElapsed.Seconds(),
		InnerBracketSeconds:            innerBracket.Seconds(),
		CPUBracketSeconds:              cpu.Span().Seconds(),
		IdleSeconds:                    idleElapsed.Seconds(),
		IdleConnectRatePerSec:          idleRate,
		IdleBackgroundConnectsEstimate: idleRate * outerElapsed.Seconds(),
		DrainStable:                    drainStable,
		ObserverConnects:               observerConnects,
		RingPollIntervalMS:             ringIntervalMS,
		RingPollsPerSec:                ringPollsPerSec,
		MissedHookEstimate:             float64(loss.HookGap+observerConnects) + idleRate*outerElapsed.Seconds(),
		AgentProcessCPUPctIdle:         idleCPUMean,
		AgentProcessCPUPctObserverOnly: observerCPU,
		TopPolls:                       sampler.Polls,
		AgentUptimeSeconds:             innerPost["uptime_seconds"],
		lossResult:                     loss,
		cleanResult:                    clean,
		recursionResult:                recursion,
		accountingEvidence:             evidence,
		GroundTruth:                    groundTruth,
		throughput:                     tp,
		NoUnexplainedLossSupported:     len(blockers) == 0,
		NoUnexplainedLossBlockers:      blockers,
		AgentProcessCPUPctSamples:      cpuSamples,
		AgentProcessCPUPctMean:         cpuMean,
		AgentProcessCPUPctP50:          percentile(cpuSamples, 50),
		AgentProcessCPUPctP95:          percentile(cpuSamples, 95),
		RSSUserspaceBytesSamples:       rssSamples,
		RSSUserspacePeakBytes:          rssPeak,
		VmHWMBytes:                     mem.VmHWMBytes,
		BPFKernelMemBytes:              bpfBytes,
		BPFKernelMemSource:             bpfSource,
		BPFKernelMemWarning:            bpfWarning,
		Steal:                          stealBetween(stealStart, stealEnd),
	}, nil
}

// gtDialCapFor sizes a fixed-rate run's dial log: the dials the rate schedules
// over the whole run, with headroom, so a run that stays on schedule never
// truncates.
func gtDialCapFor(rate int, total time.Duration) int {
	return int(float64(rate)*total.Seconds()*1.5) + 4096
}

// gtMaxEventsFor bounds the buffered stream: a started and an outcome per
// dial, retransmits, and other traffic on the host.
func gtMaxEventsFor(rate int, total time.Duration) int {
	return gtDialCapFor(rate, total)*4 + 1<<20
}

// minSteady and minWarmup are the shortest measured and warmup phases the
// commands accept; shorter phases give too few 1s samples for the CPU and
// RSS percentiles to mean anything. Package vars so tests can run short
// phases.
var (
	minSteady = 5 * time.Second
	minWarmup = 1 * time.Second
)

func requirePositive(flagName string, values []int) error {
	for _, v := range values {
		if v <= 0 {
			return fmt.Errorf("%s: value %d must be greater than 0", flagName, v)
		}
	}
	return nil
}

func requireRange(flagName string, v, lo, hi int) error {
	if v < lo || v > hi {
		return fmt.Errorf("%s: %d is outside %d..%d", flagName, v, lo, hi)
	}
	return nil
}

func requireAtLeast(flagName string, v, floor time.Duration) error {
	if v < floor {
		return fmt.Errorf("%s: %v is below the minimum %v", flagName, v, floor)
	}
	return nil
}

// validateRateSweepConfig checks a fully resolved (post --quick) config.
func validateRateSweepConfig(cfg rateSweepConfig) error {
	if err := requirePositive("--rates", cfg.Rates); err != nil {
		return err
	}
	if cfg.Repeats < 1 {
		return fmt.Errorf("--repeats: %d must be at least 1", cfg.Repeats)
	}
	if err := requireAtLeast("--warmup", cfg.Warmup, minWarmup); err != nil {
		return err
	}
	if err := requireAtLeast("--steady", cfg.Steady, minSteady); err != nil {
		return err
	}
	return requireAtLeast("--cooldown", cfg.Cooldown, 0)
}

func intsToCSV(values []int) string {
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = strconv.Itoa(v)
	}
	return strings.Join(parts, ",")
}

func parseCSVInts(csv string) ([]int, error) {
	parts := strings.Split(csv, ",")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		v, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("invalid integer %q: %w", p, err)
		}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty list")
	}
	return out, nil
}

// flagWasSet reports whether name was explicitly passed on the command
// line, as opposed to holding its zero-value default. Used only to decide
// whether --quick should override a given flag's default.
func flagWasSet(flags *flag.FlagSet, name string) bool {
	found := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

// observerOnlyCPU polls /api/v1/top at topSamplerPollInterval for
// observerDuration with no generator running and returns the agent's mean
// CPU% over that span, from cumulative ticks. A zero duration skips the
// window and reports 0.
func observerOnlyCPU(ctx context.Context, client *http.Client, cfg rateSweepConfig) (float64, error) {
	if observerDuration <= 0 {
		return 0, nil
	}
	cpu := newCPUSampler(cfg.AgentPID, cfg.ClkTck)
	if err := cpu.Prime(); err != nil {
		return 0, fmt.Errorf("priming cpu sampler (observer only): %w", err)
	}
	ticker := time.NewTicker(topSamplerPollInterval)
	defer ticker.Stop()
	deadline := time.Now().Add(observerDuration)
	for time.Now().Before(deadline) {
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
		if _, err := fetchTop(client, cfg.MetricsAddr, cfg.Steady); err != nil {
			return 0, fmt.Errorf("observer-only top poll: %w", err)
		}
	}
	if _, err := cpu.Sample(); err != nil {
		return 0, fmt.Errorf("observer-only cpu sample: %w", err)
	}
	mean, err := cpu.Mean()
	if err != nil {
		return 0, fmt.Errorf("observer-only cpu mean: %w", err)
	}
	return mean, nil
}
