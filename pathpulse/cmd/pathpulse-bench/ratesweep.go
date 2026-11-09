package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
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
	ClkTck      int64
	Comm        string // this tool's own comm, matched against the daemon's edges
}

func runRateSweepCmd(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("rate-sweep", flag.ContinueOnError)
	agentPID := flags.Int("agent-pid", 0, "PID of the running `pathpulse run` daemon (required)")
	metricsAddr := flags.String("http", "http://127.0.0.1:7780", "pathpulse run's HTTP base URL")
	target := flags.String("target", "", "TCP target ip:port to dial; if empty, pathpulse-bench starts its own accept-and-close listener on 127.0.0.1")
	ratesFlag := flags.String("rates", intsToCSV(defaultRates), "comma-separated conn/s rate points")
	repeats := flags.Int("repeats", 3, "repeats per rate point (median of per-run medians is reported)")
	warmup := flags.Duration("warmup", 5*time.Second, "warmup phase duration (unmeasured)")
	steady := flags.Duration("steady", 30*time.Second, "steady-state phase duration (measured)")
	cooldown := flags.Duration("cooldown", 5*time.Second, "cooldown phase duration (unmeasured)")
	quick := flags.Bool("quick", false, "fast correctness-check path: 2 rate points x 1 run x 5s steady, unless overridden by explicit flags above")
	out := flags.String("out", "", "output JSON path (default: pathpulse-bench-rate-sweep-<timestamp>.json)")
	const usage = "usage: pathpulse-bench rate-sweep --agent-pid PID [--http url] [--target ip:port] [--rates csv] [--repeats N] [--warmup d] [--steady d] [--cooldown d] [--quick] [--out path]"
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%s: %w", usage, err)
	}
	if *agentPID <= 0 {
		return fmt.Errorf("%s: --agent-pid is required", usage)
	}

	cfg := rateSweepConfig{
		AgentPID:    *agentPID,
		MetricsAddr: strings.TrimRight(*metricsAddr, "/"),
		Target:      *target,
		Repeats:     *repeats,
		Warmup:      *warmup,
		Steady:      *steady,
		Cooldown:    *cooldown,
		Quick:       *quick,
		Out:         *out,
		ClkTck:      detectClkTck(),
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
	if err := verifyAgent(client, cfg.MetricsAddr, cfg.AgentPID, cfg.ClkTck); err != nil {
		return err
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
		cfg.Target = target
	} else {
		addr, stop, err := startSelfTarget()
		if err != nil {
			return fmt.Errorf("starting self-target listener: %w", err)
		}
		defer stop()
		cfg.Target = addr
		fmt.Fprintf(os.Stderr, "pathpulse-bench: no --target given; dialing self-hosted listener at %s\n", cfg.Target)
	}

	if cfg.Out == "" {
		cfg.Out = fmt.Sprintf("pathpulse-bench-rate-sweep-%s.json", time.Now().Format("20060102-150405"))
	}

	report, err := runRateSweep(ctx, cfg)
	if err != nil {
		return err
	}

	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal report: %w", err)
	}
	if err := os.WriteFile(cfg.Out, data, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", cfg.Out, err)
	}
	fmt.Fprintf(os.Stderr, "pathpulse-bench: wrote %s\n", cfg.Out)
	return nil
}

type runResult struct {
	RunIndex int     `json:"run_index"`
	Warmup   float64 `json:"warmup_seconds"`
	Steady   float64 `json:"steady_seconds"`
	Cooldown float64 `json:"cooldown_seconds"`

	GeneratorN          uint64 `json:"generator_n"`
	GeneratorDialErrors uint64 `json:"generator_dial_errors"`
	ObservedAttempts    uint64 `json:"observed_attempts"`

	MetricsPre  map[string]uint64 `json:"metrics_pre"`
	MetricsPost map[string]uint64 `json:"metrics_post"`

	DeltaRingReserveFailed int64 `json:"delta_bpf_ring_reserve_failed"`
	// DeltaMetadataInsertFail is reported for visibility only -- it is
	// deliberately excluded from TotalExplained. See the package doc
	// comment in accounting.go: a metadata-insert failure only means the
	// later connect_outcome event will lack enrichment, not that the
	// connect_started attempt itself goes unobserved (connect_started is
	// emitted unconditionally regardless of insert success).
	DeltaMetadataInsertFail int64 `json:"delta_bpf_metadata_insert_fail_informational_only"`
	DeltaGoQueueOverflow    int64 `json:"delta_go_queue_overflow"`
	// DeltaOutcomeDropped is reported for visibility only -- it is
	// deliberately excluded from TotalExplained. See the package doc
	// comment in accounting.go for why (the "outcome_dropped is a
	// subset of ring_reserve_failed" justification does not hold up
	// against internal/bpf/connect.bpf.c, but excluding it here is still
	// correct for a different, verified reason).
	DeltaOutcomeDropped int64 `json:"delta_bpf_outcome_dropped_informational_only"`
	TotalExplained      int64 `json:"total_explained"`
	Unexplained         int64 `json:"unexplained"`

	ContaminationWarning bool `json:"contamination_warning"`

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
}

type ratePointResult struct {
	TargetRatePerSec int         `json:"target_rate_per_sec"`
	Runs             []runResult `json:"runs"`

	AgentProcessCPUPctMeanRunMedian float64 `json:"agent_process_cpu_pct_mean_run_median"`
	AgentProcessCPUPctP50RunMedian  float64 `json:"agent_process_cpu_pct_p50_run_median"`
	AgentProcessCPUPctP95RunMedian  float64 `json:"agent_process_cpu_pct_p95_run_median"`

	MaxRSSPeakBytes uint64 `json:"max_rss_peak_bytes"`
	VmHWMBytes      uint64 `json:"vmhwm_bytes"`
}

type rateSweepReport struct {
	Mode           string            `json:"mode"`
	Quick          bool              `json:"quick"`
	AgentPID       int               `json:"agent_pid"`
	Target         string            `json:"target"`
	ClkTck         int64             `json:"clk_tck"`
	GeneratedAt    string            `json:"generated_at"`
	AssumptionNote string            `json:"assumption_note"`
	CPUScopeNote   string            `json:"cpu_scope_note"`
	Points         []ratePointResult `json:"points"`
}

const cpuScopeNote = "agent process CPU, excludes BPF time, includes 10 Hz observer"

const soleInitiatorAssumption = "This tool assumes it is the sole TCP initiator to its target destination(s) " +
	"during the measurement window. observed_attempts exceeding generator_n for the same destinations " +
	"(see each run's contamination_warning) means background traffic is contaminating the measurement."

func runRateSweep(ctx context.Context, cfg rateSweepConfig) (rateSweepReport, error) {
	destKey := cfg.Target
	report := rateSweepReport{
		Mode:           "rate-sweep",
		Quick:          cfg.Quick,
		AgentPID:       cfg.AgentPID,
		Target:         cfg.Target,
		ClkTck:         cfg.ClkTck,
		GeneratedAt:    time.Now().Format(time.RFC3339),
		AssumptionNote: soleInitiatorAssumption,
		CPUScopeNote:   cpuScopeNote,
	}

	if !ratesAscending(cfg.Rates) {
		fmt.Fprintf(os.Stderr, "pathpulse-bench: WARNING: rates %v are not ascending; vmhwm_bytes is a lifetime peak, so a lower rate after a higher one reports the earlier peak\n", cfg.Rates)
	}

	for _, rate := range cfg.Rates {
		point := ratePointResult{TargetRatePerSec: rate}
		var cpuMeans, cpuP50s, cpuP95s []float64

		for i := 0; i < cfg.Repeats; i++ {
			if ctx.Err() != nil {
				return report, ctx.Err()
			}
			fmt.Fprintf(os.Stderr, "pathpulse-bench: rate=%d run=%d/%d\n", rate, i+1, cfg.Repeats)
			result, err := runRatePoint(ctx, cfg, rate, i, destKey)
			if err != nil {
				return report, fmt.Errorf("rate=%d run=%d: %w", rate, i, err)
			}
			if result.ContaminationWarning {
				fmt.Fprintf(os.Stderr, "pathpulse-bench: WARNING: observed_attempts (%d) > generator_n (%d) for rate=%d run=%d -- %s\n",
					result.ObservedAttempts, result.GeneratorN, rate, i, soleInitiatorAssumption)
			}
			point.Runs = append(point.Runs, result)
			cpuMeans = append(cpuMeans, result.AgentProcessCPUPctMean)
			cpuP50s = append(cpuP50s, result.AgentProcessCPUPctP50)
			cpuP95s = append(cpuP95s, result.AgentProcessCPUPctP95)
			point.MaxRSSPeakBytes = max(point.MaxRSSPeakBytes, result.RSSUserspacePeakBytes)
			point.VmHWMBytes = max(point.VmHWMBytes, result.VmHWMBytes)
		}

		point.AgentProcessCPUPctMeanRunMedian = medianFloat64(cpuMeans)
		point.AgentProcessCPUPctP50RunMedian = medianFloat64(cpuP50s)
		point.AgentProcessCPUPctP95RunMedian = medianFloat64(cpuP95s)
		report.Points = append(report.Points, point)
	}

	return report, nil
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
	client := &http.Client{Timeout: 5 * time.Second}

	gen := newRateGenerator(cfg.Target)
	stopGen := startDialer(ctx, func(c context.Context) { gen.Run(c, rate) })
	defer stopGen()

	select {
	case <-time.After(cfg.Warmup):
	case <-ctx.Done():
		return runResult{}, ctx.Err()
	}

	if cfg.Comm == "" {
		return runResult{}, fmt.Errorf("own comm is empty; cannot tell this tool's edges from other traffic")
	}

	attemptsAtStart, errsAtStart := gen.Snapshot()
	preMetrics, err := fetchMetrics(client, cfg.MetricsAddr)
	if err != nil {
		return runResult{}, fmt.Errorf("pre-window metrics fetch: %w", err)
	}
	preAt := time.Now()

	cpu := newCPUSampler(cfg.AgentPID, cfg.ClkTck)
	if err := cpu.Prime(); err != nil {
		return runResult{}, fmt.Errorf("priming cpu sampler: %w", err)
	}

	sampler := newTopSampler(client, cfg.MetricsAddr, cfg.Steady, map[string]bool{destKey: true}, cfg.Comm)
	if err := sampler.Prime(); err != nil {
		return runResult{}, fmt.Errorf("priming top sampler: %w", err)
	}

	// topSampler polls on its own faster ticker (topSamplerPollInterval),
	// independent of the 1s cpu/rss cadence below. Its Poll only sees each
	// aggregator window's Attempts sum as of its *last* poll before a
	// rotation, not at the rotation instant itself, so a slower poll
	// interval would silently undercount observed_attempts by up to one
	// poll interval's worth of dials on every rotation -- at 1Hz and a few
	// thousand conn/s that is not a rounding error. Polling at
	// topSamplerPollInterval instead bounds that per-rotation loss to
	// roughly rate * topSamplerPollInterval, reported below via
	// TopSamplePollIntervalMS so a reader can size the residual bias
	// themselves.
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
				if err := sampler.Poll(); err != nil {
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
	mem, err := readStatusMem(cfg.AgentPID)
	if err != nil {
		return runResult{}, fmt.Errorf("vmhwm read: %w", err)
	}

	attemptsAtEnd, errsAtEnd := gen.Snapshot()
	postMetrics, err := fetchMetrics(client, cfg.MetricsAddr)
	if err != nil {
		return runResult{}, fmt.Errorf("post-window metrics fetch: %w", err)
	}
	postAt := time.Now()
	observed := sampler.Finish()
	bpfBytes, bpfSource, bpfWarning := bpfKernelMemory(cfg.AgentPID)

	select {
	case <-time.After(cfg.Cooldown):
	case <-ctx.Done():
	}
	stopGen()
	if !gen.Wait(5 * time.Second) {
		fmt.Fprintf(os.Stderr, "pathpulse-bench: WARNING: rate=%d run=%d: dials still in flight after 5s drain timeout\n", rate, runIndex)
	}

	generatorN := attemptsAtEnd - attemptsAtStart
	dialErrors := errsAtEnd - errsAtStart

	if err := requireUptimeAdvanced(preMetrics, postMetrics, postAt.Sub(preAt)); err != nil {
		return runResult{}, err
	}
	var deltas [4]int64
	for i, key := range [4]string{"bpf_ring_reserve_failed", "bpf_metadata_insert_fail", "go_queue_overflow", "bpf_outcome_dropped"} {
		if deltas[i], err = counterDelta(preMetrics, postMetrics, key); err != nil {
			return runResult{}, err
		}
	}
	deltaRing, deltaMeta, deltaQueue, deltaOutcomeDropped := deltas[0], deltas[1], deltas[2], deltas[3]
	// deltaMeta (bpf_metadata_insert_fail) is deliberately NOT included:
	// see accounting.go and the DeltaMetadataInsertFail field comment above.
	totalExplained := deltaRing + deltaQueue

	unexplained := int64(generatorN) - int64(observed) - totalExplained
	if unexplained < 0 {
		unexplained = 0
	}

	return runResult{
		RunIndex:                  runIndex,
		Warmup:                    cfg.Warmup.Seconds(),
		Steady:                    cfg.Steady.Seconds(),
		Cooldown:                  cfg.Cooldown.Seconds(),
		GeneratorN:                generatorN,
		GeneratorDialErrors:       dialErrors,
		ObservedAttempts:          observed,
		MetricsPre:                preMetrics,
		MetricsPost:               postMetrics,
		DeltaRingReserveFailed:    deltaRing,
		DeltaMetadataInsertFail:   deltaMeta,
		DeltaGoQueueOverflow:      deltaQueue,
		DeltaOutcomeDropped:       deltaOutcomeDropped,
		TotalExplained:            totalExplained,
		Unexplained:               unexplained,
		ContaminationWarning:      observed > generatorN,
		AgentProcessCPUPctSamples: cpuSamples,
		AgentProcessCPUPctMean:    cpuMean,
		AgentProcessCPUPctP50:     percentile(cpuSamples, 50),
		AgentProcessCPUPctP95:     percentile(cpuSamples, 95),
		RSSUserspaceBytesSamples:  rssSamples,
		RSSUserspacePeakBytes:     rssPeak,
		VmHWMBytes:                mem.VmHWMBytes,
		BPFKernelMemBytes:         bpfBytes,
		BPFKernelMemSource:        bpfSource,
		BPFKernelMemWarning:       bpfWarning,
	}, nil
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
