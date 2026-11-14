package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"pathpulse/internal/aggregate"
)

var defaultCardinalities = []int{5000, 10000, 15000, 20000}

// flatteningTolerance is the "small tolerance" the task's spec calls for
// when checking that RSS at the highest cardinality doesn't meaningfully
// exceed RSS at the cap (aggregate.DefaultMaxEdges): userspace RSS is
// expected to flatten above the cap since the Aggregator rejects new edges
// past maxEdges per window (see internal/aggregate/aggregate.go's edgeFor).
const flatteningToleranceBytes = 5 * 1024 * 1024

func runCardinalitySweepCmd(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("cardinality-sweep", flag.ContinueOnError)
	agentPID := flags.Int("agent-pid", 0, "PID of the running `pathpulse run` daemon (required)")
	metricsAddr := flags.String("http", "http://127.0.0.1:7780", "pathpulse run's HTTP base URL")
	cardinalitiesFlag := flags.String("cardinalities", intsToCSV(defaultCardinalities), "comma-separated unique destination counts to test")
	rate := flags.Int("rate", 0, "conn/s dial rate, held constant across all levels; 0 means auto-select a rate high enough to exceed aggregate.DefaultMaxEdges within one aggregator window at the highest cardinality tested (see runCardinalitySweep's comment for why a fixed low rate like 500/s can never trigger overflow at all)")
	basePort := flags.Int("base-port", 20000, "first destination port to use")
	numIPs := flags.Int("num-ips", 4, "number of loopback destination IPs (127.0.0.1..127.0.0.N) to spread ports across")
	hold := flags.Duration("hold", 0, "how long to sustain each cardinality level; 0 means auto-size to the level's dial count plus one window's margin")
	quick := flags.Bool("quick", false, "fast correctness-check path: 2 smaller cardinality levels instead of the full 4, unless overridden by explicit flags above")
	instanceType := flags.String("instance-type", "", "instance type of this host, recorded verbatim in the report provenance")
	out := flags.String("out", "", "output JSON path (default: pathpulse-bench-cardinality-sweep-<timestamp>.json)")
	const usage = "usage: pathpulse-bench cardinality-sweep --agent-pid PID [--http url] [--cardinalities csv] [--rate N] [--base-port N] [--num-ips N] [--hold d] [--quick] [--instance-type s] [--out path]"
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%s: %w", usage, err)
	}
	if *agentPID <= 0 {
		return fmt.Errorf("%s: --agent-pid is required", usage)
	}

	cardinalities, err := parseCSVInts(*cardinalitiesFlag)
	if err != nil {
		return fmt.Errorf("--cardinalities: %w", err)
	}
	if !flagWasSet(flags, "cardinalities") && *quick {
		cardinalities = []int{2000, 5000}
	}
	if err := validateCardinalityFlags(cardinalities, *rate, *basePort, *numIPs, *hold); err != nil {
		return err
	}

	metricsBase := strings.TrimRight(*metricsAddr, "/")
	client := &http.Client{Timeout: 5 * time.Second}

	clkTck := detectClkTck()
	daemonMetrics, err := verifyAgent(client, metricsBase, *agentPID, clkTck)
	if err != nil {
		return err
	}

	// Detect the daemon's actual aggregator window duration from a live
	// /api/v1/top snapshot (EndNS - StartNS) rather than assuming the
	// run_linux.go default of 5s, since an operator may have started the
	// daemon with a different --window.
	windowNS, err := detectWindowDurationNS(client, metricsBase)
	if err != nil {
		return fmt.Errorf("detecting aggregator window duration: %w", err)
	}
	windowSeconds := float64(windowNS) / 1e9

	maxCardinality := cardinalities[0]
	for _, c := range cardinalities {
		if c > maxCardinality {
			maxCardinality = c
		}
	}

	effectiveRate := *rate
	if effectiveRate <= 0 {
		// aggregate.go's Aggregator resets its Edges map to empty on every
		// window rotation (see Aggregator.rotate): a window only ever sees
		// unique destinations dialed *within that same window*. For
		// go_edge_cardinality_overflow to ever increment at a given
		// cardinality level, this sweep must dial through more than
		// aggregate.DefaultMaxEdges distinct destinations inside a single
		// window -- which requires rate * windowSeconds > DefaultMaxEdges.
		// A fixed 500 conn/s against a 5s window (2500 dials/window) can
		// therefore never trigger overflow at *any* cardinality level,
		// regardless of how many total unique destinations are dialed
		// across the whole run. Auto-selecting covers the highest
		// requested level with a safety margin instead of silently
		// producing an all-zero overflow curve.
		effectiveRate = int(float64(maxCardinality)/windowSeconds*1.2) + 1
		fmt.Fprintf(os.Stderr, "pathpulse-bench: --rate not given; auto-selected %d conn/s so that %d unique destinations can land inside one %.1fs aggregator window\n",
			effectiveRate, maxCardinality, windowSeconds)
	} else if float64(effectiveRate)*windowSeconds <= float64(aggregate.DefaultMaxEdges) {
		fmt.Fprintf(os.Stderr, "pathpulse-bench: WARNING: --rate=%d against a %.1fs window yields at most %.0f dials/window, "+
			"which will never exceed aggregate.DefaultMaxEdges=%d -- go_edge_cardinality_overflow is expected to stay 0 for every level; "+
			"reporting the numbers honestly either way\n",
			effectiveRate, windowSeconds, float64(effectiveRate)*windowSeconds, aggregate.DefaultMaxEdges)
	}

	if *out == "" {
		*out = fmt.Sprintf("pathpulse-bench-cardinality-sweep-%s.json", time.Now().Format("20060102-150405"))
	}

	// Build one master list of unique "ip:port" pairs, large enough for the
	// highest requested cardinality; lower levels just take a prefix, so
	// levels are nested subsets of each other rather than disjoint sets.
	master := buildDestinationList(*numIPs, *basePort, maxCardinality)

	benchConfig := map[string]any{
		"cardinalities":          cardinalities,
		"rate_requested":         *rate,
		"rate_effective":         effectiveRate,
		"base_port":              *basePort,
		"num_ips":                *numIPs,
		"hold_requested_seconds": (*hold).Seconds(),
		"quick":                  *quick,
		"http":                   metricsBase,
	}
	cfg := cardinalitySweepConfig{
		Client:        client,
		MetricsBase:   metricsBase,
		AgentPID:      *agentPID,
		ClkTck:        clkTck,
		Cardinalities: cardinalities,
		Master:        master,
		Rate:          effectiveRate,
		Hold:          *hold,
		WindowSeconds: windowSeconds,
		Quick:         *quick,
		Out:           *out,
		Provenance:    collectProvenance(liveProvenance, *agentPID, daemonMetrics, *instanceType, benchConfig),
	}
	if _, err := runCardinalitySweep(ctx, cfg); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "pathpulse-bench: wrote %s\n", cfg.Out)
	return nil
}

// cardinalitySweepConfig is everything the level loop needs, resolved.
type cardinalitySweepConfig struct {
	Client        *http.Client
	MetricsBase   string
	AgentPID      int
	ClkTck        int64
	Cardinalities []int
	Master        []string
	Rate          int
	Hold          time.Duration // 0 means auto-size per level
	WindowSeconds float64
	Quick         bool
	Out           string
	Provenance    provenance

	// runPoint runs one level; nil means runCardinalityPoint.
	runPoint func(ctx context.Context, client *http.Client, metricsBase string, agentPID int, clkTck int64,
		targets []string, rate int, hold time.Duration) (cardinalityPointResult, error)
}

// incompleteCardinalityPoint marks the level that was running when the sweep
// stopped. A level is a single run, so there is nothing to keep.
type incompleteCardinalityPoint struct {
	Cardinality int `json:"cardinality"`
}

func runCardinalitySweep(ctx context.Context, cfg cardinalitySweepConfig) (cardinalitySweepReport, error) {
	if cfg.Out != "" {
		if err := refuseExistingOutput(cfg.Out); err != nil {
			return cardinalitySweepReport{}, err
		}
	}
	runPoint := cfg.runPoint
	if runPoint == nil {
		runPoint = runCardinalityPoint
	}
	report := cardinalitySweepReport{
		reportHeader:    reportHeader{Provenance: cfg.Provenance},
		Mode:            "cardinality-sweep",
		Quick:           cfg.Quick,
		AgentPID:        cfg.AgentPID,
		ClkTck:          cfg.ClkTck,
		WindowSeconds:   cfg.WindowSeconds,
		ConnRatePerSec:  cfg.Rate,
		GeneratedAt:     time.Now().Format(time.RFC3339),
		DefaultMaxEdges: aggregate.DefaultMaxEdges,
	}

	fail := func(cardinality int, cause error) (cardinalitySweepReport, error) {
		report.FailedAt = &failedAt{Mode: report.Mode, Cardinality: &cardinality}
		report.Error = cause.Error()
		report.IncompletePoint = &incompleteCardinalityPoint{Cardinality: cardinality}
		report.FlatteningCheck = buildFlatteningCheck(report.Points, false)
		if cfg.Out == "" {
			return report, cause
		}
		return report, failPartial(cfg.Out, report, cause)
	}

	for _, cardinality := range cfg.Cardinalities {
		if cardinality > len(cfg.Master) {
			return fail(cardinality, fmt.Errorf("cardinality %d exceeds available destination space %d (increase --num-ips or lower the level)", cardinality, len(cfg.Master)))
		}
		if ctx.Err() != nil {
			return fail(cardinality, ctx.Err())
		}
		fmt.Fprintf(os.Stderr, "pathpulse-bench: cardinality=%d\n", cardinality)

		holdDuration := cfg.Hold
		if holdDuration <= 0 {
			minSeconds := float64(cardinality)/float64(cfg.Rate) + 2*cfg.WindowSeconds
			holdDuration = time.Duration(minSeconds * float64(time.Second))
		}

		point, err := runPoint(ctx, cfg.Client, cfg.MetricsBase, cfg.AgentPID, cfg.ClkTck, cfg.Master[:cardinality], cfg.Rate, holdDuration)
		if err != nil {
			return fail(cardinality, fmt.Errorf("cardinality=%d: %w", cardinality, err))
		}
		point.Cardinality = cardinality
		if msg := lowAchievedRateWarning(point, cfg.WindowSeconds); msg != "" {
			fmt.Fprintf(os.Stderr, "pathpulse-bench: WARNING: %s\n", msg)
		}
		report.Points = append(report.Points, point)

		report.FlatteningCheck = buildFlatteningCheck(report.Points, false)
		if cfg.Out != "" {
			if err := writePartial(cfg.Out, report); err != nil {
				return report, fmt.Errorf("checkpoint after cardinality=%d: %w", cardinality, err)
			}
		}
	}

	report.Complete = true
	report.Provenance.EndedAt = time.Now().UTC().Format(time.RFC3339)
	report.FlatteningCheck = buildFlatteningCheck(report.Points, true)
	if cfg.Out != "" {
		if err := writeFinal(cfg.Out, report); err != nil {
			return report, err
		}
	}
	return report, nil
}

type cardinalityPointResult struct {
	Cardinality int `json:"cardinality"`

	GeneratorN          uint64 `json:"generator_n"`
	GeneratorDialErrors uint64 `json:"generator_dial_errors"`

	HoldSeconds            float64 `json:"hold_seconds"`
	AchievedAttemptsPerSec float64 `json:"achieved_attempts_per_sec"`

	RSSUserspaceBytesSamples []uint64 `json:"rss_userspace_bytes_samples"`
	RSSUserspacePeakBytes    uint64   `json:"rss_userspace_peak_bytes"`

	DeltaEdgeCardinalityOverflow int64 `json:"delta_go_edge_cardinality_overflow"`

	MetricsPre  map[string]uint64 `json:"metrics_pre"`
	MetricsPost map[string]uint64 `json:"metrics_post"`
}

type flatteningCheck struct {
	Applicable        bool   `json:"applicable"`
	RSSAtCapBytes     uint64 `json:"rss_at_default_max_edges_bytes"`
	RSSAtHighestBytes uint64 `json:"rss_at_highest_cardinality_bytes"`
	DeltaBytes        int64  `json:"delta_bytes"`
	ToleranceBytes    int64  `json:"tolerance_bytes"`
	WithinTolerance   bool   `json:"within_tolerance"`
	Note              string `json:"note"`
}

type cardinalitySweepReport struct {
	reportHeader
	IncompletePoint *incompleteCardinalityPoint `json:"incomplete_point,omitempty"`

	Mode            string                   `json:"mode"`
	Quick           bool                     `json:"quick"`
	AgentPID        int                      `json:"agent_pid"`
	ClkTck          int64                    `json:"clk_tck"`
	WindowSeconds   float64                  `json:"aggregator_window_seconds"`
	ConnRatePerSec  int                      `json:"conn_rate_per_sec"`
	DefaultMaxEdges int                      `json:"default_max_edges"`
	GeneratedAt     string                   `json:"generated_at"`
	Points          []cardinalityPointResult `json:"points"`
	FlatteningCheck flatteningCheck          `json:"flattening_check"`
}

func runCardinalityPoint(ctx context.Context, client *http.Client, metricsBase string, agentPID int, clkTck int64,
	targets []string, rate int, hold time.Duration) (cardinalityPointResult, error) {

	preMetrics, err := fetchMetrics(client, metricsBase)
	if err != nil {
		return cardinalityPointResult{}, fmt.Errorf("pre metrics fetch: %w", err)
	}
	preAt := time.Now()

	dialer := newCyclicDialer(targets)
	dialStart := time.Now()
	// The dialer stops when its list runs out, which can be well before the
	// hold ends, so the rate is measured to the moment Run returns. runEnd is
	// read only after stopDialer, which waits for that return.
	var runEnd time.Time
	stopDialer := startDialer(ctx, func(c context.Context) {
		dialer.Run(c, rate)
		runEnd = time.Now()
	})
	defer stopDialer()

	var rssSamples []uint64
	var rssPeak uint64
	ticker := time.NewTicker(1 * time.Second)
	deadline := time.Now().Add(hold)
	for time.Now().Before(deadline) {
		select {
		case <-ticker.C:
		case <-ctx.Done():
			ticker.Stop()
			return cardinalityPointResult{}, ctx.Err()
		}
		rss, err := readVmRSSBytes(agentPID)
		if err != nil {
			ticker.Stop()
			return cardinalityPointResult{}, fmt.Errorf("rss sample: %w", err)
		}
		rssSamples = append(rssSamples, rss)
		if rss > rssPeak {
			rssPeak = rss
		}
	}
	ticker.Stop()
	if len(rssSamples) == 0 {
		return cardinalityPointResult{}, fmt.Errorf("no rss samples collected in a %v hold", hold)
	}

	stopDialer()
	dialElapsed := runEnd.Sub(dialStart)
	if !(dialElapsed > 0) {
		return cardinalityPointResult{}, fmt.Errorf("dialer ran for %v", dialElapsed)
	}
	if !dialer.Wait(5 * time.Second) {
		fmt.Fprintf(os.Stderr, "pathpulse-bench: WARNING: dials still in flight after 5s drain timeout\n")
	}

	postMetrics, err := fetchMetrics(client, metricsBase)
	if err != nil {
		return cardinalityPointResult{}, fmt.Errorf("post metrics fetch: %w", err)
	}

	postAt := time.Now()
	if err := requireUptimeAdvanced(preMetrics, postMetrics, postAt.Sub(preAt)); err != nil {
		return cardinalityPointResult{}, err
	}
	overflow, err := counterDelta(preMetrics, postMetrics, "go_edge_cardinality_overflow")
	if err != nil {
		return cardinalityPointResult{}, err
	}

	attempts, errs := dialer.Snapshot()

	return cardinalityPointResult{
		GeneratorN:                   attempts,
		GeneratorDialErrors:          errs,
		HoldSeconds:                  hold.Seconds(),
		AchievedAttemptsPerSec:       float64(attempts) / dialElapsed.Seconds(),
		RSSUserspaceBytesSamples:     rssSamples,
		RSSUserspacePeakBytes:        rssPeak,
		DeltaEdgeCardinalityOverflow: overflow,
		MetricsPre:                   preMetrics,
		MetricsPost:                  postMetrics,
	}, nil
}

// lowAchievedRateWarning returns a warning when a level above the cap was
// dialed more slowly than the rate needed to put DefaultMaxEdges distinct
// destinations into one aggregator window, in which case no overflow can be
// expected there.
func lowAchievedRateWarning(p cardinalityPointResult, windowSeconds float64) string {
	if p.Cardinality <= aggregate.DefaultMaxEdges || windowSeconds <= 0 {
		return ""
	}
	needed := float64(aggregate.DefaultMaxEdges) / windowSeconds
	if p.AchievedAttemptsPerSec >= needed {
		return ""
	}
	return fmt.Sprintf("cardinality=%d achieved %.0f attempts/s, below the %.0f/s needed to fill a %.1fs window past aggregate.DefaultMaxEdges=%d; overflow cannot be expected",
		p.Cardinality, p.AchievedAttemptsPerSec, needed, windowSeconds, aggregate.DefaultMaxEdges)
}

// buildFlatteningCheck compares RSS at aggregate.DefaultMaxEdges against RSS
// at the highest tested cardinality. It never hard-fails: numbers are
// reported honestly whether or not the flattening property held. The
// comparison is applicable only when the sweep completed, the highest level
// is above the cap, and the highest level actually overflowed: without
// overflow the cap was never hit and RSS has no reason to flatten.
func buildFlatteningCheck(points []cardinalityPointResult, complete bool) flatteningCheck {
	var atCap uint64
	var haveCap bool
	var highest cardinalityPointResult
	for i, p := range points {
		if p.Cardinality == aggregate.DefaultMaxEdges {
			atCap, haveCap = p.RSSUserspacePeakBytes, true
		}
		if i == 0 || p.Cardinality > highest.Cardinality {
			highest = p
		}
	}

	check := flatteningCheck{
		RSSAtHighestBytes: highest.RSSUserspacePeakBytes,
		ToleranceBytes:    flatteningToleranceBytes,
		Note: "Expects RSS to flatten once cardinality exceeds aggregate.DefaultMaxEdges, since the Aggregator " +
			"rejects new edges past the cap per window. Not a hard failure if it doesn't hold -- reported honestly either way.",
	}
	var reasons []string
	if !complete {
		reasons = append(reasons, "the sweep did not complete")
	}
	if len(points) == 0 || highest.Cardinality <= aggregate.DefaultMaxEdges {
		reasons = append(reasons, "the highest level is not above aggregate.DefaultMaxEdges")
	}
	if highest.DeltaEdgeCardinalityOverflow <= 0 {
		reasons = append(reasons, "delta_go_edge_cardinality_overflow is 0 at the highest level, so the cap was never hit")
	}
	if !haveCap {
		reasons = append(reasons, "no level at exactly aggregate.DefaultMaxEdges was run")
	}
	if len(reasons) > 0 {
		check.Note += " comparison skipped (applicable=false -- an inapplicable check, not a failed one): " + strings.Join(reasons, "; ") + "."
		return check
	}
	check.Applicable = true
	check.RSSAtCapBytes = atCap
	check.DeltaBytes = int64(highest.RSSUserspacePeakBytes) - int64(atCap)
	check.WithinTolerance = check.DeltaBytes <= flatteningToleranceBytes
	return check
}

// detectWindowDurationNS queries /api/v1/top once and returns EndNS-StartNS
// -- the daemon's actual aggregator window duration -- rather than assuming
// run_linux.go's 5s default, which an operator may have overridden.
func detectWindowDurationNS(client *http.Client, metricsBase string) (uint64, error) {
	resp, err := fetchTop(client, metricsBase, 30*time.Second)
	if err != nil {
		return 0, err
	}
	if resp.Window.EndNS <= resp.Window.StartNS {
		return 0, fmt.Errorf("unexpected window bounds: start_ns=%d end_ns=%d", resp.Window.StartNS, resp.Window.EndNS)
	}
	return resp.Window.EndNS - resp.Window.StartNS, nil
}

// buildDestinationList returns up to n unique "ip:port" strings on
// 127.0.0.1..127.0.0.<numIPs> (all loopback, so no raw sockets or
// spoofing are needed), starting at basePort and incrementing the port
// before advancing to the next IP.
func buildDestinationList(numIPs, basePort, n int) []string {
	if numIPs <= 0 {
		numIPs = 1
	}
	out := make([]string, 0, n)
	portsPerIP := n/numIPs + 1
	for ipIdx := 0; ipIdx < numIPs && len(out) < n; ipIdx++ {
		ip := fmt.Sprintf("127.0.0.%d", ipIdx+1)
		for p := 0; p < portsPerIP && len(out) < n; p++ {
			port := basePort + p
			if port > 65535 {
				break
			}
			out = append(out, fmt.Sprintf("%s:%d", ip, port))
		}
	}
	return out
}

// validateCardinalityFlags checks the resolved (post --quick) flag values
// before anything touches the network or sizes a slice from them.
func validateCardinalityFlags(cardinalities []int, rate, basePort, numIPs int, hold time.Duration) error {
	if err := requirePositive("--cardinalities", cardinalities); err != nil {
		return err
	}
	if rate < 0 {
		return fmt.Errorf("--rate: %d must not be negative (0 auto-selects)", rate)
	}
	if err := requireRange("--base-port", basePort, 1, 65535); err != nil {
		return err
	}
	if err := requireRange("--num-ips", numIPs, 1, 255); err != nil {
		return err
	}
	return requireAtLeast("--hold", hold, 0)
}
