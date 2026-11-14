package main

import (
	"context"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"time"
)

// overheadProvenance is collectProvenance for a run that starts its own
// daemon per arm: there is no daemon PID to read at start. An aa run has no
// agent at all. An on-off run records the build info of the binary it will
// exec; each on arm records the running process's own.
func overheadProvenance(src provenanceSources, cfg overheadConfig, benchConfig any, instanceType string) provenance {
	p := collectProvenance(src, 0, nil, instanceType, benchConfig)
	if cfg.Mode == overheadAA || cfg.Mode == overheadCalibrate {
		p.DaemonBinary = binaryInfo{
			VCS:         vcsInfo{Revision: "unknown", Modified: "unknown"},
			GoVersion:   "unknown",
			Race:        raceUnknown,
			Unavailable: "agent absent",
		}
		p.DaemonConfig = daemonConfig{Flags: []string{}, RingPollNote: "agent absent"}
		return p
	}
	p.DaemonBinary = binaryInfoFor(src.daemonBuildInfo, cfg.AgentBin)
	spec := daemonSpec{HTTPAddr: "<private loopback>", SocketPath: "<temp dir>", Window: cfg.Window, RingPoll: cfg.RingPoll, CollectorURL: cfg.CollectorURL}
	p.DaemonConfig = daemonConfig{
		Flags:            spec.args(),
		CollectorEnabled: cfg.CollectorURL != "",
		RingPollNote:     "recorded per on arm from the daemon's ring_poll_interval_ms gauge",
	}
	return p
}

func runOverheadCmd(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("overhead", flag.ContinueOnError)
	agentBin := flags.String("agent-bin", "", "path to the pathpulse binary, which must be named pathpulse (required for --mode on-off)")
	mode := flags.String("mode", overheadOnOff, "on-off, aa (off vs off, the noise-floor control), or calibrate (off arms only, to choose the closed-loop W)")
	load := flags.String("load", "fixed:1000", "load: fixed:RATE, closed:W, or with --mode calibrate closed:W1,W2,...")
	blocks := flags.Int("blocks", 10, "number of blocks (one on arm and one off arm each; even for on-off and aa; calibrate defaults to 3 passes)")
	seed := flags.Uint64("seed", 0, "plumbing runs only: fix the arm-order seed (default: derived from the boot id, which a published run needs)")
	warmup := flags.Duration("warmup", 10*time.Second, "warmup before the measured window")
	steady := flags.Duration("steady", 60*time.Second, "measured window")
	settleTW := flags.Uint64("settle-tw", 100, "wait until /proc/net/sockstat TCP tw is at or below this before each arm")
	settleMax := flags.Duration("settle-max", 5*time.Minute, "longest settle wait; hitting it invalidates the block")
	stealLimit := flags.Float64("steal-limit-pct", 0, "steal percent of total CPU over which a block is excluded (required)")
	window := flags.String("window", "", "daemon --window (empty: the daemon default)")
	ringPoll := flags.String("ring-poll-interval", "", "daemon --ring-poll-interval (empty: the daemon default)")
	collectorURL := flags.String("collector-url", "", "daemon --collector-url (empty: collector off)")
	instanceType := flags.String("instance-type", "", "instance type of this host, recorded verbatim in the report provenance")
	numIPs := flags.Int("num-ips", 1, "closed load: spread dials over 127.0.0.1..127.0.0.N (1..255) so ephemeral ports are not exhausted before the CPU saturates")
	maxIdle := flags.Float64("max-idle-pct", 0, "closed load: a block counts only if the off arm's system idle percent is below this (required with closed:)")
	maxConnErr := flags.Float64("max-connect-error-frac", 0, "closed load: dial errors allowed as a fraction of attempts, 0..1")
	out := flags.String("out", "", "output JSON path (default: pathpulse-bench-overhead-<timestamp>.json)")
	ledgerPath := flags.String("ledger", defaultLedgerPath, "append-only run ledger; always on. Any other path makes the run unpublishable")
	const usage = "usage: pathpulse-bench overhead --agent-bin path --mode on-off|aa|calibrate --load fixed:R|closed:W|closed:W1,W2,... --steal-limit-pct X [--max-idle-pct X] [--num-ips N] [--max-connect-error-frac F] [--blocks N] [--seed N] [--warmup d] [--steady d] [--settle-tw N] [--settle-max d] [--window d] [--ring-poll-interval d] [--collector-url u] [--instance-type s] [--out path] [--ledger path]"
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%s: %w", usage, err)
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("%s", usage)
	}
	if *mode != overheadOnOff && *mode != overheadAA && *mode != overheadCalibrate {
		return fmt.Errorf("--mode %q: want on-off, aa or calibrate", *mode)
	}
	var spec loadSpec
	var workerList []int
	var err error
	if *mode == overheadCalibrate {
		if workerList, err = parseWorkerList(*load); err != nil {
			return err
		}
		spec = loadSpec{Kind: loadClosed, Workers: workerList[0]}
	} else if spec, err = parseLoadSpec(*load); err != nil {
		return err
	}
	if spec.Kind == loadClosed {
		if !flagWasSet(flags, "max-idle-pct") {
			return fmt.Errorf("%s: --max-idle-pct is required with a closed load and must be set before the run", usage)
		}
		if math.IsNaN(*maxIdle) || *maxIdle <= 0 || *maxIdle > 100 {
			return fmt.Errorf("--max-idle-pct: %v is outside (0, 100]", *maxIdle)
		}
		if math.IsNaN(*maxConnErr) || *maxConnErr < 0 || *maxConnErr > 1 {
			return fmt.Errorf("--max-connect-error-frac: %v is outside 0..1", *maxConnErr)
		}
		if *numIPs < 1 || *numIPs > maxIPs {
			return fmt.Errorf("--num-ips: %d is outside 1..%d", *numIPs, maxIPs)
		}
		spec.NumIPs = *numIPs
	} else {
		for _, name := range []string{"num-ips", "max-idle-pct", "max-connect-error-frac"} {
			if flagWasSet(flags, name) {
				return fmt.Errorf("--%s applies only to a closed load, not %s", name, spec)
			}
		}
	}
	*blocks = effectiveBlocks(*mode, flagWasSet(flags, "blocks"), *blocks)
	if *blocks < 1 {
		return fmt.Errorf("--blocks: %d must be at least 1", *blocks)
	}
	if *mode != overheadCalibrate && *blocks%2 != 0 {
		return fmt.Errorf("--blocks: %d is odd; --mode %s needs an even count so exactly half the blocks run the test arm first", *blocks, *mode)
	}
	if *warmup < 0 || *steady <= 0 || *settleMax <= 0 {
		return fmt.Errorf("--warmup must not be negative; --steady and --settle-max must be positive")
	}
	if !flagWasSet(flags, "steal-limit-pct") {
		return fmt.Errorf("%s: --steal-limit-pct is required and must be set before the run", usage)
	}
	if math.IsNaN(*stealLimit) || *stealLimit < 0 || *stealLimit > 100 {
		return fmt.Errorf("--steal-limit-pct: %v is outside 0..100", *stealLimit)
	}
	bin := *agentBin
	if *mode == overheadOnOff {
		if bin == "" {
			return fmt.Errorf("%s: --agent-bin is required for --mode on-off", usage)
		}
		abs, err := filepath.Abs(bin)
		if err != nil {
			return fmt.Errorf("--agent-bin %q: %w", bin, err)
		}
		bin = abs
		if filepath.Base(bin) != agentComm {
			return fmt.Errorf("--agent-bin %s must be named %q: the daemon's comm is taken from the file name", bin, agentComm)
		}
		if st, err := os.Stat(bin); err != nil || st.IsDir() {
			return fmt.Errorf("--agent-bin %s: not a usable file (%v)", bin, err)
		}
	}
	if *out == "" {
		*out = fmt.Sprintf("pathpulse-bench-overhead-%s.json", time.Now().Format("20060102-150405"))
	}

	seedLoad := spec.String()
	if *mode == overheadCalibrate {
		seedLoad = "closed:" + joinInts(workerList)
	}
	var explicitSeed *uint64
	if flagWasSet(flags, "seed") {
		explicitSeed = seed
	}
	runSeed, seedSource, err := resolveSeed(explicitSeed, readTrimmed(liveProvenance, bootIDPath), *mode, seedLoad)
	if err != nil {
		return err
	}

	clkTck := detectClkTck()
	cfg := overheadConfig{
		AgentBin:          bin,
		Mode:              *mode,
		Load:              spec,
		Blocks:            *blocks,
		Seed:              runSeed,
		SeedSource:        seedSource,
		Warmup:            *warmup,
		Steady:            *steady,
		SettleTW:          *settleTW,
		SettleMax:         *settleMax,
		StealLimitPct:     *stealLimit,
		MaxIdlePct:        *maxIdle,
		MaxConnectErrFrac: *maxConnErr,
		Workers:           workerList,
		Window:            *window,
		RingPoll:          *ringPoll,
		CollectorURL:      *collectorURL,
		Out:               *out,
		LedgerPath:        *ledgerPath,
		ClkTck:            clkTck,
	}
	benchConfig := map[string]any{
		"agent_bin":              bin,
		"mode":                   *mode,
		"load":                   spec.String(),
		"blocks":                 *blocks,
		"seed":                   runSeed,
		"seed_source":            seedSource,
		"seed_method":            seedMethod,
		"block_order":            orderFor(*mode, *blocks, runSeed),
		"warmup":                 warmup.String(),
		"steady":                 steady.String(),
		"settle_tw":              *settleTW,
		"settle_max":             settleMax.String(),
		"steal_limit_pct":        *stealLimit,
		"window":                 orDefault(*window),
		"ring_poll_interval":     orDefault(*ringPoll),
		"collector_url":          orDefault(*collectorURL),
		"collector_enabled":      *collectorURL != "",
		"top_polling":            false,
		"num_ips":                spec.NumIPs,
		"max_idle_pct":           *maxIdle,
		"max_connect_error_frac": *maxConnErr,
		"worker_list":            workerList,
	}
	cfg.Provenance = overheadProvenance(liveProvenance, cfg, benchConfig, *instanceType)

	if *mode == overheadCalibrate {
		rep, err := runCalibrate(ctx, liveOverheadEnv(clkTck), cfg)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "pathpulse-bench: wrote %s (recommended_w: %s)\n", cfg.Out, recommendedText(rep.RecommendedW, rep.RecommendedReason))
		return nil
	}

	report, err := runOverhead(ctx, liveOverheadEnv(clkTck), cfg)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "pathpulse-bench: wrote %s (%d valid, %d excluded for steal, %d excluded for environment, %d invalid of %d blocks)\n",
		cfg.Out, report.BlocksValid, report.BlocksExcluded, report.BlocksExclEnv, report.BlocksInvalid, report.Requested)
	if report.BlocksValid == 0 {
		return fmt.Errorf("overhead: no valid blocks")
	}
	return nil
}

// effectiveBlocks is --blocks, except that calibrate defaults to
// minCalibrationPasses passes when the flag is not given.
func effectiveBlocks(mode string, set bool, blocks int) int {
	if mode == overheadCalibrate && !set {
		return minCalibrationPasses
	}
	return blocks
}

func orDefault(s string) string {
	if s == "" {
		return "default"
	}
	return s
}

// orderFor is the arm order of each block; calibrate has no arm pairs.
func orderFor(mode string, blocks int, seed uint64) any {
	if mode == overheadCalibrate {
		return nil
	}
	// The block count was checked by the caller, so this cannot fail.
	orders, _ := blockOrders(mode, blocks, seed)
	return orders
}

func recommendedText(w *int, reason string) string {
	if w == nil {
		return "none (" + reason + ")"
	}
	return fmt.Sprintf("%d (%s)", *w, reason)
}
