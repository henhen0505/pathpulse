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
	if cfg.Mode == overheadAA {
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
	mode := flags.String("mode", overheadOnOff, "on-off, or aa (off vs off, the noise-floor control)")
	load := flags.String("load", "fixed:1000", "load: fixed:RATE (closed:W is not implemented yet)")
	blocks := flags.Int("blocks", 10, "number of blocks (one on arm and one off arm each)")
	seed := flags.Int64("seed", 1, "seed for the arm order of each block")
	warmup := flags.Duration("warmup", 10*time.Second, "warmup before the measured window")
	steady := flags.Duration("steady", 60*time.Second, "measured window")
	settleTW := flags.Uint64("settle-tw", 100, "wait until /proc/net/sockstat TCP tw is at or below this before each arm")
	settleMax := flags.Duration("settle-max", 5*time.Minute, "longest settle wait; hitting it invalidates the block")
	stealLimit := flags.Float64("steal-limit-pct", 0, "steal percent of total CPU over which a block is excluded (required)")
	window := flags.String("window", "", "daemon --window (empty: the daemon default)")
	ringPoll := flags.String("ring-poll-interval", "", "daemon --ring-poll-interval (empty: the daemon default)")
	collectorURL := flags.String("collector-url", "", "daemon --collector-url (empty: collector off)")
	instanceType := flags.String("instance-type", "", "instance type of this host, recorded verbatim in the report provenance")
	out := flags.String("out", "", "output JSON path (default: pathpulse-bench-overhead-<timestamp>.json)")
	const usage = "usage: pathpulse-bench overhead --agent-bin path --mode on-off|aa --load fixed:R --steal-limit-pct X [--blocks N] [--seed N] [--warmup d] [--steady d] [--settle-tw N] [--settle-max d] [--window d] [--ring-poll-interval d] [--collector-url u] [--instance-type s] [--out path]"
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%s: %w", usage, err)
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("%s", usage)
	}
	if *mode != overheadOnOff && *mode != overheadAA {
		return fmt.Errorf("--mode %q: want on-off or aa", *mode)
	}
	spec, err := parseLoadSpec(*load)
	if err != nil {
		return err
	}
	if *blocks < 1 {
		return fmt.Errorf("--blocks: %d must be at least 1", *blocks)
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

	clkTck := detectClkTck()
	cfg := overheadConfig{
		AgentBin:      bin,
		Mode:          *mode,
		Load:          spec,
		Blocks:        *blocks,
		Seed:          *seed,
		Warmup:        *warmup,
		Steady:        *steady,
		SettleTW:      *settleTW,
		SettleMax:     *settleMax,
		StealLimitPct: *stealLimit,
		Window:        *window,
		RingPoll:      *ringPoll,
		CollectorURL:  *collectorURL,
		Out:           *out,
		ClkTck:        clkTck,
	}
	benchConfig := map[string]any{
		"agent_bin":          bin,
		"mode":               *mode,
		"load":               spec.String(),
		"blocks":             *blocks,
		"seed":               *seed,
		"block_order":        blockOrders(*mode, *blocks, *seed),
		"warmup":             warmup.String(),
		"steady":             steady.String(),
		"settle_tw":          *settleTW,
		"settle_max":         settleMax.String(),
		"steal_limit_pct":    *stealLimit,
		"window":             orDefault(*window),
		"ring_poll_interval": orDefault(*ringPoll),
		"collector_url":      orDefault(*collectorURL),
		"collector_enabled":  *collectorURL != "",
		"top_polling":        false,
	}
	cfg.Provenance = overheadProvenance(liveProvenance, cfg, benchConfig, *instanceType)

	report, err := runOverhead(ctx, liveOverheadEnv(clkTck), cfg)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "pathpulse-bench: wrote %s (%d valid, %d excluded for steal, %d invalid of %d blocks)\n",
		cfg.Out, report.BlocksValid, report.BlocksExcluded, report.BlocksInvalid, report.Requested)
	if report.BlocksValid == 0 {
		return fmt.Errorf("overhead: no valid blocks")
	}
	return nil
}

func orDefault(s string) string {
	if s == "" {
		return "default"
	}
	return s
}
