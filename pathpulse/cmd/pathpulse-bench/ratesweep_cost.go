package main

// The BPF cost calibration is a rate-sweep run of its own claim role
// (--cost-calibration). Its shape is pinned, so that it cannot be re-tuned
// after the on-off result is known: the fixed on-off rate, three repeats of the
// rate-sweep defaults, the self-target, the 10 Hz observer and the shipped
// daemon. The run refuses before its ledger start line when any of that is
// off, and overhead-report checks the same pins again from the report
// (bpfCostRefusals).

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// The cost calibration's pinned repeats and phase lengths: the rate-sweep
// defaults.
const (
	costCalRepeats  = 3
	costCalWarmup   = 5 * time.Second
	costCalSteady   = 30 * time.Second
	costCalCooldown = 5 * time.Second
)

// costCalibrationRate is the one rate the calibration runs at: the fixed
// on-off rate of the scope.
func costCalibrationRate() (int, error) {
	l, err := parseLoadSpec(scopeFixedLoad)
	if err != nil {
		return 0, fmt.Errorf("the scope's fixed load: %w", err)
	}
	return l.Rate, nil
}

// requireCostCalibration refuses a --cost-calibration run that is not the
// pinned one. read reads the bpf_stats sysctl. A run without the flag passes.
func requireCostCalibration(cfg rateSweepConfig, read func(string) ([]byte, error)) error {
	if !cfg.CostCalibration {
		return nil
	}
	rate, err := costCalibrationRate()
	if err != nil {
		return err
	}
	switch {
	case cfg.HasLossTolerance:
		return errors.New("it cannot be combined with --loss-tolerance: the loss run is a different role")
	case cfg.Quick:
		return errors.New("it cannot be combined with --quick: a quick run is a correctness check and never a result")
	case len(cfg.Rates) != 1 || cfg.Rates[0] != rate:
		return fmt.Errorf("--rates %v: the calibration runs at the fixed on-off rate only, --rates %d", cfg.Rates, rate)
	case cfg.Repeats != costCalRepeats:
		return fmt.Errorf("--repeats %d: the calibration takes %d repeats", cfg.Repeats, costCalRepeats)
	case cfg.Warmup != costCalWarmup || cfg.Steady != costCalSteady || cfg.Cooldown != costCalCooldown:
		return fmt.Errorf("warmup %v, steady %v and cooldown %v: the calibration runs %v, %v and %v", cfg.Warmup, cfg.Steady, cfg.Cooldown, costCalWarmup, costCalSteady, costCalCooldown)
	case !cfg.SelfTarget:
		return errors.New("--target is set: the calibration dials the self-hosted listener")
	}
	data, err := read(bpfStatsPath)
	if err != nil {
		return fmt.Errorf("cannot read kernel.bpf_stats_enabled: %w", err)
	}
	if v := strings.TrimSpace(string(data)); v != "1" {
		return fmt.Errorf("kernel.bpf_stats_enabled is %q, not \"1\": the program run times would not be collected", v)
	}
	return nil
}

// requireNoSubscribers refuses a daemon with a live /top or event subscriber:
// the calibration prices the agent as the CPU arms run it, with none.
func requireNoSubscribers(m map[string]uint64) error {
	n, ok := m["live_subscribers"]
	switch {
	case !ok:
		return errors.New("the daemon's /metrics has no live_subscribers gauge, so a subscriber cannot be ruled out")
	case n != 0:
		return fmt.Errorf("the daemon has %d live subscriber(s); the calibration needs none", n)
	}
	return nil
}
