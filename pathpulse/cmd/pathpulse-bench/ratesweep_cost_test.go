package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readBPFStats(v string) func(string) ([]byte, error) {
	return func(name string) ([]byte, error) {
		if name != bpfStatsPath {
			return nil, fs.ErrNotExist
		}
		return []byte(v), nil
	}
}

// pinnedCostCfg is a cost calibration run in the pinned shape.
func pinnedCostCfg(out string, runPoint func(context.Context, rateSweepConfig, int, int, string) (runResult, error)) rateSweepConfig {
	cfg := rateCfg(out, runPoint)
	cfg.Rates, cfg.Repeats = []int{1000}, costCalRepeats
	cfg.Warmup, cfg.Steady, cfg.Cooldown = costCalWarmup, costCalSteady, costCalCooldown
	cfg.CostCalibration, cfg.SelfTarget = true, true
	cfg.readFile = readBPFStats("1\n")
	return cfg
}

func TestRequireCostCalibration(t *testing.T) {
	ok := func(*rateSweepConfig) {}
	for _, c := range []struct {
		name string
		edit func(*rateSweepConfig)
		read func(string) ([]byte, error)
		want string
	}{
		{"pinned shape", ok, readBPFStats("1\n"), ""},
		{"with a loss tolerance", func(c *rateSweepConfig) { c.HasLossTolerance, c.LossTolerance = true, 3 }, readBPFStats("1"), "--loss-tolerance"},
		{"quick", func(c *rateSweepConfig) { c.Quick = true }, readBPFStats("1"), "--quick"},
		{"another rate", func(c *rateSweepConfig) { c.Rates = []int{500} }, readBPFStats("1"), "--rates [500]"},
		{"two rates", func(c *rateSweepConfig) { c.Rates = []int{1000, 1500} }, readBPFStats("1"), "--rates [1000 1500]"},
		{"two repeats", func(c *rateSweepConfig) { c.Repeats = 2 }, readBPFStats("1"), "--repeats 2"},
		{"short warmup", func(c *rateSweepConfig) { c.Warmup = 2 * time.Second }, readBPFStats("1"), "warmup 2s"},
		{"long steady", func(c *rateSweepConfig) { c.Steady = time.Minute }, readBPFStats("1"), "steady 1m0s"},
		{"no cooldown", func(c *rateSweepConfig) { c.Cooldown = 0 }, readBPFStats("1"), "cooldown 0s"},
		{"external target", func(c *rateSweepConfig) { c.SelfTarget = false }, readBPFStats("1"), "--target is set"},
		{"bpf stats off", ok, readBPFStats("0\n"), "bpf_stats_enabled is \"0\""},
		{"bpf stats unreadable", ok, func(string) ([]byte, error) { return nil, errors.New("denied") }, "cannot read kernel.bpf_stats_enabled"},
	} {
		cfg := pinnedCostCfg("", nil)
		c.edit(&cfg)
		err := requireCostCalibration(cfg, c.read)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: error %v, want %q", c.name, err, c.want)
		}
	}
	// A run that is not the calibration is not held to any of it.
	if err := requireCostCalibration(rateSweepConfig{Quick: true, Rates: []int{1}}, readBPFStats("0")); err != nil {
		t.Errorf("a plain sweep: %v", err)
	}
}

func TestRequireNoSubscribers(t *testing.T) {
	if err := requireNoSubscribers(map[string]uint64{"live_subscribers": 0}); err != nil {
		t.Error(err)
	}
	if err := requireNoSubscribers(map[string]uint64{"live_subscribers": 2}); err == nil || !strings.Contains(err.Error(), "2 live subscriber") {
		t.Errorf("a subscriber: %v", err)
	}
	if err := requireNoSubscribers(map[string]uint64{}); err == nil || !strings.Contains(err.Error(), "no live_subscribers gauge") {
		t.Errorf("no gauge: %v", err)
	}
	if err := requireNoSubscribers(nil); err == nil {
		t.Error("a nil snapshot passed")
	}
}

func TestCostCalibrationRate(t *testing.T) {
	if got, err := costCalibrationRate(); err != nil || got != 1000 {
		t.Errorf("rate %d, %v", got, err)
	}
}

// The calibration's start line carries its role, the report records the pinned
// settings, and a run that is not pinned is refused before any ledger line.
func TestRateSweepCostCalibrationWiring(t *testing.T) {
	runPoint := func(context.Context, rateSweepConfig, int, int, string) (runResult, error) { return fakeRun(1), nil }
	out := filepath.Join(t.TempDir(), "cost.json")
	cfg := pinnedCostCfg(out, runPoint)
	cfg.Provenance.BenchConfig = rateBenchConfig(cfg)
	cfg.Provenance.Host.BootID, cfg.Provenance.Host.MachineID = "boot-1", "machine-a"
	if _, err := runRateSweep(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	lines := readLedgerLines(t, cfg.LedgerPath)
	if len(lines) != 3 || lines[1]["cost_calibration"] != true || lines[1]["loss_tolerance"] != nil {
		t.Fatalf("ledger lines %v", lines)
	}
	if rateSweepRole(&ledgerStart{Subcommand: "rate-sweep", CostCalibration: true}) != roleBPFCost {
		t.Error("the start line is not the cost calibration's role")
	}
	bc := rateBenchConfig(cfg)
	if bc["cost_calibration"] != true || bc["self_target"] != true {
		t.Errorf("bench_config %v", bc)
	}
	if bc := rateBenchConfig(rateCfg("", nil)); bc["cost_calibration"] != false || bc["self_target"] != false {
		t.Errorf("a plain sweep's bench_config %v", bc)
	}

	for _, c := range []struct {
		name string
		edit func(*rateSweepConfig)
		want string
	}{
		{"bpf stats off", func(c *rateSweepConfig) { c.readFile = readBPFStats("0") }, "bpf_stats_enabled"},
		{"loss tolerance", func(c *rateSweepConfig) { c.HasLossTolerance = true }, "--loss-tolerance"},
		{"two repeats", func(c *rateSweepConfig) { c.Repeats = 2 }, "--repeats 2"},
	} {
		out := filepath.Join(t.TempDir(), "cost.json")
		cfg := pinnedCostCfg(out, runPoint)
		c.edit(&cfg)
		_, err := runRateSweep(context.Background(), cfg)
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "cost calibration run") {
			t.Errorf("%s: error %v, want %q", c.name, err, c.want)
		}
		if _, statErr := os.Stat(cfg.LedgerPath); !errors.Is(statErr, fs.ErrNotExist) {
			t.Errorf("%s: a refused run touched the ledger: %v", c.name, statErr)
		}
	}
}
