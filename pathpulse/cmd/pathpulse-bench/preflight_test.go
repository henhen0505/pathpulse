package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeSysfs(clocksource string) func(string) ([]byte, error) {
	return func(name string) ([]byte, error) {
		if name == clocksourcePath {
			return []byte(clocksource + "\n"), nil
		}
		return nil, os.ErrNotExist
	}
}

func TestRequireClocksource(t *testing.T) {
	for _, name := range clocksourceAllowlist {
		if err := requireClocksource(fakeSysfs(name)); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	for _, name := range []string{"jiffies", "hpet", "acpi_pm", ""} {
		if err := requireClocksource(fakeSysfs(name)); err == nil || !strings.Contains(err.Error(), "clocksource") {
			t.Errorf("%q: err = %v, want a clocksource refusal", name, err)
		}
	}
	if err := requireClocksource(func(string) ([]byte, error) { return nil, os.ErrPermission }); err == nil {
		t.Error("an unreadable clocksource was accepted")
	}
}

func TestRequireDaemonEndpoint(t *testing.T) {
	for _, ok := range []string{"http://127.0.0.1:7780", "http://127.0.0.1:7780/", "http://10.0.0.5"} {
		if err := requireDaemonEndpoint(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://localhost:7780", "http://[::1]:7780", "http://example.com:80", "127.0.0.1:7780", ""} {
		if err := requireDaemonEndpoint(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// An overhead run on a host with a coarse clocksource refuses before its ledger
// start line, in both modes.
func TestOverheadRefusesClocksourceBeforeTheLedger(t *testing.T) {
	for _, mode := range []string{overheadOnOff, overheadAA} {
		h := newFakeHost(t)
		h.files[clocksourcePath] = "jiffies\n"
		cfg := testOverheadConfig(t, mode)
		_, err := runOverhead(context.Background(), h.env(), cfg)
		if err == nil || !strings.Contains(err.Error(), "clocksource") {
			t.Fatalf("%s: err = %v, want a clocksource refusal", mode, err)
		}
		if fileExists(cfg.LedgerPath) || fileExists(cfg.Out) || h.started != 0 {
			t.Errorf("%s: a refused run left a ledger %v, report %v, or started %d daemons", mode, fileExists(cfg.LedgerPath), fileExists(cfg.Out), h.started)
		}
	}
	h := newFakeHost(t)
	h.files[clocksourcePath] = "tsc\n"
	if err := requireClocksource(h.env().readFile); err != nil {
		t.Errorf("tsc refused: %v", err)
	}
}

// A loss run refuses a coarse clocksource, or a --http that is not an IPv4
// literal, before its ledger start line. A plain rate-sweep needs neither.
func TestLossRunRefusesHostBeforeTheLedger(t *testing.T) {
	ran := 0
	runPoint := func(context.Context, rateSweepConfig, int, int, string) (runResult, error) {
		ran++
		return fakeRun(1), nil
	}
	setup := func(t *testing.T, loss bool, clock, addr string) (rateSweepConfig, string) {
		out := filepath.Join(t.TempDir(), "r.json")
		cfg := rateCfg(out, runPoint)
		cfg.MetricsAddr = addr
		cfg.readFile = func(name string) ([]byte, error) {
			switch name {
			case clocksourcePath:
				return []byte(clock + "\n"), nil
			case tcpMaxTWBucketsPath:
				return []byte("131072\n"), nil
			}
			return nil, os.ErrNotExist
		}
		if loss {
			cfg.LossTolerance, cfg.HasLossTolerance = ohrLossTol, true
		}
		return cfg, out
	}
	for _, c := range []struct {
		name        string
		clock, addr string
		want        string
	}{
		{"jiffies", "jiffies", "http://127.0.0.1:7780", "clocksource"},
		{"hostname endpoint", "tsc", "http://localhost:7780", "IPv4-literal"},
		{"ipv6 endpoint", "tsc", "http://[::1]:7780", "IPv4-literal"},
	} {
		cfg, out := setup(t, true, c.clock, c.addr)
		_, err := runRateSweep(context.Background(), cfg)
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "loss run") {
			t.Errorf("%s: error %v, want %q", c.name, err, c.want)
		}
		if fileExists(cfg.LedgerPath) || fileExists(out) || fileExists(partialPath(out)) || ran != 0 {
			t.Errorf("%s: a refused loss run left a ledger %v, report %v, or ran %d repeats", c.name, fileExists(cfg.LedgerPath), fileExists(out), ran)
		}
	}
	cfg, _ := setup(t, true, "tsc", "http://127.0.0.1:7780")
	if _, err := runRateSweep(context.Background(), cfg); err != nil {
		t.Errorf("tsc with an IPv4 endpoint: %v", err)
	}
	cfg, _ = setup(t, false, "jiffies", "http://localhost:7780")
	if _, err := runRateSweep(context.Background(), cfg); err != nil {
		t.Errorf("a plain rate-sweep must not need the host checks: %v", err)
	}
}

// The ground-truth subcommand refuses both before it contacts the daemon or
// writes anything.
func TestGroundTruthCmdRefusesHostFirst(t *testing.T) {
	old := readSysfs
	t.Cleanup(func() { readSysfs = old })
	out := filepath.Join(t.TempDir(), "gt.json")
	args := func(http string) []string {
		return []string{"--agent-pid", "1", "--daemon-socket", "/run/x.sock", "--http", http, "--out", out}
	}
	readSysfs = fakeSysfs("jiffies")
	if err := runGroundTruthCmd(context.Background(), args("http://127.0.0.1:1")); err == nil || !strings.Contains(err.Error(), "clocksource") {
		t.Errorf("jiffies: err = %v, want a clocksource refusal", err)
	}
	readSysfs = fakeSysfs("tsc")
	if err := runGroundTruthCmd(context.Background(), args("http://localhost:1")); err == nil || !strings.Contains(err.Error(), "IPv4-literal") {
		t.Errorf("hostname endpoint: err = %v, want an IPv4 refusal", err)
	}
	if fileExists(out) {
		t.Error("a refused run wrote a report")
	}
}
