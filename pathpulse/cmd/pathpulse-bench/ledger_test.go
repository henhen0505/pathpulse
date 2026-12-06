package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func readLedgerLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		t.Fatalf("ledger does not end in a newline: %q", data)
	}
	var lines []map[string]any
	for i, raw := range bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n")) {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("ledger line %d is not JSON: %v: %q", i, err, raw)
		}
		lines = append(lines, m)
	}
	return lines
}

func fileSHA(t *testing.T, path string) (string, int) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), len(data)
}

func TestLedgerHeaderCreationAndReuse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "dir", "ledger.jsonl")
	l1, err := openLedger(path, "machine-a")
	if err != nil {
		t.Fatal(err)
	}
	defer l1.f.Close()
	l2, err := openLedger(path, "machine-a")
	if err != nil {
		t.Fatal(err)
	}
	defer l2.f.Close()
	if l1.header.LedgerID != l2.header.LedgerID || !ledgerIDPattern.MatchString(l1.header.LedgerID) {
		t.Errorf("ledger ids %q and %q, want one 32-hex id reused", l1.header.LedgerID, l2.header.LedgerID)
	}
	lines := readLedgerLines(t, path)
	if len(lines) != 1 {
		t.Fatalf("%d lines, want only the header", len(lines))
	}
	h := lines[0]
	if h["type"] != "ledger" || h["machine_id"] != "machine-a" || h["ledger_id"] != l1.header.LedgerID || h["created_at"] == "" {
		t.Errorf("header = %v", h)
	}
	if st, err := os.Stat(filepath.Dir(path)); err != nil || st.Mode().Perm() != 0o755 {
		t.Errorf("dir = %v, %v, want mode 0755", st, err)
	}
}

func TestLedgerRefusesBadHeader(t *testing.T) {
	goodID := strings.Repeat("ab", 16)
	tests := []struct {
		name    string
		content string
	}{
		{"no newline", `{"type":"ledger","ledger_id":"` + goodID + `","machine_id":"m","created_at":"2026-01-01T00:00:00Z"}`},
		{"not json", "hello\n"},
		{"start line first", `{"type":"start","run_id":"x"}` + "\n"},
		{"short id", `{"type":"ledger","ledger_id":"abc","machine_id":"m","created_at":"2026-01-01T00:00:00Z"}` + "\n"},
		{"upper id", `{"type":"ledger","ledger_id":"` + strings.ToUpper(goodID) + `","machine_id":"m","created_at":"2026-01-01T00:00:00Z"}` + "\n"},
		{"no machine", `{"type":"ledger","ledger_id":"` + goodID + `","machine_id":"","created_at":"2026-01-01T00:00:00Z"}` + "\n"},
		{"bad time", `{"type":"ledger","ledger_id":"` + goodID + `","machine_id":"m","created_at":"yesterday"}` + "\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ledger.jsonl")
			if err := os.WriteFile(path, []byte(tt.content), 0o644); err != nil {
				t.Fatal(err)
			}
			l, err := openLedger(path, "m")
			if err == nil || !strings.Contains(err.Error(), "refusing") {
				if l != nil {
					l.f.Close()
				}
				t.Fatalf("err = %v, want a refusal", err)
			}
			if got, _ := os.ReadFile(path); string(got) != tt.content {
				t.Error("a refused ledger was modified")
			}
		})
	}
}

func TestLedgerMachineMismatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	l, err := openLedger(path, "machine-a")
	if err != nil {
		t.Fatal(err)
	}
	l.f.Close()
	if _, err := openLedger(path, "machine-b"); err == nil || !strings.Contains(err.Error(), "another machine") {
		t.Fatalf("err = %v, want a machine mismatch refusal", err)
	}
}

// An unavailable machine id is refused on either side: a ledger with one would
// match any machine.
func TestLedgerRefusesUnavailableMachineID(t *testing.T) {
	bad := []string{"unavailable: read /etc/machine-id: no", ""}
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	l, err := openLedger(path, "machine-a")
	if err != nil {
		t.Fatal(err)
	}
	l.f.Close()
	before, _ := os.ReadFile(path)
	for _, cur := range bad {
		if l, err := openLedger(path, cur); err == nil || !strings.Contains(err.Error(), "machine id is") {
			if l != nil {
				l.f.Close()
			}
			t.Errorf("current machine %q: err = %v, want a refusal", cur, err)
		}
		// No file is created for a refused run.
		fresh := filepath.Join(t.TempDir(), "new", "ledger.jsonl")
		if _, err := openLedger(fresh, cur); err == nil || fileExists(fresh) {
			t.Errorf("current machine %q: created a ledger (err %v)", cur, err)
		}
		if _, err := beginLedgerRun(path, ledgerStart{Subcommand: "overhead", MachineID: cur}); err == nil || !strings.Contains(err.Error(), "machine id is") {
			t.Errorf("beginLedgerRun with machine %q: err = %v", cur, err)
		}
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Error("a refused run wrote to the ledger")
	}
	// An existing header whose machine id is unavailable is refused, whatever
	// machine opens it.
	goodID := strings.Repeat("ab", 16)
	for _, hdrMachine := range bad {
		p := filepath.Join(t.TempDir(), "ledger.jsonl")
		content := `{"type":"ledger","ledger_id":"` + goodID + `","machine_id":"` + hdrMachine + `","created_at":"2026-01-01T00:00:00Z"}` + "\n"
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if l, err := openLedger(p, "machine-a"); err == nil || !strings.Contains(err.Error(), "refusing") {
			if l != nil {
				l.f.Close()
			}
			t.Errorf("header machine %q opened by machine-a: err = %v, want a refusal", hdrMachine, err)
		}
	}
}

// A run on a host with no machine id stops before any arm or point.
func TestRunsRefuseUnavailableMachineID(t *testing.T) {
	fastWaits(t)
	for _, id := range []string{"", "unavailable: read /etc/machine-id: no such file"} {
		h := newFakeHost(t)
		cfg := testOverheadConfig(t, overheadAA)
		cfg.Provenance.Host.MachineID = id
		if _, err := runOverhead(context.Background(), h.env(), cfg); err == nil || !strings.Contains(err.Error(), "machine id is") {
			t.Errorf("overhead, machine %q: err = %v", id, err)
		}
		ccfg := calibrateCfg(t, 1, 2)
		ccfg.Provenance.Host.MachineID = id
		if _, err := runCalibrate(context.Background(), calibrateEnv(h, map[int]uint64{1: 10, 2: 10}), ccfg); err == nil || !strings.Contains(err.Error(), "machine id is") {
			t.Errorf("calibrate, machine %q: err = %v", id, err)
		}
		ran := false
		rcfg := rateCfg(filepath.Join(t.TempDir(), "r.json"), func(context.Context, rateSweepConfig, int, int, string) (runResult, error) {
			ran = true
			return fakeRun(1), nil
		})
		rcfg.Provenance.Host.MachineID = id
		if _, err := runRateSweep(context.Background(), rcfg); err == nil || !strings.Contains(err.Error(), "machine id is") || ran {
			t.Errorf("rate-sweep, machine %q: err = %v ran %v", id, err, ran)
		}
		for _, p := range []string{cfg.LedgerPath, ccfg.LedgerPath, rcfg.LedgerPath} {
			if fileExists(p) {
				t.Errorf("a ledger was created at %s", p)
			}
		}
		if len(h.logCopy()) != 0 || fileExists(cfg.Out) {
			t.Errorf("an arm ran or a report was written: %v", h.logCopy())
		}
	}
}

func TestLedgerStartEndContentAndHash(t *testing.T) {
	dir := t.TempDir()
	lpath := filepath.Join(dir, "ledger.jsonl")
	out := filepath.Join(dir, "report.json")
	seed, blocks := uint64(7), 4
	start := ledgerStart{
		Subcommand: "overhead", Mode: "on-off", Load: "fixed:1000", Seed: &seed, SeedSource: seedDerived, Blocks: &blocks,
		Out: out, BootID: "boot-1", MachineID: "machine-a", BenchRevision: "abc123",
	}
	run, err := beginLedgerRun(lpath, start)
	if err != nil {
		t.Fatal(err)
	}
	ref := run.ref()
	if !ledgerIDPattern.MatchString(ref.RunID) || ref.LedgerPath != lpath {
		t.Errorf("ref = %+v", ref)
	}
	if err := run.complete(out, map[string]any{"complete": true, "n": 1}, ledgerCounts{Blocks: intPtr(4)}); err != nil {
		t.Fatal(err)
	}
	lines := readLedgerLines(t, lpath)
	if len(lines) != 3 {
		t.Fatalf("%d lines, want header, start, end", len(lines))
	}
	s, e := lines[1], lines[2]
	if s["type"] != "start" || s["run_id"] != ref.RunID || s["ledger_id"] != ref.LedgerID || s["subcommand"] != "overhead" ||
		s["mode"] != "on-off" || s["load"] != "fixed:1000" || s["seed"] != float64(7) || s["seed_source"] != seedDerived ||
		s["blocks"] != float64(4) || s["out"] != out || s["boot_id"] != "boot-1" || s["machine_id"] != "machine-a" ||
		s["bench_revision"] != "abc123" || s["time"] == "" {
		t.Errorf("start = %v", s)
	}
	if _, has := s["rates"]; has {
		t.Errorf("overhead start has rates: %v", s)
	}
	if _, has := s["loss_tolerance"]; has {
		t.Errorf("start has loss_tolerance when unset: %v", s)
	}
	wantSHA, wantBytes := fileSHA(t, out)
	if e["type"] != "end" || e["run_id"] != ref.RunID || e["ledger_id"] != ref.LedgerID || e["status"] != "complete" ||
		e["sha256"] != wantSHA || e["bytes"] != float64(wantBytes) || e["blocks_completed"] != float64(4) ||
		e["boot_id"] != "boot-1" || e["machine_id"] != "machine-a" || e["report_path"] != out || e["time"] == "" {
		t.Errorf("end = %v", e)
	}
	if _, has := e["error"]; has {
		t.Errorf("complete end has an error: %v", e)
	}
}

func TestLedgerStartRecordsRatesAndTolerance(t *testing.T) {
	dir := t.TempDir()
	tol := int64(3)
	run, err := beginLedgerRun(filepath.Join(dir, "l.jsonl"), ledgerStart{
		Subcommand: "rate-sweep", Mode: "rate-sweep", Rates: []int{100, 200}, LossTolerance: &tol, Out: "rel.json", MachineID: "m",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := run.abort(errors.New("boom"), ledgerCounts{Points: intPtr(0)}); err == nil {
		t.Fatal("abort returned nil")
	}
	lines := readLedgerLines(t, filepath.Join(dir, "l.jsonl"))
	s, e := lines[1], lines[2]
	if fmt.Sprint(s["rates"]) != "[100 200]" || s["loss_tolerance"] != float64(3) || !filepath.IsAbs(s["out"].(string)) {
		t.Errorf("start = %v", s)
	}
	if e["status"] != "error" || e["error"] != "boom" || e["points_completed"] != float64(0) {
		t.Errorf("end = %v", e)
	}
	if _, has := e["sha256"]; has {
		t.Errorf("end has a hash with nothing written: %v", e)
	}
}

func TestLedgerRefusesNoPathAndBadDir(t *testing.T) {
	if _, err := beginLedgerRun("", ledgerStart{}); err == nil || !strings.Contains(err.Error(), "cannot be disabled") {
		t.Errorf("empty path: %v", err)
	}
	file := filepath.Join(t.TempDir(), "afile")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := beginLedgerRun(filepath.Join(file, "sub", "ledger.jsonl"), ledgerStart{MachineID: "m"}); err == nil || !strings.Contains(err.Error(), "not starting") {
		t.Errorf("dir under a file: %v", err)
	}
}

func TestLedgerConcurrentAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	const n = 48
	var wg sync.WaitGroup
	errs := make(chan error, n)
	pad := strings.Repeat("x", 3000)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Each goroutine opens its own handle, as separate processes would.
			run, err := beginLedgerRun(path, ledgerStart{Subcommand: "overhead", Mode: pad, Out: fmt.Sprint(i), MachineID: "m"})
			if err != nil {
				errs <- err
				return
			}
			errs <- run.finish(endError, "", ledgerCounts{}, errors.New(pad))
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	lines := readLedgerLines(t, path)
	if len(lines) != 1+2*n {
		t.Fatalf("%d lines, want %d", len(lines), 1+2*n)
	}
	count := map[string]int{}
	ids := map[any]bool{}
	for _, l := range lines {
		count[l["type"].(string)]++
		ids[l["ledger_id"]] = true
	}
	if lines[0]["type"] != "ledger" || count["ledger"] != 1 || count["start"] != n || count["end"] != n || len(ids) != 1 {
		t.Errorf("types %v, ledger ids %d, first %v", count, len(ids), lines[0])
	}
}

// A ledger that cannot be created or appended to stops the run before any arm.
func TestOverheadStartLedgerFailureRunsNoArm(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	env := h.env()
	armRan := false
	env.start = func(daemonSpec) (daemonHandle, error) {
		armRan = true
		return nil, errors.New("must not start")
	}
	env.newLoad = func(loadSpec, string) (loadGen, error) {
		armRan = true
		return nil, errors.New("must not load")
	}
	for _, mode := range []string{overheadOnOff, overheadAA} {
		t.Run("unwritable dir "+mode, func(t *testing.T) {
			cfg := testOverheadConfig(t, mode)
			blocker := filepath.Join(t.TempDir(), "file")
			if err := os.WriteFile(blocker, nil, 0o644); err != nil {
				t.Fatal(err)
			}
			cfg.LedgerPath = filepath.Join(blocker, "ledger.jsonl")
			_, err := runOverhead(context.Background(), env, cfg)
			if err == nil || !strings.Contains(err.Error(), "not starting") {
				t.Fatalf("err = %v, want a refusal to start", err)
			}
			if armRan || len(h.logCopy()) != 0 {
				t.Errorf("an arm ran: %v", h.logCopy())
			}
			if fileExists(cfg.Out) || fileExists(partialPath(cfg.Out)) {
				t.Error("a report was written")
			}
		})
	}
	t.Run("start line write fails", func(t *testing.T) {
		failLedgerWrites(t, ledgerTypeStart)
		cfg := testOverheadConfig(t, overheadAA)
		_, err := runOverhead(context.Background(), env, cfg)
		if err == nil || !strings.Contains(err.Error(), "write start line") || armRan || len(h.logCopy()) != 0 {
			t.Fatalf("err = %v armRan %v log %v", err, armRan, h.logCopy())
		}
	})
	t.Run("calibrate", func(t *testing.T) {
		cfg := calibrateCfg(t, 1, 2)
		cfg.LedgerPath = filepath.Join(filepath.Join(t.TempDir(), "f"), "x", "l.jsonl")
		if err := os.WriteFile(filepath.Dir(filepath.Dir(cfg.LedgerPath)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := runCalibrate(context.Background(), env, cfg); err == nil || !strings.Contains(err.Error(), "not starting") || armRan {
			t.Fatalf("err = %v armRan %v", err, armRan)
		}
	})
}

// failLedgerWrites makes ledger writes of the given line type fail.
func failLedgerWrites(t *testing.T, typ string) {
	t.Helper()
	save := ledgerWrite
	t.Cleanup(func() { ledgerWrite = save })
	ledgerWrite = func(f *os.File, b []byte) (int, error) {
		if bytes.Contains(b, []byte(`"type":"`+typ+`"`)) {
			return 0, errors.New("disk full")
		}
		return f.Write(b)
	}
}

func TestOverheadEndLedgerFailureReturnsError(t *testing.T) {
	fastWaits(t)
	failLedgerWrites(t, ledgerTypeEnd)
	h := newFakeHost(t)
	cfg := testOverheadConfig(t, overheadAA)
	_, err := runOverhead(context.Background(), h.env(), cfg)
	if err == nil || !strings.Contains(err.Error(), "ledger end line") {
		t.Fatalf("err = %v, want the end line failure", err)
	}
	if !fileExists(cfg.Out) {
		t.Error("the report should have been written before the end line failed")
	}
}

func TestOverheadAALedgerAndReportFields(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	cfg := testOverheadConfig(t, overheadAA)
	cfg.Blocks = 2
	cfg.Provenance.Host.BootID = "boot-1"
	cfg.Provenance.Host.MachineID = "machine-a"
	cfg.Provenance.BenchBinary.VCS.Revision = "rev1"
	report, err := runOverhead(context.Background(), h.env(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	lines := readLedgerLines(t, cfg.LedgerPath)
	if len(lines) != 3 {
		t.Fatalf("%d ledger lines, want 3", len(lines))
	}
	s, e := lines[1], lines[2]
	abs, _ := filepath.Abs(cfg.Out)
	if s["mode"] != "aa" || s["load"] != "fixed:1000" || s["seed"] != float64(1) || s["out"] != abs || s["bench_revision"] != "rev1" ||
		s["boot_id"] != "boot-1" || s["machine_id"] != "machine-a" || s["blocks"] != float64(2) {
		t.Errorf("start = %v", s)
	}
	sha, nbytes := fileSHA(t, cfg.Out)
	if e["status"] != "complete" || e["sha256"] != sha || e["bytes"] != float64(nbytes) || e["blocks_completed"] != float64(len(report.Blocks)) {
		t.Errorf("end = %v", e)
	}
	var back map[string]any
	data, _ := os.ReadFile(cfg.Out)
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if back["ledger_path"] != cfg.LedgerPath || back["ledger_id"] != lines[0]["ledger_id"] || back["run_id"] != s["run_id"] {
		t.Errorf("report ledger fields = %v %v %v", back["ledger_path"], back["ledger_id"], back["run_id"])
	}
}

func TestOverheadOnOffWritesLedgerAndReusesIt(t *testing.T) {
	fastWaits(t)
	cfg := testOverheadConfig(t, overheadOnOff)
	cfg.RingPoll = "20ms"
	if _, err := runOverhead(context.Background(), newFakeHost(t).env(), cfg); err != nil {
		t.Fatal(err)
	}
	cfg2 := testOverheadConfig(t, overheadOnOff)
	cfg2.LedgerPath = cfg.LedgerPath
	cfg2.RingPoll = "20ms"
	if _, err := runOverhead(context.Background(), newFakeHost(t).env(), cfg2); err != nil {
		t.Fatal(err)
	}
	lines := readLedgerLines(t, cfg.LedgerPath)
	if len(lines) != 5 {
		t.Fatalf("%d lines, want header plus two start/end pairs", len(lines))
	}
	if lines[1]["mode"] != "on-off" || lines[2]["status"] != "complete" || lines[1]["run_id"] == lines[3]["run_id"] ||
		lines[1]["ledger_id"] != lines[3]["ledger_id"] || lines[1]["ledger_id"] != lines[0]["ledger_id"] {
		t.Errorf("lines = %v", lines)
	}
}

func TestOverheadCancelEndsPartialInLedger(t *testing.T) {
	fastWaits(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cfg := testOverheadConfig(t, overheadAA)
	_, err := runOverhead(ctx, newFakeHost(t).env(), cfg)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	e := readLedgerLines(t, cfg.LedgerPath)[2]
	sha, nbytes := fileSHA(t, partialPath(cfg.Out))
	if e["status"] != "partial" || e["sha256"] != sha || e["bytes"] != float64(nbytes) || e["report_path"] != partialPath(cfg.Out) ||
		e["blocks_completed"] != float64(0) || !strings.Contains(e["error"].(string), "context canceled") {
		t.Errorf("end = %v", e)
	}
}

func TestOverheadFatalPartialEndsPartialInLedger(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.bpfStats = "1\n"
	cfg := testOverheadConfig(t, overheadAA)
	if _, err := runOverhead(context.Background(), h.env(), cfg); err == nil {
		t.Fatal("want a fatal error")
	}
	e := readLedgerLines(t, cfg.LedgerPath)[2]
	sha, _ := fileSHA(t, partialPath(cfg.Out))
	if e["status"] != "partial" || e["sha256"] != sha || !strings.Contains(e["error"].(string), "bpf_stats_enabled") {
		t.Errorf("end = %v", e)
	}
}

func TestOverheadPartialWriteFailureEndsErrorInLedger(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.bpfStats = "1\n"
	cfg := testOverheadConfig(t, overheadAA)
	// The report directory does not exist, so the partial cannot be written.
	cfg.Out = filepath.Join(t.TempDir(), "gone", "r.json")
	if _, err := runOverhead(context.Background(), h.env(), cfg); err == nil || !strings.Contains(err.Error(), "create temp file") {
		t.Fatalf("err = %v", err)
	}
	e := readLedgerLines(t, cfg.LedgerPath)[2]
	if e["status"] != "error" {
		t.Errorf("end = %v", e)
	}
	if _, has := e["sha256"]; has {
		t.Errorf("end has a hash although nothing was written: %v", e)
	}
}

func TestCalibrateWritesLedgerAndReportFields(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	for range minCalibrationPasses {
		h.sysScript = append(append(h.sysScript, armScript(20)...), armScript(20)...)
	}
	env := calibrateEnv(h, map[int]uint64{1: 10, 2: 10})
	cfg := calibrateCfg(t, 1, 2)
	if _, err := runCalibrate(context.Background(), env, cfg); err != nil {
		t.Fatal(err)
	}
	lines := readLedgerLines(t, cfg.LedgerPath)
	if len(lines) != 3 {
		t.Fatalf("%d lines", len(lines))
	}
	s, e := lines[1], lines[2]
	sha, _ := fileSHA(t, cfg.Out)
	if s["mode"] != "calibrate" || s["load"] != "closed:1,2" || e["status"] != "complete" || e["sha256"] != sha ||
		e["blocks_completed"] != float64(minCalibrationPasses) || e["passes_completed"] != float64(minCalibrationPasses) || e["runs_completed"] != float64(2*minCalibrationPasses) {
		t.Errorf("start %v end %v", s, e)
	}
	var back map[string]any
	data, _ := os.ReadFile(cfg.Out)
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if back["ledger_id"] != lines[0]["ledger_id"] || back["run_id"] != s["run_id"] || back["ledger_path"] != cfg.LedgerPath {
		t.Errorf("report ledger fields = %v", back)
	}
}

func TestCalibrateCancelEndsPartialInLedger(t *testing.T) {
	fastWaits(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cfg := calibrateCfg(t, 1, 2)
	if _, err := runCalibrate(ctx, calibrateEnv(newFakeHost(t), map[int]uint64{1: 10, 2: 10}), cfg); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	e := readLedgerLines(t, cfg.LedgerPath)[2]
	sha, _ := fileSHA(t, partialPath(cfg.Out))
	if e["status"] != "partial" || e["sha256"] != sha {
		t.Errorf("end = %v", e)
	}
}

func TestRateSweepLedgerWiring(t *testing.T) {
	runPoint := func(context.Context, rateSweepConfig, int, int, string) (runResult, error) { return fakeRun(1), nil }
	out := filepath.Join(t.TempDir(), "r.json")
	cfg := rateCfg(out, runPoint)
	cfg.LossTolerance, cfg.HasLossTolerance = 3, true
	cfg.readFile = withTSC(func(string) ([]byte, error) { return []byte("131072\n"), nil })
	cfg.Provenance.Host.BootID, cfg.Provenance.Host.MachineID = "boot-1", "machine-a"
	if _, err := runRateSweep(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	lines := readLedgerLines(t, cfg.LedgerPath)
	if len(lines) != 3 {
		t.Fatalf("%d lines", len(lines))
	}
	s, e := lines[1], lines[2]
	sha, nbytes := fileSHA(t, out)
	if s["subcommand"] != "rate-sweep" || fmt.Sprint(s["rates"]) != "[100 200]" || s["loss_tolerance"] != float64(3) ||
		s["boot_id"] != "boot-1" || s["machine_id"] != "machine-a" || s["out"] != out {
		t.Errorf("start = %v", s)
	}
	if e["status"] != "complete" || e["sha256"] != sha || e["bytes"] != float64(nbytes) || e["points_completed"] != float64(2) {
		t.Errorf("end = %v", e)
	}
	var back map[string]any
	data, _ := os.ReadFile(out)
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if back["ledger_id"] != lines[0]["ledger_id"] || back["run_id"] != s["run_id"] || back["ledger_path"] != cfg.LedgerPath {
		t.Errorf("report ledger fields = %v", back)
	}
}

func TestRateSweepFailureAndStartRefusal(t *testing.T) {
	t.Run("failed run ends partial", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "r.json")
		calls := 0
		cfg := rateCfg(out, func(context.Context, rateSweepConfig, int, int, string) (runResult, error) {
			calls++
			if calls == 2 {
				return runResult{}, errBoom
			}
			return fakeRun(1), nil
		})
		if _, err := runRateSweep(context.Background(), cfg); !errors.Is(err, errBoom) {
			t.Fatalf("err = %v", err)
		}
		e := readLedgerLines(t, cfg.LedgerPath)[2]
		sha, _ := fileSHA(t, partialPath(out))
		if e["status"] != "partial" || e["sha256"] != sha || e["points_completed"] != float64(0) || !strings.Contains(e["error"].(string), "boom") {
			t.Errorf("end = %v", e)
		}
		if e["runs_completed"] != float64(1) {
			t.Errorf("runs_completed = %v, want the one repeat that finished", e["runs_completed"])
		}
	})
	t.Run("start failure runs no point", func(t *testing.T) {
		ran := false
		cfg := rateCfg(filepath.Join(t.TempDir(), "r.json"), func(context.Context, rateSweepConfig, int, int, string) (runResult, error) {
			ran = true
			return fakeRun(1), nil
		})
		blocker := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(blocker, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		cfg.LedgerPath = filepath.Join(blocker, "l.jsonl")
		if _, err := runRateSweep(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "not starting") || ran {
			t.Fatalf("err = %v ran %v", err, ran)
		}
	})
	t.Run("end failure is an error", func(t *testing.T) {
		failLedgerWrites(t, ledgerTypeEnd)
		out := filepath.Join(t.TempDir(), "r.json")
		cfg := rateCfg(out, func(context.Context, rateSweepConfig, int, int, string) (runResult, error) { return fakeRun(1), nil })
		if _, err := runRateSweep(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "ledger end line") {
			t.Fatalf("err = %v", err)
		}
		if !fileExists(out) {
			t.Error("report missing")
		}
	})
}

// A sweep stopped inside its first point has completed no point but has run a
// repeat; the end line's runs_completed shows it, so a peek at a partial's
// per-repeat results cannot hide.
func TestRateSweepLedgerCountsRepeatsOfUnfinishedPoint(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := filepath.Join(t.TempDir(), "r.json")
	cfg := rateCfg(out, func(context.Context, rateSweepConfig, int, int, string) (runResult, error) {
		cancel()
		return fakeRun(1), nil
	})
	cfg.Repeats = 3
	if _, err := runRateSweep(ctx, cfg); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want a cancellation", err)
	}
	e := readLedgerLines(t, cfg.LedgerPath)[2]
	if e["status"] != "partial" || e["points_completed"] != float64(0) || e["runs_completed"] != float64(1) {
		t.Errorf("end = %v, want points_completed 0 and runs_completed 1", e)
	}
}

func TestRateSweepLedgerRunsCompletedAcrossPoints(t *testing.T) {
	cfg := rateCfg(filepath.Join(t.TempDir(), "r.json"), func(context.Context, rateSweepConfig, int, int, string) (runResult, error) {
		return fakeRun(1), nil
	})
	if _, err := runRateSweep(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	e := readLedgerLines(t, cfg.LedgerPath)[2]
	if e["points_completed"] != float64(2) || e["runs_completed"] != float64(4) {
		t.Errorf("end = %v, want 2 points and 4 runs (2 rates x 2 repeats)", e)
	}
}

// Calibrate's start line counts passes in blocks, so the end line's
// blocks_completed counts passes too; runs_completed counts the arm runs,
// including those of an unfinished pass.
func TestCalibrateLedgerEndCountsPassesAndRuns(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	for range 3 {
		h.sysScript = append(append(h.sysScript, armScript(20)...), armScript(20)...)
	}
	env := calibrateEnv(h, map[int]uint64{1: 10, 2: 10})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	loads := 0
	newLoad := env.newLoad
	env.newLoad = func(spec loadSpec, target string) (loadGen, error) {
		// Cancel while the fourth arm (pass 2, second W) is starting, after three
		// arm runs finished: one whole pass and one run of the next.
		if loads++; loads == 4 {
			cancel()
		}
		return newLoad(spec, target)
	}
	cfg := calibrateCfg(t, 1, 2)
	if _, err := runCalibrate(ctx, env, cfg); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want a cancellation", err)
	}
	lines := readLedgerLines(t, cfg.LedgerPath)
	s, e := lines[1], lines[2]
	if s["blocks"] != float64(minCalibrationPasses) {
		t.Errorf("start blocks = %v", s["blocks"])
	}
	if e["status"] != "partial" || e["blocks_completed"] != float64(1) || e["passes_completed"] != float64(1) || e["runs_completed"] != float64(3) {
		t.Errorf("end = %v, want 1 pass and 3 runs", e)
	}
}
