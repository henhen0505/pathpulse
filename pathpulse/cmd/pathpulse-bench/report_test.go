package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"pathpulse/internal/aggregate"
)

var errBoom = errors.New("boom")

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func readJSONMap(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	return m
}

func fakeRun(cpu float64) runResult {
	r := runResult{AgentProcessCPUPctMean: cpu, AgentProcessCPUPctP50: cpu, AgentProcessCPUPctP95: cpu}
	r.OnTarget = true
	return r
}

func rateCfg(out string, runPoint func(context.Context, rateSweepConfig, int, int, string) (runResult, error)) rateSweepConfig {
	return rateSweepConfig{
		AgentPID:    1,
		MetricsAddr: "http://127.0.0.1:1",
		Target:      "127.0.0.1:1",
		Rates:       []int{100, 200},
		Repeats:     2,
		Out:         out,
		// Next to the report's directory, inside the test's temp root, so tests
		// that list the report dir do not see it.
		LedgerPath: filepath.Join(filepath.Dir(out)+".ledger", "ledger.jsonl"),
		runPoint:   runPoint,
		Provenance: provenance{
			StartedAt: "2026-01-01T00:00:00Z",
			Host:      hostInfo{MachineID: "test-machine"},
		},
	}
}

func TestRateSweepCheckpointsAfterEachRun(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "r.json")
	calls := 0
	type seen struct{ points, incomplete int }
	var seenBefore []seen
	runPoint := func(context.Context, rateSweepConfig, int, int, string) (runResult, error) {
		if calls > 0 {
			m := readJSONMap(t, partialPath(out))
			s := seen{}
			if pts, ok := m["points"].([]any); ok {
				s.points = len(pts)
			}
			if ip, ok := m["incomplete_point"].(map[string]any); ok {
				s.incomplete = len(ip["runs"].([]any))
			}
			if m["complete"] != false {
				t.Errorf("checkpoint %d complete = %v, want false", calls, m["complete"])
			}
			seenBefore = append(seenBefore, s)
			if got := dirNames(t, dir); !reflect.DeepEqual(got, []string{"r.json.partial"}) {
				t.Errorf("dir after %d runs = %v, want only the partial", calls, got)
			}
		}
		calls++
		return fakeRun(float64(calls)), nil
	}
	if _, err := runRateSweep(context.Background(), rateCfg(out, runPoint)); err != nil {
		t.Fatalf("runRateSweep: %v", err)
	}
	want := []seen{{0, 1}, {1, 0}, {1, 1}}
	if !reflect.DeepEqual(seenBefore, want) {
		t.Errorf("partial state after runs 1..3 = %v, want %v", seenBefore, want)
	}
}

func TestRateSweepSuccessRemovesPartial(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "r.json")
	runPoint := func(context.Context, rateSweepConfig, int, int, string) (runResult, error) { return fakeRun(1), nil }
	rep, err := runRateSweep(context.Background(), rateCfg(out, runPoint))
	if err != nil {
		t.Fatalf("runRateSweep: %v", err)
	}
	if got := dirNames(t, dir); !reflect.DeepEqual(got, []string{"r.json"}) {
		t.Fatalf("dir = %v, want only r.json", got)
	}
	m := readJSONMap(t, out)
	if m["complete"] != true {
		t.Errorf("complete = %v, want true", m["complete"])
	}
	if _, ok := m["failed_at"]; ok {
		t.Error("complete report has failed_at")
	}
	if _, ok := m["incomplete_point"]; ok {
		t.Error("complete report has incomplete_point")
	}
	prov := m["provenance"].(map[string]any)
	if prov["ended_at"] == nil || prov["ended_at"] == "" {
		t.Error("complete report has no ended_at")
	}
	if len(rep.Points) != 2 {
		t.Errorf("points = %d, want 2", len(rep.Points))
	}
	if _, err := loadReport(out); err != nil {
		t.Errorf("loadReport of a complete report: %v", err)
	}
}

func TestRateSweepErrorMidSweep(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "r.json")
	runPoint := func(_ context.Context, _ rateSweepConfig, rate, i int, _ string) (runResult, error) {
		if rate == 200 && i == 1 {
			return runResult{}, errBoom
		}
		return fakeRun(1), nil
	}
	cfg := rateCfg(out, runPoint)
	cfg.LedgerPath = filepath.Join(t.TempDir(), "ledger.jsonl")
	_, err := runRateSweep(context.Background(), cfg)
	if !errors.Is(err, errBoom) {
		t.Fatalf("error = %v, want errBoom", err)
	}
	if _, statErr := os.Stat(out); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("out exists after a failed sweep: %v", statErr)
	}
	if got := dirNames(t, dir); !reflect.DeepEqual(got, []string{"r.json.partial"}) {
		t.Errorf("dir = %v, want only the partial", got)
	}
	m := readJSONMap(t, partialPath(out))
	if m["complete"] != false {
		t.Errorf("complete = %v, want false", m["complete"])
	}
	if !strings.Contains(m["error"].(string), "boom") {
		t.Errorf("error = %v", m["error"])
	}
	fa := m["failed_at"].(map[string]any)
	if fa["mode"] != "rate-sweep" || fa["rate"] != float64(200) || fa["repeat_index"] != float64(1) {
		t.Errorf("failed_at = %v", fa)
	}
	if pts := m["points"].([]any); len(pts) != 1 {
		t.Errorf("points = %d, want only the finished rate 100", len(pts))
	}
	ip := m["incomplete_point"].(map[string]any)
	keys := make([]string, 0, len(ip))
	for k := range ip {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if !reflect.DeepEqual(keys, []string{"runs", "target_rate_per_sec"}) {
		t.Errorf("incomplete_point keys = %v, want runs and target_rate_per_sec only", keys)
	}
	if len(ip["runs"].([]any)) != 1 {
		t.Errorf("incomplete_point.runs = %d, want the 1 finished repeat", len(ip["runs"].([]any)))
	}
	if _, err := loadReport(partialPath(out)); err == nil {
		t.Error("loadReport accepted a partial")
	}
}

func TestRateSweepFailureWriteErrorIsJoined(t *testing.T) {
	out := filepath.Join(t.TempDir(), "missing-dir", "r.json")
	runPoint := func(context.Context, rateSweepConfig, int, int, string) (runResult, error) {
		return runResult{}, errBoom
	}
	cfg := rateCfg(out, runPoint)
	// The ledger must not be the thing that creates the missing report dir.
	cfg.LedgerPath = filepath.Join(t.TempDir(), "ledger.jsonl")
	_, err := runRateSweep(context.Background(), cfg)
	if !errors.Is(err, errBoom) {
		t.Fatalf("error = %v, want it to wrap the run error", err)
	}
	if !strings.Contains(err.Error(), "create temp file") {
		t.Errorf("error = %v, want the write failure joined in", err)
	}
}

func TestRateSweepCancelWritesPartial(t *testing.T) {
	out := filepath.Join(t.TempDir(), "r.json")
	ctx, cancel := context.WithCancel(context.Background())
	runPoint := func(context.Context, rateSweepConfig, int, int, string) (runResult, error) {
		cancel()
		return fakeRun(1), nil
	}
	_, err := runRateSweep(ctx, rateCfg(out, runPoint))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	m := readJSONMap(t, partialPath(out))
	if m["complete"] != false || m["failed_at"] == nil {
		t.Errorf("partial = %v, want complete false with failed_at", m)
	}
}

func cardCfg(out string, cardinalities []int, runPoint func(context.Context, *http.Client, string, int, int64, []string, int, time.Duration) (cardinalityPointResult, error)) cardinalitySweepConfig {
	return cardinalitySweepConfig{
		MetricsBase:   "http://127.0.0.1:1",
		AgentPID:      1,
		ClkTck:        100,
		Cardinalities: cardinalities,
		Master:        buildDestinationList(4, 20000, 40000),
		Rate:          1000,
		Hold:          time.Second,
		WindowSeconds: 5,
		Out:           out,
		runPoint:      runPoint,
		Provenance:    provenance{StartedAt: "2026-01-01T00:00:00Z"},
	}
}

func overflowingPoint(context.Context, *http.Client, string, int, int64, []string, int, time.Duration) (cardinalityPointResult, error) {
	return cardinalityPointResult{RSSUserspacePeakBytes: 1 << 20, DeltaEdgeCardinalityOverflow: 5, AchievedAttemptsPerSec: 1e6}, nil
}

func TestCardinalitySweepPartialAndSuccess(t *testing.T) {
	levels := []int{aggregate.DefaultMaxEdges, aggregate.DefaultMaxEdges + 5000, aggregate.DefaultMaxEdges + 10000}

	t.Run("error mid-sweep", func(t *testing.T) {
		dir := t.TempDir()
		out := filepath.Join(dir, "c.json")
		n := 0
		runPoint := func(ctx context.Context, c *http.Client, b string, p int, k int64, tg []string, r int, h time.Duration) (cardinalityPointResult, error) {
			n++
			if n == 3 {
				return cardinalityPointResult{}, errBoom
			}
			return overflowingPoint(ctx, c, b, p, k, tg, r, h)
		}
		_, err := runCardinalitySweep(context.Background(), cardCfg(out, levels, runPoint))
		if !errors.Is(err, errBoom) {
			t.Fatalf("error = %v, want errBoom", err)
		}
		if got := dirNames(t, dir); !reflect.DeepEqual(got, []string{"c.json.partial"}) {
			t.Fatalf("dir = %v, want only the partial", got)
		}
		m := readJSONMap(t, partialPath(out))
		if m["complete"] != false || m["error"] == nil {
			t.Errorf("partial = complete %v error %v", m["complete"], m["error"])
		}
		fa := m["failed_at"].(map[string]any)
		if fa["mode"] != "cardinality-sweep" || fa["cardinality"] != float64(levels[2]) || fa["repeat_index"] != float64(0) {
			t.Errorf("failed_at = %v", fa)
		}
		if pts := m["points"].([]any); len(pts) != 2 {
			t.Errorf("points = %d, want the 2 finished levels", len(pts))
		}
		if ip := m["incomplete_point"].(map[string]any); ip["cardinality"] != float64(levels[2]) {
			t.Errorf("incomplete_point = %v", ip)
		}
		if fc := m["flattening_check"].(map[string]any); fc["applicable"] != false {
			t.Errorf("flattening check applicable on a partial: %v", fc)
		}
		if _, err := loadReport(partialPath(out)); err == nil {
			t.Error("loadReport accepted a partial")
		}
	})

	t.Run("checkpoint then success", func(t *testing.T) {
		dir := t.TempDir()
		out := filepath.Join(dir, "c.json")
		n := 0
		runPoint := func(ctx context.Context, c *http.Client, b string, p int, k int64, tg []string, r int, h time.Duration) (cardinalityPointResult, error) {
			if n > 0 {
				m := readJSONMap(t, partialPath(out))
				if got := len(m["points"].([]any)); got != n {
					t.Errorf("checkpoint after %d levels holds %d points", n, got)
				}
				if fc := m["flattening_check"].(map[string]any); fc["applicable"] != false {
					t.Errorf("flattening applicable in a checkpoint: %v", fc)
				}
			}
			n++
			return overflowingPoint(ctx, c, b, p, k, tg, r, h)
		}
		rep, err := runCardinalitySweep(context.Background(), cardCfg(out, levels, runPoint))
		if err != nil {
			t.Fatalf("runCardinalitySweep: %v", err)
		}
		if got := dirNames(t, dir); !reflect.DeepEqual(got, []string{"c.json"}) {
			t.Fatalf("dir = %v, want only c.json", got)
		}
		if m := readJSONMap(t, out); m["complete"] != true {
			t.Errorf("complete = %v", m["complete"])
		}
		if !rep.FlatteningCheck.Applicable {
			t.Errorf("flattening check on a complete sweep = %+v, want applicable", rep.FlatteningCheck)
		}
	})

	t.Run("write failure joined", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "nope", "c.json")
		runPoint := func(context.Context, *http.Client, string, int, int64, []string, int, time.Duration) (cardinalityPointResult, error) {
			return cardinalityPointResult{}, errBoom
		}
		_, err := runCardinalitySweep(context.Background(), cardCfg(out, levels, runPoint))
		if !errors.Is(err, errBoom) || !strings.Contains(err.Error(), "create temp file") {
			t.Fatalf("error = %v, want errBoom joined with the write failure", err)
		}
	})
}

func TestLoadReport(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		wantErr string
	}{
		{"complete", `{"mode":"rate-sweep","complete":true}`, ""},
		{"false", `{"mode":"rate-sweep","complete":false}`, "not complete"},
		{"missing", `{"mode":"rate-sweep"}`, "no complete field"},
		{"null", `{"mode":"rate-sweep","complete":null}`, "no complete field"},
		{"bad json", `{`, "decode report"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "r.json")
			if err := os.WriteFile(path, []byte(tt.body), 0o644); err != nil {
				t.Fatal(err)
			}
			got, err := loadReport(path)
			if tt.wantErr == "" {
				if err != nil || got.Mode != "rate-sweep" {
					t.Fatalf("loadReport = %+v, %v", got, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
	if _, err := loadReport(filepath.Join(t.TempDir(), "absent.json")); err == nil {
		t.Error("loadReport accepted a missing file")
	}
}
