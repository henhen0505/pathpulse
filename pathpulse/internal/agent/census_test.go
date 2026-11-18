//go:build linux

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pathpulse/internal/aggregate"
	"pathpulse/internal/bpf"
)

type censusMock struct {
	*mockSource
	result bpf.CensusResult
	err    error
	calls  int
}

func (c *censusMock) Census(context.Context) (bpf.CensusResult, error) {
	c.calls++
	return c.result, c.err
}

func startUnix(t *testing.T, engine *Engine) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ppcensus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ServeUnix(ctx, sock, engine) }()
	t.Cleanup(func() { cancel(); <-done })
	waitFor(t, 2*time.Second, func() bool {
		_, err := os.Stat(sock)
		return err == nil
	})
	return sock
}

func TestCensusRequestOverUnixSocket(t *testing.T) {
	src := &censusMock{mockSource: newMockSource(nil, true), result: bpf.CensusResult{
		Status: bpf.CensusOK, Attempts: 2, Total: 4, Unclaimed: 1,
		Counters: map[string]uint64{"fentry_entered": 9},
		Old:      []bpf.CensusEntry{{Cookie: 77, Flags: 0x1b, AgeNS: 2_000_000_000}},
	}}
	engine := NewEngine(src, &mockEnricher{}, time.Hour, aggregate.DefaultMaxEdges)
	sock := startUnix(t, engine)

	got, err := QueryCensus(context.Background(), sock)
	if err != nil {
		t.Fatalf("QueryCensus: %v", err)
	}
	if got.Status != bpf.CensusOK || got.Total != 4 || got.Unclaimed != 1 || got.Counters["fentry_entered"] != 9 ||
		len(got.Old) != 1 || got.Old[0].Cookie != 77 {
		t.Errorf("census round trip changed the result: %+v", got)
	}
	if src.calls != 1 {
		t.Errorf("source censused %d times, want 1", src.calls)
	}

	// An unstable result is a result.
	src.result = bpf.CensusResult{Status: bpf.CensusUnstable, Reason: bpf.CensusReasonCountersChanged, Attempts: 5}
	got, err = QueryCensus(context.Background(), sock)
	if err != nil || got.Status != bpf.CensusUnstable || got.Attempts != 5 || got.Counters != nil {
		t.Errorf("unstable result: %+v, err %v", got, err)
	}

	// A source error is an error.
	src.err = errors.New("scan broke")
	if _, err := QueryCensus(context.Background(), sock); err == nil {
		t.Error("a census error must reach the client")
	}
}

func TestCensusUnsupportedSource(t *testing.T) {
	engine := NewEngine(newMockSource(nil, true), &mockEnricher{}, time.Hour, aggregate.DefaultMaxEdges)
	if _, err := engine.Census(context.Background()); !errors.Is(err, ErrCensusUnsupported) {
		t.Fatalf("err = %v, want ErrCensusUnsupported", err)
	}
}

// The census response never carries a field that could hold a map key.
func TestCensusResultHasNoKeyField(t *testing.T) {
	raw, err := json.Marshal(bpf.CensusResult{Old: []bpf.CensusEntry{{Cookie: 1}}, Stuck: []bpf.CensusEntry{{Cookie: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"key", "keys", "addr", "pointer"} {
		if _, ok := generic[k]; ok {
			t.Errorf("census result has a %q field", k)
		}
	}
	for _, list := range []string{"old", "stuck"} {
		for _, e := range generic[list].([]any) {
			for k := range e.(map[string]any) {
				if k != "cookie" && k != "flags" && k != "age_ns" {
					t.Errorf("%s entry has unexpected field %q", list, k)
				}
			}
		}
	}
}

func TestOutcomeCountersByClassAndOldState(t *testing.T) {
	engine := NewEngine(newMockSource(nil, true), &mockEnricher{}, time.Hour, aggregate.DefaultMaxEdges)

	ev := func(outcome string, old uint8) bpf.Event {
		e := connectOutcomeEvent("10.0.0.1", 443, outcome, 5_000_000)
		e.OldState = old
		e.ConnectStartNS = 1_000_000
		return e
	}
	for _, e := range []bpf.Event{
		ev("established", 2), // seen at the handshake
		ev("established", 2), // again
		ev("established", 4), // inferred
		ev("setup_error", 0), // connect exit
		ev("close_error", 3), // SYN_RECV -> close
		ev("established", 0), // impossible: connect exit never reports it
		ev("internal_inconsistency", 0),
		ev("martian", 2),
	} {
		engine.observeAndFanOut(e, nil)
	}

	snap := engine.HealthSnapshot()
	want := map[string]uint64{
		"outcome_established_syn_sent":            2,
		"outcome_established_inferred":            1,
		"outcome_established_none":                1,
		"outcome_setup_error_none":                1,
		"outcome_close_error_other":               1,
		"outcome_internal_inconsistency_none":     1,
		"outcome_unknown_canceled_syn_sent":       0,
		"outcome_established_other":               0,
		"outcome_internal_inconsistency_inferred": 0,
	}
	for k, v := range want {
		got, ok := snap.OutcomeCounts[k]
		if !ok || got != v {
			t.Errorf("%s = %d (present=%v), want %d", k, got, ok, v)
		}
	}
	// established@0, internal_inconsistency@0 and the unknown name.
	if snap.InternalInconsistency != 3 {
		t.Errorf("internal_inconsistency = %d, want 3", snap.InternalInconsistency)
	}
	counters := snap.CounterMap()
	if counters["go_outcome_established_inferred"] != 1 || counters["go_internal_inconsistency"] != 3 {
		t.Errorf("batch counters missing the new keys: %v", counters)
	}

	// Only the two SYN_SENT establishments recorded a duration.
	w := engine.aggregator.Current()
	var count uint64
	for _, st := range w.Edges {
		count += st.DurationCount
	}
	if count != 2 {
		t.Errorf("DurationCount = %d, want 2 (inferred outcomes record none)", count)
	}
}

type runStatsMock struct {
	*mockSource
	stats   map[string]uint64
	enabled bool
	err     error
}

func (r *runStatsMock) ReadRunStats() (map[string]uint64, bool, error) {
	return r.stats, r.enabled, r.err
}

func TestMetricsOccupancyAndRunStats(t *testing.T) {
	base := newMockSource(nil, false)
	base.stats = map[string]uint64{"metadata_insert_ok": 10, "metadata_delete_ok": 4}
	src := &runStatsMock{mockSource: base, enabled: true, stats: map[string]uint64{
		"run_time_ns_connect_entry": 900, "run_cnt_connect_entry": 3,
	}}
	engine := NewEngine(src, &mockEnricher{}, time.Hour, aggregate.DefaultMaxEdges)

	raw, err := json.Marshal(engine.HealthSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]int64
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["bpf_occupancy"] != 6 {
		t.Errorf("bpf_occupancy = %d, want 6", got["bpf_occupancy"])
	}
	if got["bpf_run_time_ns_connect_entry"] != 900 || got["bpf_run_cnt_connect_entry"] != 3 || got["bpf_stats_enabled"] != 1 {
		t.Errorf("run stats on /metrics: %v", got)
	}
	// Gauges and run stats stay out of the batch counters.
	counters := engine.HealthSnapshot().CounterMap()
	for _, k := range []string{"bpf_occupancy", "bpf_stats_enabled", "bpf_run_cnt_connect_entry"} {
		if _, ok := counters[k]; ok {
			t.Errorf("%s is in the batch counters", k)
		}
	}

	// The gauge can dip below zero between the two counter reads; it is
	// reported signed, never wrapped.
	base.stats = map[string]uint64{"metadata_insert_ok": 4, "metadata_delete_ok": 5}
	raw, _ = json.Marshal(engine.HealthSnapshot())
	_ = json.Unmarshal(raw, &got)
	if got["bpf_occupancy"] != -1 {
		t.Errorf("bpf_occupancy = %d, want -1", got["bpf_occupancy"])
	}

	// A failed read leaves the run stats absent.
	src.err = errors.New("boom")
	raw, _ = json.Marshal(engine.HealthSnapshot())
	var generic map[string]any
	_ = json.Unmarshal(raw, &generic)
	if _, ok := generic["bpf_run_cnt_connect_entry"]; ok {
		t.Error("run stats present after a failed read")
	}
	if generic["go_run_stats_read_errors"].(float64) != 1 {
		t.Errorf("go_run_stats_read_errors = %v, want 1", generic["go_run_stats_read_errors"])
	}
}
