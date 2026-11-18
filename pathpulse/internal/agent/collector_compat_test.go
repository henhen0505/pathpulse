//go:build linux

package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"pathpulse/internal/aggregate"
	"pathpulse/internal/batch"
	"pathpulse/internal/bpf"
)

// Every counter name the agent can produce goes into a batch's
// agent_counters, and the batch's JSON form decodes with the collector's
// strict decoder. The collector and store treat the map as opaque, so new
// names need no change there (see the postgres package's round-trip test).
func TestBatchCarriesEveryAgentCounter(t *testing.T) {
	stats := make(map[string]uint64)
	for i, name := range bpf.StatNames() {
		stats[name] = uint64(i + 1)
	}
	src := newMockSource(nil, false)
	src.stats = stats
	engine := NewEngine(src, &mockEnricher{}, time.Hour, aggregate.DefaultMaxEdges)

	counters := engine.HealthSnapshot().CounterMap()
	for _, want := range []string{
		"bpf_fentry_entered", "bpf_listen_discard", "bpf_stale_outcome_lost", "bpf_insert_fail_lock",
		"go_internal_inconsistency", "go_outcome_established_inferred", "go_outcome_close_error_other",
	} {
		if _, ok := counters[want]; !ok {
			t.Errorf("agent counters lack %q", want)
		}
	}
	for name := range counters {
		if strings.HasPrefix(name, "bpf_occupancy") || strings.HasPrefix(name, "bpf_run_") {
			t.Errorf("%s is a /metrics-only value but is in the batch counters", name)
		}
	}

	start := time.Now().UnixNano()
	b := batch.Batch{
		SchemaVersion: batch.SchemaVersion, AgentID: "11111111-1111-4111-8111-111111111111",
		RunID: "33333333-3333-4333-8333-333333333333", Sequence: 1,
		WindowStartUTCNS: start, WindowEndUTCNS: start + 5e9,
		AgentCounters: batch.AgentCounters(counters),
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	var back batch.Batch
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if len(back.AgentCounters) != len(counters) {
		t.Fatalf("round trip kept %d of %d counters", len(back.AgentCounters), len(counters))
	}
	for name, v := range counters {
		if back.AgentCounters[name] != v {
			t.Errorf("%s = %d after the round trip, want %d", name, back.AgentCounters[name], v)
		}
	}
}
