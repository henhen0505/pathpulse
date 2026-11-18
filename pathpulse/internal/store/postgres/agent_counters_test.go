package postgres

import (
	"context"
	"encoding/json"
	"math"
	"reflect"
	"testing"
	"time"

	"pathpulse/internal/batch"
)

// newAgentCounters is the key set the agent added with the stale-entry fix:
// the cookie and census-era BPF stats, per-program recursion misses and the
// outcome classes. The store keeps agent_counters as an opaque JSON object, so
// none of them needs a migration.
func newAgentCounters() batch.AgentCounters {
	return batch.AgentCounters{
		"bpf_fentry_entered":                  7,
		"bpf_stale_replaced_same_socket":      1,
		"bpf_insert_fail_lock":                0,
		"bpf_listen_discard":                  2,
		"bpf_recursion_misses_state_change_b": 3,
		"go_internal_inconsistency":           0,
		"go_outcome_established_inferred":     4,
		"go_outcome_established_syn_sent":     math.MaxUint64, // beyond int64, still exact
	}
}

// No database needed: prepare() builds the JSON the INSERT sends.
func TestPrepareKeepsNewAgentCounterKeys(t *testing.T) {
	t.Parallel()
	agent := "11111111-1111-4111-8111-111111111111"
	b := mkBatch(agent, agent, 1, time.Now(), edge("curl", "10.0.0.5", 443, 1, 0, 0))
	b.AgentCounters = newAgentCounters()

	p, err := prepare(b)
	if err != nil {
		t.Fatal(err)
	}
	var got batch.AgentCounters
	if err := json.Unmarshal(p.counters, &got); err != nil {
		t.Fatalf("stored counters are not a JSON object: %v", err)
	}
	if !reflect.DeepEqual(got, b.AgentCounters) {
		t.Fatalf("round trip changed the counters:\n got %v\nwant %v", got, b.AgentCounters)
	}
}

// Against a real database: the new keys survive IngestBatch and read back.
func TestIngestStoresNewAgentCounterKeys(t *testing.T) {
	t.Parallel()
	s := newStore(t, true)
	ctx := context.Background()
	id, _ := newAgent(t, s)

	b := mkBatch(id, newRun(t), 1, time.Now(), edge("curl", "10.0.0.5", 443, 1, 0, 0))
	b.AgentCounters = newAgentCounters()
	if _, err := s.IngestBatch(ctx, id, b); err != nil {
		t.Fatal(err)
	}

	var raw []byte
	if err := s.pool.QueryRow(ctx, "SELECT agent_counters::text FROM batches WHERE agent_id = $1", id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var got batch.AgentCounters
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, b.AgentCounters) {
		t.Fatalf("stored counters differ:\n got %v\nwant %v", got, b.AgentCounters)
	}
}
