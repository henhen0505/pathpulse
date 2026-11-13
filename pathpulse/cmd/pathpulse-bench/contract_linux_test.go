package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"pathpulse/internal/agent"
	"pathpulse/internal/aggregate"
)

// The bench deliberately does not import internal/agent (it would link BPF
// loading into an unprivileged tool), so it decodes /api/v1/top and
// /metrics into its own types. These tests encode the daemon's real types
// exactly as http_linux.go does and check the bench decodes what it needs.

func serveJSON(t *testing.T, path string, v any) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(syncedHeader, "1")
		_ = json.NewEncoder(w).Encode(v)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestTopResponseWireContract(t *testing.T) {
	window := aggregate.Window{
		StartNS: 1_000_000,
		EndNS:   1_000_000 + uint64(5*time.Second),
		Edges: map[aggregate.EdgeKey]*aggregate.EdgeStats{
			{CgroupID: 9, TGID: 7, Command: "pathpulse-bench", DestinationAddr: "127.0.0.1", DestinationPort: 9000, AddressFamily: 2}: {
				Attempts: 12, Established: 11, Failed: 1, Retransmits: 2,
				DurationMin: time.Millisecond, DurationMax: 3 * time.Millisecond, DurationSum: 9 * time.Millisecond, DurationCount: 11,
			},
			{TGID: 8, Command: "curl", DestinationAddr: "127.0.0.1", DestinationPort: 9000, AddressFamily: 2}:            {Attempts: 3},
			{TGID: 7, Command: "pathpulse-bench", DestinationAddr: "127.0.0.1", DestinationPort: 9001, AddressFamily: 2}: {Attempts: 50},
		},
	}
	// limit 0 is what fetchTop sends; the daemon must return every edge.
	ranked := aggregate.Rank(window, 0)
	if len(ranked) != len(window.Edges) {
		t.Fatalf("aggregate.Rank(limit=0) returned %d edges, want all %d", len(ranked), len(window.Edges))
	}
	daemonResp := agent.TopResponse{
		Window: agent.WindowSummary{StartNS: window.StartNS, EndNS: window.EndNS},
		Ranked: ranked,
	}
	srv := serveJSON(t, "/api/v1/top", daemonResp)

	got, err := fetchTop(srv.Client(), srv.URL, 30*time.Second)
	if err != nil {
		t.Fatalf("fetchTop: %v", err)
	}
	if got.Window.StartNS != window.StartNS || got.Window.EndNS != window.EndNS {
		t.Errorf("window = %+v, want start %d end %d", got.Window, window.StartNS, window.EndNS)
	}
	if !reflect.DeepEqual(got.Ranked, daemonResp.Ranked) {
		t.Errorf("ranked edges did not round-trip:\n got  %+v\n want %+v", got.Ranked, daemonResp.Ranked)
	}

	s := newTopSampler(srv.Client(), srv.URL, 30*time.Second, map[string]bool{"127.0.0.1:9000": true}, "pathpulse-bench")
	if err := s.Prime(0); err != nil {
		t.Fatalf("Prime: %v", err)
	}
	if s.baselineSum != 12 {
		t.Errorf("sampler matched %d attempts for 127.0.0.1:9000, want 12 (the curl edge is another comm)", s.baselineSum)
	}
}

func TestMetricsWireContract(t *testing.T) {
	snap := agent.HealthSnapshot{
		Ready:                   true,
		UptimeSeconds:           77,
		LiveSubscribers:         2,
		QueueOverflow:           4,
		EdgeCardinalityOverflow: 9,
		EventsProcessed:         123456,
		// Unprefixed names as produced by internal/bpf's statNames
		// (stats_linux.go); HealthSnapshot adds the bpf_ prefix.
		BPFStats: map[string]uint64{
			"ring_reserve_failed":  3,
			"metadata_insert_fail": 2,
			"outcome_dropped":      1,
		},
	}
	srv := serveJSON(t, "/metrics", snap)

	got, err := fetchMetrics(srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("fetchMetrics: %v", err)
	}
	// Every key the rate-sweep and cardinality-sweep accounting reads.
	want := map[string]uint64{
		"bpf_ring_reserve_failed":      3,
		"bpf_metadata_insert_fail":     2,
		"bpf_outcome_dropped":          1,
		"go_queue_overflow":            4,
		"go_edge_cardinality_overflow": 9,
		"uptime_seconds":               77,
	}
	for key, value := range want {
		v, present := got[key]
		if !present {
			t.Errorf("/metrics has no %q key; counterDelta would reject the run", key)
			continue
		}
		if v != value {
			t.Errorf("/metrics[%q] = %d, want %d", key, v, value)
		}
	}
}
