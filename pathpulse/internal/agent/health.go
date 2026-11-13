package agent

import "encoding/json"

// HealthSnapshot is the point-in-time state Engine.HealthSnapshot returns
// for /healthz, /readyz, and /metrics. Field names here are Go-ergonomic;
// MarshalJSON below is what actually produces ADR 0005's exact /metrics
// wire shape (flat, snake_case, bpf_/go_-prefixed keys), so the two are
// intentionally decoupled.
type HealthSnapshot struct {
	Ready                      bool
	UptimeSeconds              uint64
	LiveSubscribers            int
	QueueOverflow              uint64
	LiveSubscriberDrops        uint64
	EnrichmentMisses           uint64
	EdgeCardinalityOverflow    uint64
	AggregatorWindowsCompleted uint64
	EventsProcessed            uint64
	// Batch delivery counters (ADR 0006). BatchesDropped and
	// BatchConvertErrors come from pipelineG; the rest are the sender's.
	BatchesDropped        uint64
	BatchesSent           uint64
	BatchesFailed         uint64
	SenderRetries         uint64
	BatchesDrainAbandoned uint64
	BatchConvertErrors    uint64
	// RecursionReadErrors counts failed per-program recursion-miss reads; the
	// bpf_recursion_misses_* keys are absent from that snapshot.
	RecursionReadErrors uint64
	// RingPolls counts readerG drain passes; DecodeErrors is the source's
	// count of undecodable ring records; RingReadErrors counts failed
	// ReadBatch and WaitReady calls. RingPollIntervalMS is a gauge (the
	// configured interval) and is not part of CounterMap.
	RingPolls          uint64
	DecodeErrors       uint64
	RingReadErrors     uint64
	RingPollIntervalMS uint64
	// BPFStats holds Source.ReadStats()'s counters keyed by their
	// unprefixed names (e.g. "ring_reserve_failed"); MarshalJSON adds the
	// "bpf_" prefix ADR 0005's wire shape uses, keeping internal/bpf's
	// counter names implementation-neutral.
	BPFStats map[string]uint64
}

// CounterMap returns the cumulative go_* and bpf_* counters keyed by their
// /metrics names. It is also the agent_counters payload of every batch (ADR
// 0006), so the two views cannot drift.
func (h HealthSnapshot) CounterMap() map[string]uint64 {
	flat := make(map[string]uint64, len(h.BPFStats)+15)
	for name, value := range h.BPFStats {
		flat["bpf_"+name] = value
	}
	flat["go_queue_overflow"] = h.QueueOverflow
	flat["go_live_subscriber_drops"] = h.LiveSubscriberDrops
	flat["go_enrichment_misses"] = h.EnrichmentMisses
	flat["go_edge_cardinality_overflow"] = h.EdgeCardinalityOverflow
	flat["go_aggregator_windows_completed"] = h.AggregatorWindowsCompleted
	flat["go_events_processed"] = h.EventsProcessed
	flat["go_batches_dropped"] = h.BatchesDropped
	flat["go_batches_sent"] = h.BatchesSent
	flat["go_batches_failed"] = h.BatchesFailed
	flat["go_sender_retries"] = h.SenderRetries
	flat["go_batches_drain_abandoned"] = h.BatchesDrainAbandoned
	flat["go_batches_convert_errors"] = h.BatchConvertErrors
	flat["go_recursion_read_errors"] = h.RecursionReadErrors
	flat["go_ring_polls"] = h.RingPolls
	flat["go_decode_errors"] = h.DecodeErrors
	flat["go_ring_read_errors"] = h.RingReadErrors
	return flat
}

// MarshalJSON flattens HealthSnapshot into ADR 0005's /metrics shape,
// extended by ADR 0006's batch counters: the bpf_* and go_* counters from
// CounterMap plus uptime_seconds and live_subscribers, all as sibling
// top-level keys. Ready is intentionally omitted here -- it belongs to
// /readyz, not the documented /metrics shape.
func (h HealthSnapshot) MarshalJSON() ([]byte, error) {
	flat := h.CounterMap()
	flat["uptime_seconds"] = h.UptimeSeconds
	flat["live_subscribers"] = uint64(h.LiveSubscribers)
	flat["ring_poll_interval_ms"] = h.RingPollIntervalMS
	return json.Marshal(flat)
}
