//go:build linux

package bpf

// Indices into the per-CPU "stats" array map defined by enum pathpulse_stat
// in connect.bpf.c. Order must match the C enum.
const (
	statConnectStartedEmitted = iota
	statRingReserveFailed
	statMetadataInsertOK
	statMetadataInsertFail
	statMetadataMiss
	statOutcomeEmitted
	statOutcomeDropped
	statRetransmitEmitted
	statCount
)

// statNames maps each stat index to the counter name documented in ADR
// 0004's "Stats counters" table. Keyed-element form keeps this in sync with
// statCount even if an index is inserted or reordered above.
var statNames = [statCount]string{
	statConnectStartedEmitted: "connect_started_emitted",
	statRingReserveFailed:     "ring_reserve_failed",
	statMetadataInsertOK:      "metadata_insert_ok",
	statMetadataInsertFail:    "metadata_insert_fail",
	statMetadataMiss:          "metadata_miss",
	statOutcomeEmitted:        "outcome_emitted",
	statOutcomeDropped:        "outcome_dropped",
	statRetransmitEmitted:     "retransmit_emitted",
}
