//go:build linux

package bpf

import "fmt"

// Indices into the per-CPU "stats" array map defined by enum pathpulse_stat
// in connect.bpf.c. Order must match the C enum. Indices 0-7 predate the
// stale-entry work and never move; new stats are only appended.
const (
	statConnectStartedEmitted = iota
	statRingReserveFailed
	statMetadataInsertOK
	statMetadataInsertFail
	statMetadataMiss
	statOutcomeEmitted
	statOutcomeDropped
	statRetransmitEmitted
	statStaleReplaced
	statStaleReplacedSameSocket
	statStaleMismatchFexit
	statStaleMismatchStateChange
	statStaleMismatchRetransmit
	statStaleOutcomeLost
	statFexitStaleSameSocket
	statFexitSkipEvidence
	statEstablishedInferred
	statInsertFailE2big
	statInsertFailLock
	statInsertFailOther
	statMetadataMissFexit
	statMetadataMissRetransmit
	statStartedReserveFailed
	statRetransmitReserveFailed
	statMetadataDeleteOK
	statMetadataDeleteFail
	statDeleteContended
	statEntryRecycledDuringRead
	statConnectV4MappedSkipped
	statRetransmitFailedIgnored
	statCookieZero
	statFentryEntered
	statListenDiscard
	statConnectRepairSkipped
	statInsertLookupVanished
	statCount
)

// statNames maps each stat index to the counter name documented in ADR
// 0004's "Stats counters" table. Keyed-element form keeps this in sync with
// statCount even if an index is inserted or reordered above.
var statNames = [statCount]string{
	statConnectStartedEmitted:    "connect_started_emitted",
	statRingReserveFailed:        "ring_reserve_failed",
	statMetadataInsertOK:         "metadata_insert_ok",
	statMetadataInsertFail:       "metadata_insert_fail",
	statMetadataMiss:             "metadata_miss",
	statOutcomeEmitted:           "outcome_emitted",
	statOutcomeDropped:           "outcome_dropped",
	statRetransmitEmitted:        "retransmit_emitted",
	statStaleReplaced:            "stale_replaced",
	statStaleReplacedSameSocket:  "stale_replaced_same_socket",
	statStaleMismatchFexit:       "stale_mismatch_fexit",
	statStaleMismatchStateChange: "stale_mismatch_state_change",
	statStaleMismatchRetransmit:  "stale_mismatch_retransmit",
	statStaleOutcomeLost:         "stale_outcome_lost",
	statFexitStaleSameSocket:     "fexit_stale_same_socket",
	statFexitSkipEvidence:        "fexit_skip_evidence",
	statEstablishedInferred:      "established_inferred",
	statInsertFailE2big:          "insert_fail_e2big",
	statInsertFailLock:           "insert_fail_lock",
	statInsertFailOther:          "insert_fail_other",
	statMetadataMissFexit:        "metadata_miss_fexit",
	statMetadataMissRetransmit:   "metadata_miss_retransmit",
	statStartedReserveFailed:     "started_reserve_failed",
	statRetransmitReserveFailed:  "retransmit_reserve_failed",
	statMetadataDeleteOK:         "metadata_delete_ok",
	statMetadataDeleteFail:       "metadata_delete_fail",
	statDeleteContended:          "delete_contended",
	statEntryRecycledDuringRead:  "entry_recycled_during_read",
	statConnectV4MappedSkipped:   "connect_v4mapped_skipped",
	statRetransmitFailedIgnored:  "retransmit_failed_ignored",
	statCookieZero:               "cookie_zero",
	statFentryEntered:            "fentry_entered",
	statListenDiscard:            "listen_discard",
	statConnectRepairSkipped:     "connect_repair_skipped",
	statInsertLookupVanished:     "insert_lookup_vanished",
}

// CheckStatSums verifies the identities the kernel program maintains between
// the total counters and their split buckets. A violation means a counter
// was lost or double counted; it is an "impossible counter", not a loss.
func CheckStatSums(stats map[string]uint64) error {
	checks := []struct {
		total string
		parts []string
	}{
		{statNames[statMetadataInsertFail], []string{
			statNames[statInsertFailE2big], statNames[statInsertFailLock], statNames[statInsertFailOther]}},
		{statNames[statMetadataMiss], []string{
			statNames[statMetadataMissFexit], statNames[statMetadataMissRetransmit]}},
		{statNames[statRingReserveFailed], []string{
			statNames[statStartedReserveFailed], statNames[statRetransmitReserveFailed]}},
	}
	for _, c := range checks {
		total, ok := stats[c.total]
		if !ok {
			return fmt.Errorf("stat %q missing", c.total)
		}
		var sum uint64
		for _, p := range c.parts {
			v, ok := stats[p]
			if !ok {
				return fmt.Errorf("stat %q missing", p)
			}
			sum += v
		}
		if sum != total {
			return fmt.Errorf("%s = %d, but its parts %v sum to %d", c.total, total, c.parts, sum)
		}
	}
	return nil
}

// StatNames returns the names of every kernel stat in index order, as
// ReadStats keys them.
func StatNames() []string {
	return append([]string(nil), statNames[:]...)
}
