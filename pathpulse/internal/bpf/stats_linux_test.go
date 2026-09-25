//go:build linux

package bpf

import "testing"

// TestStatNamesConsistency pins statNames against a hand-maintained
// expectation, not against the ADR text itself, so it cannot detect if the
// two drift apart. Keep this expectation in sync with ADR 0004's "Stats
// counters" table by hand.
func TestStatNamesConsistency(t *testing.T) {
	want := [statCount]string{
		statConnectStartedEmitted: "connect_started_emitted",
		statRingReserveFailed:     "ring_reserve_failed",
		statMetadataInsertOK:      "metadata_insert_ok",
		statMetadataInsertFail:    "metadata_insert_fail",
		statMetadataMiss:          "metadata_miss",
		statOutcomeEmitted:        "outcome_emitted",
		statOutcomeDropped:        "outcome_dropped",
		statRetransmitEmitted:     "retransmit_emitted",
	}

	if statNames != want {
		t.Fatalf("statNames = %#v, want %#v", statNames, want)
	}
}

func TestStatNamesHaveEightDistinctEntries(t *testing.T) {
	if len(statNames) != 8 {
		t.Fatalf("len(statNames) = %d, want 8", len(statNames))
	}

	seen := make(map[string]struct{}, len(statNames))
	for index, name := range statNames {
		if name == "" {
			t.Fatalf("stat index %d has empty name", index)
		}
		if _, dup := seen[name]; dup {
			t.Fatalf("stat name %q is not unique", name)
		}
		seen[name] = struct{}{}
	}
}
