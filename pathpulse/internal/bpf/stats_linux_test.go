//go:build linux

package bpf

import (
	"strings"
	"testing"
)

// TestStatNamesConsistency pins statNames against a hand-maintained
// expectation, not against the ADR text itself, so it cannot detect if the
// two drift apart. Keep this expectation in sync with ADR 0004's "Stats
// counters" table by hand. The literal indices pin the C enum order.
func TestStatNamesConsistency(t *testing.T) {
	want := []string{
		0:  "connect_started_emitted",
		1:  "ring_reserve_failed",
		2:  "metadata_insert_ok",
		3:  "metadata_insert_fail",
		4:  "metadata_miss",
		5:  "outcome_emitted",
		6:  "outcome_dropped",
		7:  "retransmit_emitted",
		8:  "stale_replaced",
		9:  "stale_replaced_same_socket",
		10: "stale_mismatch_fexit",
		11: "stale_mismatch_state_change",
		12: "stale_mismatch_retransmit",
		13: "stale_outcome_lost",
		14: "fexit_stale_same_socket",
		15: "fexit_skip_evidence",
		16: "established_inferred",
		17: "insert_fail_e2big",
		18: "insert_fail_lock",
		19: "insert_fail_other",
		20: "metadata_miss_fexit",
		21: "metadata_miss_retransmit",
		22: "started_reserve_failed",
		23: "retransmit_reserve_failed",
		24: "metadata_delete_ok",
		25: "metadata_delete_fail",
		26: "delete_contended",
		27: "entry_recycled_during_read",
		28: "connect_v4mapped_skipped",
		29: "retransmit_failed_ignored",
		30: "cookie_zero",
		31: "fentry_entered",
		32: "listen_discard",
		33: "connect_repair_skipped",
		34: "insert_lookup_vanished",
	}
	if len(want) != statCount {
		t.Fatalf("expectation has %d entries, statCount = %d", len(want), statCount)
	}
	for i, name := range want {
		if statNames[i] != name {
			t.Errorf("statNames[%d] = %q, want %q", i, statNames[i], name)
		}
	}
}

func TestStatNamesAreDistinctAndNonEmpty(t *testing.T) {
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

func balancedStats() map[string]uint64 {
	m := make(map[string]uint64, statCount)
	for _, name := range statNames {
		m[name] = 0
	}
	m["metadata_insert_fail"] = 6
	m["insert_fail_e2big"] = 1
	m["insert_fail_lock"] = 2
	m["insert_fail_other"] = 3
	m["metadata_miss"] = 5
	m["metadata_miss_fexit"] = 4
	m["metadata_miss_retransmit"] = 1
	m["ring_reserve_failed"] = 7
	m["started_reserve_failed"] = 3
	m["retransmit_reserve_failed"] = 4
	return m
}

func TestCheckStatSums(t *testing.T) {
	if err := CheckStatSums(balancedStats()); err != nil {
		t.Fatalf("balanced stats rejected: %v", err)
	}
	for _, tc := range []struct{ key, want string }{
		{"insert_fail_lock", "metadata_insert_fail"},
		{"metadata_miss_retransmit", "metadata_miss"},
		{"started_reserve_failed", "ring_reserve_failed"},
	} {
		m := balancedStats()
		m[tc.key]++
		err := CheckStatSums(m)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("bumping %s: err = %v, want a violation of %s", tc.key, err, tc.want)
		}
	}
	m := balancedStats()
	delete(m, "insert_fail_other")
	if err := CheckStatSums(m); err == nil {
		t.Error("missing part accepted")
	}
}

func TestRetransmitVariantForParams(t *testing.T) {
	for n, want := range map[int]string{3: retransmitV6, 4: retransmitV7} {
		got, err := retransmitVariantForParams(n)
		if err != nil || got != want {
			t.Errorf("params %d: got %q, %v, want %q", n, got, err, want)
		}
	}
	for _, n := range []int{0, 2, 5} {
		if _, err := retransmitVariantForParams(n); err == nil {
			t.Errorf("params %d accepted", n)
		}
	}
}
