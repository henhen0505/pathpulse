package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// allStatNames is every kernel stat, in index order (internal/bpf statNames).
// TestAllStatNamesMatchBPF keeps it in step with the agent.
var allStatNames = []string{
	"connect_started_emitted", "ring_reserve_failed", "metadata_insert_ok", "metadata_insert_fail",
	"metadata_miss", "outcome_emitted", "outcome_dropped", "retransmit_emitted",
	"stale_replaced", "stale_replaced_same_socket", "stale_mismatch_fexit", "stale_mismatch_state_change",
	"stale_mismatch_retransmit", "stale_outcome_lost", "fexit_stale_same_socket", "fexit_skip_evidence",
	"established_inferred", "insert_fail_e2big", "insert_fail_lock", "insert_fail_other",
	"metadata_miss_fexit", "metadata_miss_retransmit", "started_reserve_failed", "retransmit_reserve_failed",
	"metadata_delete_ok", "metadata_delete_fail", "delete_contended", "entry_recycled_during_read",
	"connect_v4mapped_skipped", "retransmit_failed_ignored", "cookie_zero", "fentry_entered",
	"listen_discard", "connect_repair_skipped", "insert_lookup_vanished",
}

// fullCensus is an ok census with every stat present (all 0 except set) and
// u unclaimed entries.
func fullCensus(u uint64, set map[string]uint64) *censusRecord {
	c := map[string]uint64{}
	for _, n := range allStatNames {
		c[n] = 0
	}
	for k, v := range set {
		if _, ok := c[k]; !ok {
			panic("unknown stat " + k)
		}
		c[k] = v
	}
	return &censusRecord{Status: censusStatusOK, Counters: c, Unclaimed: u, Total: u}
}

func ptrEq(p *int64, want int64) bool { return p != nil && *p == want }

func derefI64(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

// TestAccountingTerms moves one term of H and R at a time from a balanced
// bracket (100 fentry runs, all inserted, all emitted) and checks what moves.
func TestAccountingTerms(t *testing.T) {
	balanced := func() map[string]uint64 {
		return map[string]uint64{"connect_started_emitted": 100, "metadata_insert_ok": 100, "outcome_emitted": 100}
	}
	with := func(over map[string]uint64) *censusRecord {
		m := balanced()
		for k, v := range over {
			m[k] = v
		}
		return fullCensus(0, m)
	}
	zero := func() *censusRecord { return fullCensus(0, nil) }
	tests := []struct {
		name         string
		pre, post    *censusRecord
		wantF        int64
		wantH, wantR int64
	}{
		{"balanced", zero(), with(nil), 100, 0, 0},
		{"started_emitted +1", zero(), with(map[string]uint64{"connect_started_emitted": 101}), 101, 1, 1},
		{"started_reserve_failed is a fentry run", zero(), with(map[string]uint64{"started_reserve_failed": 2}), 102, 2, 2},
		{"insert_ok +1 moves H only", zero(), with(map[string]uint64{"metadata_insert_ok": 101}), 100, -1, 0},
		{"insert_fail +1 moves H only", zero(), with(map[string]uint64{"metadata_insert_fail": 1}), 100, -1, 0},
		{"outcome_emitted +1", zero(), with(map[string]uint64{"outcome_emitted": 101}), 100, 0, -1},
		{"outcome_dropped is subtracted", zero(), with(map[string]uint64{"outcome_emitted": 99, "outcome_dropped": 1}), 100, 0, 0},
		{"stale_outcome_lost is subtracted", zero(), with(map[string]uint64{"outcome_emitted": 99, "stale_outcome_lost": 1}), 100, 0, 0},
		{"insert_fail_e2big is subtracted", zero(), with(map[string]uint64{
			"metadata_insert_ok": 99, "metadata_insert_fail": 1, "insert_fail_e2big": 1, "outcome_emitted": 99}), 100, 0, 0},
		{"insert_fail_lock is not subtracted", zero(), with(map[string]uint64{
			"metadata_insert_ok": 99, "metadata_insert_fail": 1, "insert_fail_lock": 1, "outcome_emitted": 99}), 100, 0, 1},
		{"insert_fail_other is not subtracted", zero(), with(map[string]uint64{
			"metadata_insert_ok": 99, "metadata_insert_fail": 1, "insert_fail_other": 1, "outcome_emitted": 99}), 100, 0, 1},
		{"cookie_zero is not subtracted", zero(), with(map[string]uint64{
			"metadata_insert_ok": 99, "metadata_insert_fail": 1, "outcome_emitted": 99, "cookie_zero": 1}), 100, 0, 1},
		{"U post +1 absorbs an unclaimed entry", zero(), func() *censusRecord {
			c := with(map[string]uint64{"outcome_emitted": 99})
			c.Unclaimed = 1
			return c
		}(), 100, 0, 0},
		{"U pre +1 is netted out", func() *censusRecord { c := zero(); c.Unclaimed = 1; return c }(), func() *censusRecord {
			c := with(nil)
			c.Unclaimed = 1
			return c
		}(), 100, 0, 0},
		{"U falling is a lost unclaimed entry", func() *censusRecord { c := zero(); c.Unclaimed = 3; return c }(), func() *censusRecord {
			c := with(nil)
			c.Unclaimed = 2
			return c
		}(), 100, 0, 1},
		{"a lost outcome", zero(), with(map[string]uint64{"outcome_emitted": 97}), 100, 0, 3},
		// stale_replaced is an event on the old entry, not a fentry outcome: no
		// term of H or R reads it.
		{"stale_replaced moves nothing", zero(), with(map[string]uint64{
			"stale_replaced": 40, "stale_replaced_same_socket": 7, "stale_mismatch_fexit": 3}), 100, 0, 0},
		{"pre counters are netted out", fullCensus(0, map[string]uint64{
			"connect_started_emitted": 1000, "metadata_insert_ok": 1000, "outcome_emitted": 990, "stale_outcome_lost": 10}),
			fullCensus(0, map[string]uint64{
				"connect_started_emitted": 1100, "metadata_insert_ok": 1100, "outcome_emitted": 1090, "stale_outcome_lost": 10}), 100, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := censusAccounting(tt.pre, tt.post)
			if a.Source != accountingSourceCensus || a.UpperBound || len(a.MissingTerms) != 0 {
				t.Fatalf("accounting = %+v, want an exact census computation", a)
			}
			if !ptrEq(a.F, tt.wantF) || !ptrEq(a.H, tt.wantH) || !ptrEq(a.R, tt.wantR) {
				t.Errorf("F/H/R = %v/%v/%v, want %d/%d/%d", derefI64(a.F), derefI64(a.H), derefI64(a.R), tt.wantF, tt.wantH, tt.wantR)
			}
			wantVerdict := accountingVerdictResid
			if tt.wantR == 0 {
				wantVerdict = accountingVerdictZero
			}
			if a.Verdict != wantVerdict {
				t.Errorf("verdict = %q, want %q", a.Verdict, wantVerdict)
			}
		})
	}
}

// TestAccountingReportsTerms: every term that went into the result is
// recorded, with U, occupancy and the census statuses.
func TestAccountingReportsTerms(t *testing.T) {
	pre := fullCensus(2, nil)
	pre.Counters["metadata_insert_ok"], pre.Counters["metadata_delete_ok"] = 50, 40
	post := fullCensus(5, map[string]uint64{
		"connect_started_emitted": 10, "metadata_insert_ok": 60, "outcome_emitted": 7, "metadata_delete_ok": 47,
	})
	a := censusAccounting(pre, post)
	want := statDeltas{
		"connect_started_emitted": 10, "started_reserve_failed": 0, "metadata_insert_ok": 10, "metadata_insert_fail": 0,
		"outcome_emitted": 7, "outcome_dropped": 0, "stale_outcome_lost": 0, "insert_fail_e2big": 0, "U": 3,
	}
	for k, v := range want {
		if got, ok := a.Terms[k]; !ok || got != v {
			t.Errorf("term %s = %d (present %v), want %d", k, got, ok, v)
		}
	}
	if len(a.Terms) != len(want) {
		t.Errorf("terms = %v, want exactly %v", a.Terms, want)
	}
	if a.UnclaimedPre == nil || *a.UnclaimedPre != 2 || a.UnclaimedPost == nil || *a.UnclaimedPost != 5 {
		t.Errorf("unclaimed = %v/%v, want 2/5", a.UnclaimedPre, a.UnclaimedPost)
	}
	if a.OccupancyPre == nil || *a.OccupancyPre != 10 || a.OccupancyPost == nil || *a.OccupancyPost != 13 {
		t.Errorf("occupancy = %v/%v, want 10/13", derefI64(a.OccupancyPre), derefI64(a.OccupancyPost))
	}
	if a.CensusPreStatus != censusStatusOK || a.CensusPostStatus != censusStatusOK {
		t.Errorf("statuses = %q/%q", a.CensusPreStatus, a.CensusPostStatus)
	}
	// F = 10, outcomes 7, U +3: R = 0 and H = 0.
	if !ptrEq(a.R, 0) || !ptrEq(a.H, 0) || a.Verdict != accountingVerdictZero {
		t.Errorf("accounting = %+v", a)
	}
}

// TestAccountingFailsClosed: a bracket without two validated censuses and
// every term has no H or R. It never falls back to anything else.
func TestAccountingFailsClosed(t *testing.T) {
	good := func() *censusRecord {
		return fullCensus(0, map[string]uint64{"connect_started_emitted": 1, "metadata_insert_ok": 1, "outcome_emitted": 1})
	}
	drop := func(name string) *censusRecord {
		c := good()
		delete(c.Counters, name)
		return c
	}
	tests := []struct {
		name      string
		pre, post *censusRecord
		wantIn    string
	}{
		{"pre not taken", nil, good(), "census pre: not taken"},
		{"post not taken", fullCensus(0, nil), nil, "census post: not taken"},
		{"pre unstable", &censusRecord{Status: censusStatusUnstable, Reason: "counters_changed"}, good(), "unstable: counters_changed"},
		{"post unstable", fullCensus(0, nil), &censusRecord{Status: censusStatusUnstable, Reason: "fentry_in_flight"}, "unstable: fentry_in_flight"},
		{"post query error", fullCensus(0, nil), &censusRecord{Status: censusStatusError, Error: "dial: refused"}, "dial: refused"},
		{"post not_taken record", fullCensus(0, nil), &censusRecord{Status: censusStatusNotTaken, Reason: "no daemon socket path is known"}, "no daemon socket path"},
		{"ok without counters", fullCensus(0, nil), &censusRecord{Status: censusStatusOK}, "no counters"},
		{"sum identity violated", fullCensus(0, nil), func() *censusRecord { c := good(); c.StatSumsError = "metadata_miss = 1"; return c }(), "sum identity"},
		{"missing started_reserve_failed", fullCensus(0, nil), drop("started_reserve_failed"), "started_reserve_failed is missing"},
		{"missing stale_outcome_lost", fullCensus(0, nil), drop("stale_outcome_lost"), "stale_outcome_lost is missing"},
		{"missing insert_fail_e2big", fullCensus(0, nil), drop("insert_fail_e2big"), "insert_fail_e2big is missing"},
		{"missing outcome_dropped", fullCensus(0, nil), drop("outcome_dropped"), "outcome_dropped is missing"},
		{"missing outcome_emitted", fullCensus(0, nil), drop("outcome_emitted"), "outcome_emitted is missing"},
		{"missing insert_fail", fullCensus(0, nil), drop("metadata_insert_fail"), "metadata_insert_fail is missing"},
		{"counter went down", good(), fullCensus(0, nil), "went down"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := censusAccounting(tt.pre, tt.post)
			if a.Verdict != accountingVerdictNoData || a.R != nil || a.H != nil || a.F != nil {
				t.Fatalf("accounting = %+v, want inputs_missing with no value", a)
			}
			if !strings.Contains(a.Reason, tt.wantIn) {
				t.Errorf("reason = %q, want it to contain %q", a.Reason, tt.wantIn)
			}
		})
	}
}

// TestAccountingStatusesRecorded: the status of each census is reported even
// when there is no value.
func TestAccountingStatusesRecorded(t *testing.T) {
	a := censusAccounting(&censusRecord{Status: censusStatusUnstable, Reason: "x"}, nil)
	if a.CensusPreStatus != censusStatusUnstable || a.CensusPostStatus != censusStatusNotTaken {
		t.Errorf("statuses = %q/%q", a.CensusPreStatus, a.CensusPostStatus)
	}
}

// TestFullSchemaSyntheticR680 is the full-computation negative control: every
// term present in both censuses, so the legacy fallback is not in play,
// and R = 680 exactly. The numbers are coo block 2's.
func TestFullSchemaSyntheticR680(t *testing.T) {
	pre := fullCensus(0, map[string]uint64{"connect_started_emitted": 1, "metadata_insert_ok": 1, "outcome_emitted": 1})
	post := fullCensus(0, map[string]uint64{
		"connect_started_emitted": 401347, "metadata_insert_ok": 400667, "metadata_insert_fail": 680,
		"insert_fail_lock": 680, "outcome_emitted": 400667, "metadata_delete_ok": 400667,
	})
	a := censusAccounting(pre, post)
	if a.Source != accountingSourceCensus || a.UpperBound || a.Label != "" || len(a.MissingTerms) != 0 {
		t.Fatalf("not a full-schema computation: %+v", a)
	}
	if !ptrEq(a.F, 401346) || !ptrEq(a.R, 680) || !ptrEq(a.H, 0) {
		t.Errorf("F/H/R = %v/%v/%v, want 401346/0/680", derefI64(a.F), derefI64(a.H), derefI64(a.R))
	}
	if a.Verdict != accountingVerdictResid {
		t.Errorf("verdict = %q", a.Verdict)
	}
	if len(a.Terms) != 9 { // every term, U included
		t.Errorf("terms = %v", a.Terms)
	}
	// The same bracket with one term absent is inputs missing, not 680.
	delete(post.Counters, "stale_outcome_lost")
	if b := censusAccounting(pre, post); b.Verdict != accountingVerdictNoData || b.R != nil {
		t.Errorf("one term dropped: %+v", b)
	}
}

// SHA-256 of the pre-fix reports from the 2026-11-15 WSL runs, recorded when
// they were captured.
const (
	sumLossFixture = "a6eb264d6d128c594f4879c81bdfe6d4f4df8f90b892d156ad124f151b3b2823" // cpb/loss.json
	sumCooFixture  = "cd33dda229d0afcfc0b51e2112c1d0998e25b158600b99241caa1a26b8a8dcde" // cpb2/coo.json
)

func readFixture(t *testing.T, name, wantSum string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(b)
	if got := hex.EncodeToString(h[:]); got != wantSum {
		t.Fatalf("testdata/%s sha256 = %s, want %s (the evidence SHA256SUMS): the fixture was edited", name, got, wantSum)
	}
	return b
}

// TestFixturesMatchEvidenceSums checks the pinned fixtures against the sums
// copied from the evidence SHA256SUMS, and against the evidence folder's own
// file when PATHPULSE_EVIDENCE_DIR points at it.
func TestFixturesMatchEvidenceSums(t *testing.T) {
	readFixture(t, "pre_fix_loss.json", sumLossFixture)
	readFixture(t, "pre_fix_coo.json", sumCooFixture)
	dir := os.Getenv("PATHPULSE_EVIDENCE_DIR")
	if dir == "" {
		t.Skip("PATHPULSE_EVIDENCE_DIR not set; checked the pinned constants only")
	}
	sums, err := os.ReadFile(dir + "/SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{"cpb/loss.json": sumLossFixture, "cpb2/coo.json": sumCooFixture} {
		found := false
		for _, line := range strings.Split(string(sums), "\n") {
			f := strings.Fields(line)
			if len(f) == 2 && strings.TrimPrefix(f[1], "*./") == path {
				found = true
				if f[0] != want {
					t.Errorf("%s: evidence sum %s, pinned %s", path, f[0], want)
				}
			}
		}
		if !found {
			t.Errorf("%s not in the evidence SHA256SUMS", path)
		}
	}
}

// preFixLabel is what every pre-fix replay carries: those reports have no
// census, no stale_outcome_lost, no insert_fail_e2big and no ring split.
const preFixLabel = "upper bound, missing: [started_reserve_failed (ring_reserve_failed total used), stale_outcome_lost, insert_fail_e2big, U]"

// TestNegativeControlPreFixReports replays the two pre-fix reports. R must
// come out 1 for loss run 0, 680 and 548 for coo blocks 2 and 3 (agent_residual
// candidates, upper bounds), and loss runs 1 and 2 (R = 0 with terms missing)
// must be inputs missing.
func TestNegativeControlPreFixReports(t *testing.T) {
	type bracket struct{ pre, post map[string]uint64 }

	var loss struct {
		Points []struct {
			Runs []struct {
				Pre  map[string]uint64 `json:"metrics_outer_pre"`
				Post map[string]uint64 `json:"metrics_outer_post"`
			} `json:"runs"`
		} `json:"points"`
	}
	if err := json.Unmarshal(readFixture(t, "pre_fix_loss.json", sumLossFixture), &loss); err != nil {
		t.Fatal(err)
	}
	var lossRuns []bracket
	for _, p := range loss.Points {
		for _, r := range p.Runs {
			lossRuns = append(lossRuns, bracket{r.Pre, r.Post})
		}
	}
	if len(lossRuns) != 3 {
		t.Fatalf("loss.json has %d runs, want 3", len(lossRuns))
	}

	var coo struct {
		Blocks []struct {
			Index int `json:"index"`
			Arms  []struct {
				Label string `json:"label"`
				Agent *struct {
					Pre  map[string]uint64 `json:"metrics_pre"`
					Post map[string]uint64 `json:"metrics_post"`
				} `json:"agent"`
			} `json:"arms"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal(readFixture(t, "pre_fix_coo.json", sumCooFixture), &coo); err != nil {
		t.Fatal(err)
	}
	cooOn := map[int]bracket{}
	for _, b := range coo.Blocks {
		for _, a := range b.Arms {
			if a.Label == "on" && a.Agent != nil {
				cooOn[b.Index] = bracket{a.Agent.Pre, a.Agent.Post}
			}
		}
	}

	for _, tt := range []struct {
		name    string
		b       bracket
		wantR   int64
		verdict string
	}{
		{"loss run 0", lossRuns[0], 1, accountingVerdictResid},
		{"loss run 1", lossRuns[1], 0, accountingVerdictNoData},
		{"loss run 2", lossRuns[2], 0, accountingVerdictNoData},
		{"coo block 2", cooOn[2], 680, accountingVerdictResid},
		{"coo block 3", cooOn[3], 548, accountingVerdictResid},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.b.pre == nil || tt.b.post == nil {
				t.Fatal("fixture bracket not found")
			}
			a := legacyAccounting(tt.b.pre, tt.b.post)
			if a.Source != accountingSourceLegacy || !a.UpperBound || a.Label != preFixLabel {
				t.Errorf("label = %q (upper bound %v), want %q", a.Label, a.UpperBound, preFixLabel)
			}
			if !ptrEq(a.R, tt.wantR) {
				t.Errorf("R = %v, want %d", derefI64(a.R), tt.wantR)
			}
			if a.Verdict != tt.verdict {
				t.Errorf("verdict = %q, want %q", a.Verdict, tt.verdict)
			}
			if !slices.Equal(a.MissingTerms, []string{missingStartedReserve, "stale_outcome_lost", "insert_fail_e2big", "U"}) {
				t.Errorf("missing = %v", a.MissingTerms)
			}
		})
	}
	// coo block 2's H: its 680 failed inserts are in F, so H is 0 even though R is not.
	a := legacyAccounting(cooOn[2].pre, cooOn[2].post)
	if !ptrEq(a.H, 0) || !ptrEq(a.F, 401346) {
		t.Errorf("coo block 2: F/H = %v/%v, want 401346/0", derefI64(a.F), derefI64(a.H))
	}
}

// TestLegacyAccountingFailsClosed: terms an old schema may lack are named,
// but the ones R cannot be formed without are errors.
func TestLegacyAccountingFailsClosed(t *testing.T) {
	base := func() map[string]uint64 {
		return map[string]uint64{
			"bpf_connect_started_emitted": 10, "bpf_ring_reserve_failed": 0, "bpf_metadata_insert_ok": 10,
			"bpf_metadata_insert_fail": 0, "bpf_outcome_emitted": 10, "bpf_outcome_dropped": 0,
		}
	}
	zero := func() map[string]uint64 {
		m := base()
		for k := range m {
			m[k] = 0
		}
		return m
	}
	for _, drop := range []string{"bpf_connect_started_emitted", "bpf_metadata_insert_ok", "bpf_metadata_insert_fail", "bpf_outcome_emitted", "bpf_ring_reserve_failed"} {
		post := base()
		delete(post, drop)
		if a := legacyAccounting(zero(), post); a.Verdict != accountingVerdictNoData || a.R != nil {
			t.Errorf("without %s: %+v, want inputs missing with no value", drop, a)
		}
	}
	// outcome_dropped is named when absent, not an error.
	post := base()
	delete(post, "bpf_outcome_dropped")
	pre := zero()
	delete(pre, "bpf_outcome_dropped")
	a := legacyAccounting(pre, post)
	if !a.UpperBound || !slices.Contains(a.MissingTerms, "outcome_dropped") || !ptrEq(a.R, 0) {
		t.Errorf("without outcome_dropped: %+v", a)
	}
	// A decrease is an error, not a negative delta.
	if a := legacyAccounting(base(), zero()); a.Verdict != accountingVerdictNoData || !strings.Contains(a.Reason, "went down") {
		t.Errorf("decrease: %+v", a)
	}
	// A /metrics that has the ring split reads it instead of the total.
	withSplit := base()
	withSplit["bpf_started_reserve_failed"] = 3
	withSplit["bpf_ring_reserve_failed"] = 4 // includes a retransmit failure
	pre2 := zero()
	pre2["bpf_started_reserve_failed"] = 0
	a = legacyAccounting(pre2, withSplit)
	if slices.Contains(a.MissingTerms, missingStartedReserve) || !ptrEq(a.F, 13) {
		t.Errorf("split present: %+v", a)
	}
}

// TestFentryRunsIgnoresStaleReplaced: replacement moves no fentry-run figure,
// so no consumer of fentryRuns reads it.
func TestFentryRunsIgnoresStaleReplaced(t *testing.T) {
	d := statDeltas{statStartedEmitted: 90, statStartedReserveFail: 10, "stale_replaced": 500}
	if got, err := fentryRuns(d); err != nil || got != 100 {
		t.Errorf("fentryRuns = %d, %v, want 100", got, err)
	}
	for _, missing := range []string{statStartedEmitted, statStartedReserveFail} {
		m := statDeltas{statStartedEmitted: 1, statStartedReserveFail: 1}
		delete(m, missing)
		if _, err := fentryRuns(m); err == nil {
			t.Errorf("without %s: no error", missing)
		}
	}
	pre := allCounters(map[string]uint64{"bpf_stale_replaced": 1})
	post := allCounters(map[string]uint64{
		"bpf_connect_started_emitted": 100, "bpf_started_reserve_failed": 3, "bpf_stale_replaced": 999,
		"bpf_metadata_insert_ok": 103, "bpf_outcome_emitted": 103, "go_events_processed": 206,
	})
	// Every consumer, with and without a huge stale_replaced movement.
	post2 := map[string]uint64{}
	for k, v := range post {
		post2[k] = v
	}
	post2["bpf_stale_replaced"] = 1
	if a, b := mustLoss(t, pre, post, 103), mustLoss(t, pre, post2, 103); a != b || a.HookGap != 0 {
		t.Errorf("computeLoss moved with stale_replaced: %+v vs %+v", a, b)
	}
	ta, err := computeTreatment(pre, post, 103, 0)
	if err != nil {
		t.Fatal(err)
	}
	tb, _ := computeTreatment(pre, post2, 103, 0)
	if ta != tb || !ta.Pass || ta.FentryRuns != 103 {
		t.Errorf("treatment moved with stale_replaced: %+v vs %+v", ta, tb)
	}
	ca, err := computeReconcileDeltas(pre, post)
	if err != nil {
		t.Fatal(err)
	}
	cb, _ := computeReconcileDeltas(pre, post2)
	if ca != cb || ca.ConnectPathRingFailures != 3 {
		t.Errorf("reconcile deltas moved with stale_replaced: %+v vs %+v", ca, cb)
	}
	ra, err := computeClean(foldState{}, foldState{}, 10, pre, post)
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := computeClean(foldState{}, foldState{}, 10, pre, post2)
	if ra != rb || ra.ConnectPathRingFailures != 3 {
		t.Errorf("computeClean moved with stale_replaced: %+v vs %+v", ra, rb)
	}
}

func mustLoss(t *testing.T, pre, post map[string]uint64, gen uint64) lossResult {
	t.Helper()
	r, err := computeLoss(pre, post, pre, post, gen, 0)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
