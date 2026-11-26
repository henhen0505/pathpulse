package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"pathpulse/internal/aggregate"
)

const (
	rcSucc = "127.0.0.1:9001"
	rcRef  = "127.0.0.1:9002"
)

// cleanReconcileInput is a trial that matches exactly: 90 successful dials
// and 10 refused ones.
func cleanReconcileInput() reconcileInput {
	return reconcileInput{
		Dials: map[string]destDial{
			rcSucc: {Dialed: 90, Succeeded: 90},
			rcRef:  {Dialed: 10, Errored: 10},
		},
		Observed: map[string]destObserved{
			rcSucc: {Attempts: 90, Established: 90},
			rcRef:  {Attempts: 10, Failed: 10},
		},
		Recursion:        recursionResult{Available: true},
		DrainStable:      true,
		GeneratorDrained: true,
	}
}

func TestReconcile(t *testing.T) {
	tests := []struct {
		name               string
		mutate             func(in *reconcileInput)
		wantBlockers       []string
		wantAttemptUnexpl  int64
		wantOutcomeUnexpl  int64
		wantNegative       bool
		wantAttemptShort   int64
		wantOutcomeShort   int64
		wantAttemptExplain int64
	}{
		{name: "exact match", mutate: func(*reconcileInput) {}},
		{
			name: "attempt shortfall explained by connect-path ring failures",
			mutate: func(in *reconcileInput) {
				in.Observed[rcSucc] = destObserved{Attempts: 88, Established: 90}
				in.Deltas.ConnectPathRingFailures = 2
			},
			wantAttemptShort: 2, wantAttemptExplain: 2,
		},
		{
			name: "attempt shortfall explained by edge cardinality overflow still fails the trial",
			mutate: func(in *reconcileInput) {
				in.Observed[rcSucc] = destObserved{Attempts: 88, Established: 90}
				in.Deltas.EdgeCardinalityOverflow = 2
			},
			wantBlockers:     []string{"edge_cardinality_overflow_nonzero"},
			wantAttemptShort: 2, wantAttemptExplain: 2,
		},
		{
			name: "attempt shortfall explained by queue overflow still fails the trial",
			mutate: func(in *reconcileInput) {
				in.Observed[rcSucc] = destObserved{Attempts: 88, Established: 90}
				in.Deltas.QueueOverflow = 2
			},
			wantBlockers:     []string{"queue_overflow_nonzero"},
			wantAttemptShort: 2, wantAttemptExplain: 2,
		},
		{
			name: "established shortfall explained by outcome drops",
			mutate: func(in *reconcileInput) {
				in.Observed[rcSucc] = destObserved{Attempts: 90, Established: 88}
				in.Deltas.OutcomeDropped = 2
			},
			wantOutcomeShort: 2,
		},
		{
			name: "failed shortfall explained by edge cardinality overflow still fails the trial",
			mutate: func(in *reconcileInput) {
				in.Observed[rcRef] = destObserved{Attempts: 10, Failed: 7}
				in.Deltas.EdgeCardinalityOverflow = 3
			},
			wantBlockers:     []string{"edge_cardinality_overflow_nonzero"},
			wantOutcomeShort: 3, wantAttemptExplain: 3,
		},
		{
			name: "outcome shortfall is not explained by connect-path ring failures",
			mutate: func(in *reconcileInput) {
				in.Observed[rcSucc] = destObserved{Attempts: 90, Established: 88}
				in.Deltas.ConnectPathRingFailures = 2
			},
			wantBlockers:      []string{"unexplained_outcome_loss"},
			wantOutcomeUnexpl: 2, wantOutcomeShort: 2, wantAttemptExplain: 2,
		},
		{
			name: "attempt shortfall is not explained by outcome drops",
			mutate: func(in *reconcileInput) {
				in.Observed[rcSucc] = destObserved{Attempts: 88, Established: 90}
				in.Deltas.OutcomeDropped = 2
			},
			wantBlockers:      []string{"unexplained_attempt_loss"},
			wantAttemptUnexpl: 2, wantAttemptShort: 2,
		},
		{
			name: "shortfall matched only by insert_fail fails",
			mutate: func(in *reconcileInput) {
				in.Observed[rcSucc] = destObserved{Attempts: 88, Established: 90}
				in.Deltas.MetadataInsertFail = 2
			},
			wantBlockers:      []string{"unexplained_attempt_loss", "metadata_insert_fail_nonzero"},
			wantAttemptUnexpl: 2, wantAttemptShort: 2,
		},
		{
			name: "insert_fail with no shortfall still fails",
			mutate: func(in *reconcileInput) {
				in.Deltas.MetadataInsertFail = 1
			},
			wantBlockers: []string{"metadata_insert_fail_nonzero"},
		},
		{
			name: "shortfall matched only by metadata_miss fails",
			mutate: func(in *reconcileInput) {
				in.Observed[rcSucc] = destObserved{Attempts: 90, Established: 88}
				in.Deltas.MetadataMiss = 2
			},
			wantBlockers:      []string{"unexplained_outcome_loss"},
			wantOutcomeUnexpl: 2, wantOutcomeShort: 2,
		},
		{
			name: "metadata_miss alone is a diagnostic",
			mutate: func(in *reconcileInput) {
				in.Deltas.MetadataMiss = 40
			},
		},
		{
			name: "explanation larger than the shortfall is allowed",
			mutate: func(in *reconcileInput) {
				in.Observed[rcSucc] = destObserved{Attempts: 89, Established: 90}
				in.Deltas.ConnectPathRingFailures = 5
			},
			wantAttemptShort: 1, wantAttemptExplain: 5,
		},
		{
			name: "shortfall beyond the explanation leaves the remainder unexplained",
			mutate: func(in *reconcileInput) {
				in.Observed[rcSucc] = destObserved{Attempts: 85, Established: 90}
				in.Deltas.ConnectPathRingFailures = 2
			},
			wantBlockers:      []string{"unexplained_attempt_loss"},
			wantAttemptUnexpl: 3, wantAttemptShort: 5, wantAttemptExplain: 2,
		},
		{
			name: "negative residual is contamination",
			mutate: func(in *reconcileInput) {
				in.Observed[rcSucc] = destObserved{Attempts: 91, Established: 90}
			},
			wantBlockers: []string{"negative_residual_contamination"}, wantNegative: true,
		},
		{
			name: "negative residual is not netted against a shortfall elsewhere",
			mutate: func(in *reconcileInput) {
				in.Observed[rcSucc] = destObserved{Attempts: 88, Established: 90}
				in.Observed[rcRef] = destObserved{Attempts: 12, Failed: 10}
				in.Deltas.ConnectPathRingFailures = 2
			},
			wantBlockers: []string{"negative_residual_contamination"}, wantNegative: true,
			wantAttemptShort: 2, wantAttemptExplain: 2,
		},
		{
			name: "pre-connect errors fail even when the counts line up",
			mutate: func(in *reconcileInput) {
				in.Dials[rcSucc] = destDial{Dialed: 90, Succeeded: 89, Errored: 1, Preconnect: 1}
				in.Observed[rcSucc] = destObserved{Attempts: 89, Established: 89}
			},
			wantBlockers: []string{"generator_preconnect_errors"},
		},
		{
			name: "queue overflow fails at low rate",
			mutate: func(in *reconcileInput) {
				in.Deltas.QueueOverflow = 1
			},
			wantBlockers:       []string{"queue_overflow_nonzero"},
			wantAttemptExplain: 1,
		},
		{
			name: "window rotation",
			mutate: func(in *reconcileInput) {
				in.Deltas.WindowsCompleted = 1
			},
			wantBlockers: []string{"window_rotated"},
		},
		{
			name: "decode and ring read errors",
			mutate: func(in *reconcileInput) {
				in.Deltas.DecodeErrors, in.Deltas.RingReadErrors = 1, 1
			},
			wantBlockers: []string{"decode_errors", "ring_read_errors"},
		},
		{
			name: "recursion unavailable",
			mutate: func(in *reconcileInput) {
				in.Recursion = recursionResult{}
			},
			wantBlockers: []string{"recursion_unavailable"},
		},
		{
			name: "recursion misses",
			mutate: func(in *reconcileInput) {
				in.Recursion = recursionResult{Available: true, MissesRetransmit: 1}
			},
			wantBlockers: []string{"recursion_misses_nonzero"},
		},
		{
			name: "drain unstable and generator not drained",
			mutate: func(in *reconcileInput) {
				in.DrainStable, in.GeneratorDrained = false, false
			},
			wantBlockers: []string{"drain_unstable", "generator_not_drained"},
		},
		{
			name: "destination the daemon never saw",
			mutate: func(in *reconcileInput) {
				delete(in.Observed, rcRef)
			},
			wantBlockers:      []string{"unexplained_attempt_loss", "unexplained_outcome_loss"},
			wantAttemptUnexpl: 10, wantOutcomeUnexpl: 10, wantAttemptShort: 10, wantOutcomeShort: 10,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := cleanReconcileInput()
			tc.mutate(&in)
			res := reconcile(in)
			want := tc.wantBlockers
			if want == nil {
				want = []string{}
			}
			if !slices.Equal(res.Blockers, want) {
				t.Errorf("blockers = %v, want %v", res.Blockers, want)
			}
			if res.Pass != (len(want) == 0) {
				t.Errorf("pass = %v with blockers %v", res.Pass, want)
			}
			if res.AttemptUnexplained != tc.wantAttemptUnexpl || res.OutcomeUnexplained != tc.wantOutcomeUnexpl {
				t.Errorf("unexplained attempts/outcomes = %d/%d, want %d/%d",
					res.AttemptUnexplained, res.OutcomeUnexplained, tc.wantAttemptUnexpl, tc.wantOutcomeUnexpl)
			}
			if res.AttemptShortfall != tc.wantAttemptShort || res.OutcomeShortfall != tc.wantOutcomeShort {
				t.Errorf("shortfall attempts/outcomes = %d/%d, want %d/%d",
					res.AttemptShortfall, res.OutcomeShortfall, tc.wantAttemptShort, tc.wantOutcomeShort)
			}
			if res.AttemptExplained.Total != tc.wantAttemptExplain {
				t.Errorf("attempt explanation total = %d, want %d", res.AttemptExplained.Total, tc.wantAttemptExplain)
			}
			if res.NegativeResidual != tc.wantNegative {
				t.Errorf("negative residual = %v, want %v", res.NegativeResidual, tc.wantNegative)
			}
		})
	}
}

func TestReconcileResidualFields(t *testing.T) {
	in := cleanReconcileInput()
	in.Dials[rcSucc] = destDial{Dialed: 90, Succeeded: 88, Errored: 2, Preconnect: 1}
	in.Observed[rcSucc] = destObserved{Attempts: 80, Established: 85, Failed: 1}
	res := reconcile(in)
	if len(res.Destinations) != 2 || res.Destinations[0].Destination != rcSucc {
		t.Fatalf("destinations = %+v, want sorted [%s %s]", res.Destinations, rcSucc, rcRef)
	}
	d := res.Destinations[0]
	if d.ExpectedAttempts != 89 || d.AttemptsResidual != 9 {
		t.Errorf("attempts expected/residual = %d/%d, want 89/9", d.ExpectedAttempts, d.AttemptsResidual)
	}
	if d.ExpectedEstablished != 88 || d.EstablishedResidual != 3 {
		t.Errorf("established expected/residual = %d/%d, want 88/3", d.ExpectedEstablished, d.EstablishedResidual)
	}
	if d.ExpectedFailed != 1 || d.FailedResidual != 0 {
		t.Errorf("failed expected/residual = %d/%d, want 1/0", d.ExpectedFailed, d.FailedResidual)
	}
}

func TestComputeReconcileDeltas(t *testing.T) {
	pre := allCounters(map[string]uint64{"bpf_metadata_miss": 3})
	post := allCounters(map[string]uint64{
		"bpf_connect_started_emitted": 98, "bpf_started_reserve_failed": 2, "bpf_metadata_insert_ok": 99, "bpf_metadata_insert_fail": 1,
		"bpf_metadata_miss": 10, "go_aggregator_windows_completed": 1,
	})
	d, err := computeReconcileDeltas(pre, post)
	if err != nil {
		t.Fatalf("computeReconcileDeltas: %v", err)
	}
	// Every fentry run ends in one of started_emitted/started_reserve_failed,
	// and the connect-path ring failures are the second.
	if d.StartedReserveFailed != 2 || d.ConnectPathRingFailures != 2 || d.MetadataMiss != 7 || d.MetadataInsertFail != 1 || d.WindowsCompleted != 1 {
		t.Errorf("deltas = %+v, want connect-path 2, miss 7, insert_fail 1, windows 1", d)
	}

	missing := allCounters(nil)
	delete(missing, "bpf_metadata_miss")
	if _, err := computeReconcileDeltas(pre, missing); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Errorf("missing key: err = %v, want a missing-counter error", err)
	}
	if _, err := computeReconcileDeltas(post, pre); err == nil || !strings.Contains(err.Error(), "went down") {
		t.Errorf("decrease: err = %v, want a went-down error", err)
	}
}

func TestBuildReconcileDests(t *testing.T) {
	count := func(list []string, v string) int {
		n := 0
		for _, s := range list {
			if s == v {
				n++
			}
		}
		return n
	}
	tests := []struct {
		name         string
		n            int
		fraction     float64
		wantSucc     int
		wantRefused  int
		wantErrorSub string
	}{
		{name: "default shape", n: 1000, fraction: 0.1, wantSucc: 900, wantRefused: 100},
		{name: "rounds to nearest", n: 15, fraction: 0.1, wantSucc: 13, wantRefused: 2},
		{name: "no refusals", n: 10, fraction: 0, wantSucc: 10},
		{name: "all refusals", n: 10, fraction: 1, wantRefused: 10},
		{name: "zero n", n: 0, fraction: 0.1, wantErrorSub: "--n"},
		{name: "fraction above one", n: 10, fraction: 1.5, wantErrorSub: "--refused-fraction"},
		{name: "negative fraction", n: 10, fraction: -0.1, wantErrorSub: "--refused-fraction"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			list, err := buildReconcileDests(tc.n, tc.fraction, rcSucc, rcRef, 42)
			if tc.wantErrorSub != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrorSub) {
					t.Fatalf("err = %v, want one containing %q", err, tc.wantErrorSub)
				}
				return
			}
			if err != nil {
				t.Fatalf("buildReconcileDests: %v", err)
			}
			if len(list) != tc.n || count(list, rcSucc) != tc.wantSucc || count(list, rcRef) != tc.wantRefused {
				t.Errorf("len %d succ %d refused %d, want %d %d %d",
					len(list), count(list, rcSucc), count(list, rcRef), tc.n, tc.wantSucc, tc.wantRefused)
			}
		})
	}

	a, _ := buildReconcileDests(1000, 0.1, rcSucc, rcRef, 7)
	b, _ := buildReconcileDests(1000, 0.1, rcSucc, rcRef, 7)
	c, _ := buildReconcileDests(1000, 0.1, rcSucc, rcRef, 8)
	if !slices.Equal(a, b) {
		t.Error("same seed gave different orders")
	}
	if slices.Equal(a, c) {
		t.Error("different seeds gave the same order")
	}
	if slices.Equal(a[:900], slices.Repeat([]string{rcSucc}, 900)) {
		t.Error("refused dials were not interleaved")
	}
}

func rcEdge(addr string, command string, tgid uint32, attempts, established, failed uint64) aggregate.RankedEdge {
	host, port := splitAddr(addr)
	return aggregate.RankedEdge{
		Key:   aggregate.EdgeKey{TGID: tgid, Command: command, DestinationAddr: host, DestinationPort: port},
		Stats: aggregate.EdgeStats{Attempts: attempts, Established: established, Failed: failed},
	}
}

func splitAddr(addr string) (string, uint16) {
	i := strings.LastIndex(addr, ":")
	var port uint16
	for _, c := range addr[i+1:] {
		port = port*10 + uint16(c-'0')
	}
	return addr[:i], port
}

func TestOwnEdgeTotalsAndObservedDelta(t *testing.T) {
	dests := map[string]bool{rcSucc: true, rcRef: true}
	top := topResponse{Ranked: []aggregate.RankedEdge{
		rcEdge(rcSucc, stubComm, 1, 5, 4, 1),
		rcEdge(rcSucc, stubComm, 2, 3, 3, 0),
		rcEdge(rcSucc, "curl", 3, 100, 100, 0),
		rcEdge("127.0.0.1:9999", stubComm, 1, 50, 50, 0),
	}}
	got := ownEdgeTotals(top, stubComm, dests)
	if want := (destObserved{Attempts: 8, Established: 7, Failed: 1}); got[rcSucc] != want {
		t.Errorf("own totals = %+v, want %+v", got[rcSucc], want)
	}
	if _, ok := got["127.0.0.1:9999"]; ok {
		t.Error("an undialed destination was counted")
	}

	pre := map[string]destObserved{rcSucc: {Attempts: 2, Established: 2}}
	delta, err := observedDelta(pre, got, dests)
	if err != nil {
		t.Fatalf("observedDelta: %v", err)
	}
	if want := (destObserved{Attempts: 6, Established: 5, Failed: 1}); delta[rcSucc] != want {
		t.Errorf("delta = %+v, want %+v", delta[rcSucc], want)
	}
	if _, err := observedDelta(got, pre, dests); err == nil || !strings.Contains(err.Error(), "went down") {
		t.Errorf("decrease: err = %v, want a went-down error", err)
	}
}

// trialHarness is a fake daemon and real loopback targets for runReconcileTrial.
type trialHarness struct {
	cfg  reconcileConfig
	plan []string
	succ string
	ref  string
}

const (
	harnessN       = 20
	harnessRefused = 5
)

func newTrialHarness(t *testing.T, top0, top1 func(h *trialHarness) topResponse, preM, postM map[string]uint64, tweak func(d *fakeDaemon)) *trialHarness {
	t.Helper()
	stubIdentity(t)
	fastSequence(t)
	succ, _ := countingListener(t)
	ref := closedAddr(t)
	h := &trialHarness{succ: succ, ref: ref}
	d := newFakeDaemon(t,
		func(call int) fakeReply {
			if call == 0 {
				return okReply(preM)
			}
			return okReply(postM)
		},
		script(t, "top", okReply(top0(h)), okReply(top1(h))))
	if tweak != nil {
		tweak(d)
	}
	h.cfg = reconcileConfig{
		Client:          &http.Client{Timeout: 5 * time.Second},
		MetricsBase:     d.URL(),
		AgentPID:        os.Getpid(),
		ClkTck:          100,
		Comm:            stubComm,
		N:               harnessN,
		Rate:            2000,
		RefusedFraction: float64(harnessRefused) / harnessN,
		Trials:          1,
		Seed:            7,
		SuccessAddr:     succ,
		RefusedAddr:     ref,
	}
	plan, err := buildReconcileDests(h.cfg.N, h.cfg.RefusedFraction, succ, ref, h.cfg.Seed)
	if err != nil {
		t.Fatalf("buildReconcileDests: %v", err)
	}
	h.plan = plan
	return h
}

// topFor builds a /api/v1/top body with the harness's own-comm edges.
func (h *trialHarness) topFor(startNS uint64, succAttempts, succEst, refAttempts, refFailed uint64) topResponse {
	return topBody(startNS,
		rcEdge(h.succ, stubComm, 1, succAttempts, succEst, 0),
		rcEdge(h.ref, stubComm, 1, refAttempts, 0, refFailed))
}

func TestRunReconcileTrial(t *testing.T) {
	const win = uint64(1_000_000)
	// Edge counts the clean run produces, on top of a nonzero baseline.
	const succ, ref = harnessN - harnessRefused, harnessRefused

	tests := []struct {
		name         string
		top0, top1   func(h *trialHarness) topResponse
		postOverride map[string]uint64
		deleteInPost string
		tweak        func(d *fakeDaemon)
		wantErrSub   string
		wantValid    bool
		wantPass     bool
		wantBlockers []string
	}{
		{
			name:      "clean trial passes",
			top0:      func(h *trialHarness) topResponse { return h.topFor(win, 4, 4, 2, 2) },
			top1:      func(h *trialHarness) topResponse { return h.topFor(win, 4+succ, 4+succ, 2+ref, 2+ref) },
			wantValid: true, wantPass: true, wantBlockers: []string{},
		},
		{
			name:      "unexplained attempt loss fails",
			top0:      func(h *trialHarness) topResponse { return h.topFor(win, 0, 0, 0, 0) },
			top1:      func(h *trialHarness) topResponse { return h.topFor(win, succ-1, succ, ref, ref) },
			wantValid: true, wantBlockers: []string{"unexplained_attempt_loss"},
		},
		{
			name:         "rotation by windows_completed makes the trial invalid",
			top0:         func(h *trialHarness) topResponse { return h.topFor(win, 0, 0, 0, 0) },
			top1:         func(h *trialHarness) topResponse { return h.topFor(win, 0, 0, 0, 0) },
			postOverride: map[string]uint64{"go_aggregator_windows_completed": 1},
			wantBlockers: []string{"window_rotated"},
		},
		{
			name:         "rotation seen only in the top window start makes the trial invalid",
			top0:         func(h *trialHarness) topResponse { return h.topFor(win, 0, 0, 0, 0) },
			top1:         func(h *trialHarness) topResponse { return h.topFor(win*2, succ, succ, ref, ref) },
			wantBlockers: []string{"window_rotated"},
		},
		{
			name:         "missing synced header on /metrics errors",
			top0:         func(h *trialHarness) topResponse { return h.topFor(win, 0, 0, 0, 0) },
			top1:         func(h *trialHarness) topResponse { return h.topFor(win, succ, succ, ref, ref) },
			tweak:        func(d *fakeDaemon) { d.unsynced = true },
			wantErrSub:   "synced",
			postOverride: nil,
		},
		{
			name:       "missing synced header on /api/v1/top errors",
			top0:       func(h *trialHarness) topResponse { return h.topFor(win, 0, 0, 0, 0) },
			top1:       func(h *trialHarness) topResponse { return h.topFor(win, succ, succ, ref, ref) },
			tweak:      func(d *fakeDaemon) { d.topUnsynced = true },
			wantErrSub: "synced",
		},
		{
			name:         "counter decrease errors",
			top0:         func(h *trialHarness) topResponse { return h.topFor(win, 0, 0, 0, 0) },
			top1:         func(h *trialHarness) topResponse { return h.topFor(win, succ, succ, ref, ref) },
			postOverride: map[string]uint64{"go_decode_errors": 0},
			wantErrSub:   "went down",
		},
		{
			name:         "missing counter errors",
			top0:         func(h *trialHarness) topResponse { return h.topFor(win, 0, 0, 0, 0) },
			top1:         func(h *trialHarness) topResponse { return h.topFor(win, succ, succ, ref, ref) },
			deleteInPost: "bpf_metadata_miss",
			wantErrSub:   "missing",
		},
		{
			name:       "edge stats decrease errors",
			top0:       func(h *trialHarness) topResponse { return h.topFor(win, 9, 9, 9, 9) },
			top1:       func(h *trialHarness) topResponse { return h.topFor(win, 8, 8, 9, 9) },
			wantErrSub: "went down",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pre := allCounters(map[string]uint64{"go_decode_errors": 5})
			post := allCounters(map[string]uint64{"go_decode_errors": 5})
			for k, v := range tc.postOverride {
				post[k] = v
			}
			if tc.deleteInPost != "" {
				delete(post, tc.deleteInPost)
			}
			h := newTrialHarness(t, tc.top0, tc.top1, pre, post, tc.tweak)

			trial, err := runReconcileTrial(context.Background(), h.cfg, 0, h.plan)
			if tc.wantErrSub != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrSub) {
					t.Fatalf("err = %v, want one containing %q", err, tc.wantErrSub)
				}
				return
			}
			if err != nil {
				t.Fatalf("runReconcileTrial: %v", err)
			}
			if trial.Valid != tc.wantValid || trial.Pass != tc.wantPass {
				t.Errorf("valid/pass = %v/%v, want %v/%v (blockers %v)", trial.Valid, trial.Pass, tc.wantValid, tc.wantPass, trial.Blockers)
			}
			if !slices.Equal(trial.Blockers, tc.wantBlockers) {
				t.Errorf("blockers = %v, want %v", trial.Blockers, tc.wantBlockers)
			}
			if trial.GeneratorN != harnessN || trial.GeneratorDialErrs != harnessRefused || trial.GeneratorPreconn != 0 {
				t.Errorf("generator n/errors/preconnect = %d/%d/%d, want %d/%d/0",
					trial.GeneratorN, trial.GeneratorDialErrs, trial.GeneratorPreconn, harnessN, harnessRefused)
			}
			if trial.Seed != h.cfg.Seed {
				t.Errorf("seed = %d, want %d", trial.Seed, h.cfg.Seed)
			}
		})
	}
}

func TestRunReconcileTrialCanceled(t *testing.T) {
	empty := func(*trialHarness) topResponse { return topResponse{} }
	h := newTrialHarness(t, empty, empty, allCounters(nil), allCounters(nil), nil)
	h.cfg.Rate = 1
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	if _, err := runReconcileTrial(ctx, h.cfg, 0, h.plan); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}

func stubTrial(pass bool) reconcileTrial {
	return reconcileTrial{reconcileResult: reconcileResult{Valid: true, Blockers: []string{}, Pass: pass}}
}

func readReportFile(t *testing.T, path string) reconcileReport {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var r reconcileReport
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	return r
}

func TestRunReconcileReport(t *testing.T) {
	base := func(out string) reconcileConfig {
		return reconcileConfig{N: 10, Rate: 100, RefusedFraction: 0.1, Trials: 3, Seed: 5, SuccessAddr: rcSucc, RefusedAddr: rcRef, Out: out}
	}

	t.Run("all trials pass", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "r.json")
		cfg := base(out)
		var plans [][]string
		cfg.runTrial = func(_ context.Context, _ reconcileConfig, i int, plan []string) (reconcileTrial, error) {
			plans = append(plans, plan)
			if _, err := os.Stat(partialPath(out)); i > 0 && err != nil {
				t.Errorf("no checkpoint before trial %d: %v", i, err)
			}
			return stubTrial(true), nil
		}
		rep, err := runReconcile(context.Background(), cfg)
		if err != nil {
			t.Fatalf("runReconcile: %v", err)
		}
		if !rep.Complete || !rep.Pass || rep.TrialsPassed != 3 || len(rep.Trials) != 3 {
			t.Errorf("complete %v pass %v passed %d trials %d, want true true 3 3", rep.Complete, rep.Pass, rep.TrialsPassed, len(rep.Trials))
		}
		if _, err := os.Stat(partialPath(out)); !os.IsNotExist(err) {
			t.Errorf("partial file remains after a complete run: %v", err)
		}
		if _, err := loadReport(out); err != nil {
			t.Errorf("loadReport: %v", err)
		}
		if slices.Equal(plans[0], plans[1]) {
			t.Error("trials 0 and 1 used the same destination order")
		}
		got := readReportFile(t, out)
		if got.Mode != "reconcile" || got.Seed != 5 || got.N != 10 || got.Rate != 100 || got.TrialsRequested != 3 || len(got.ScopeLimitations) == 0 {
			t.Errorf("report header = mode %q seed %d n %d rate %d trials %d limits %d", got.Mode, got.Seed, got.N, got.Rate, got.TrialsRequested, len(got.ScopeLimitations))
		}
	})

	t.Run("one failing trial fails the run, never a median", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "r.json")
		cfg := base(out)
		cfg.runTrial = func(_ context.Context, _ reconcileConfig, i int, _ []string) (reconcileTrial, error) {
			return stubTrial(i != 1), nil
		}
		rep, err := runReconcile(context.Background(), cfg)
		if err != nil {
			t.Fatalf("runReconcile: %v", err)
		}
		if !rep.Complete || rep.Pass || rep.TrialsPassed != 2 {
			t.Errorf("complete %v pass %v passed %d, want true false 2", rep.Complete, rep.Pass, rep.TrialsPassed)
		}
		if got := readReportFile(t, out); got.Pass || !got.Complete {
			t.Errorf("written report pass %v complete %v, want false true", got.Pass, got.Complete)
		}
	})

	t.Run("error mid-trials leaves a partial with the finished trials", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "r.json")
		cfg := base(out)
		boom := errors.New("boom")
		cfg.runTrial = func(_ context.Context, _ reconcileConfig, i int, _ []string) (reconcileTrial, error) {
			if i == 2 {
				return reconcileTrial{}, boom
			}
			return stubTrial(true), nil
		}
		rep, err := runReconcile(context.Background(), cfg)
		if !errors.Is(err, boom) {
			t.Fatalf("err = %v, want it to wrap boom", err)
		}
		if rep.Complete || rep.Pass {
			t.Errorf("complete %v pass %v after an error, want false false", rep.Complete, rep.Pass)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Errorf("final report written after an error: %v", err)
		}
		got := readReportFile(t, partialPath(out))
		if got.Complete || len(got.Trials) != 2 || got.FailedAt == nil || got.FailedAt.RepeatIndex != 2 || !strings.Contains(got.Error, "boom") {
			t.Errorf("partial complete %v trials %d failed_at %+v error %q, want false 2 index 2 boom",
				got.Complete, len(got.Trials), got.FailedAt, got.Error)
		}
		if _, err := loadReport(partialPath(out)); err == nil {
			t.Error("loadReport accepted a partial")
		}
	})

	t.Run("canceled context stops before the next trial", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "r.json")
		cfg := base(out)
		ctx, cancel := context.WithCancel(context.Background())
		cfg.runTrial = func(context.Context, reconcileConfig, int, []string) (reconcileTrial, error) {
			cancel()
			return stubTrial(true), nil
		}
		if _, err := runReconcile(ctx, cfg); !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if got := readReportFile(t, partialPath(out)); len(got.Trials) != 1 || got.Complete {
			t.Errorf("partial trials %d complete %v, want 1 false", len(got.Trials), got.Complete)
		}
	})
}

func TestRunReconcileArgs(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no agent pid", []string{"reconcile"}, "--agent-pid is required"},
		{"zero n", []string{"reconcile", "--agent-pid", "1", "--n", "0"}, "--n"},
		{"zero rate", []string{"reconcile", "--agent-pid", "1", "--rate", "0"}, "--rate"},
		{"zero trials", []string{"reconcile", "--agent-pid", "1", "--trials", "0"}, "--trials"},
		{"bad fraction", []string{"reconcile", "--agent-pid", "1", "--refused-fraction", "2"}, "--refused-fraction"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := run(context.Background(), tc.args)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want one containing %q", err, tc.want)
			}
		})
	}
}

func TestTrackedDialerTally(t *testing.T) {
	ok, _ := countingListener(t)
	refused := closedAddr(t)
	d := newTrackedDialer([]string{ok, refused, ok, ok, refused})
	d.Run(context.Background(), 5000)
	if !d.Wait(5 * time.Second) {
		t.Fatal("dials did not finish")
	}
	tally := d.Tally()
	if want := (destDial{Dialed: 3, Succeeded: 3}); tally[ok] != want {
		t.Errorf("success destination = %+v, want %+v", tally[ok], want)
	}
	if want := (destDial{Dialed: 2, Errored: 2}); tally[refused] != want {
		t.Errorf("refused destination = %+v, want %+v", tally[refused], want)
	}
	if d.PreconnectErrors() != 0 {
		t.Errorf("preconnect errors = %d, want 0 (refusals happen at connect)", d.PreconnectErrors())
	}
	if newCyclicDialer(nil).Tally() != nil {
		t.Error("an untracked dialer returned a tally")
	}
}
