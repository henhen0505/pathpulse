package main

import (
	"math"
	"slices"
	"strings"
	"testing"
)

type poll struct{ gen, window, sum uint64 }

func foldAll(prime poll, polls []poll) foldState {
	st := foldTopSample(foldState{}, prime.gen, prime.window, prime.sum)
	for _, p := range polls {
		st = foldTopSample(st, p.gen, p.window, p.sum)
	}
	return st
}

func TestFoldTopSample(t *testing.T) {
	tests := []struct {
		name          string
		prime         poll
		polls         []poll
		wantSum       uint64
		wantGen       uint64
		wantRotations int64
	}{
		{
			name:    "no rotation",
			prime:   poll{100, 1, 10},
			polls:   []poll{{110, 1, 20}, {125, 1, 35}},
			wantSum: 25, wantGen: 25,
		},
		{
			name:    "prime window baseline excluded",
			prime:   poll{100, 1, 500},
			polls:   []poll{{110, 1, 510}},
			wantSum: 10, wantGen: 10,
		},
		{
			name:  "one rotation drops the straddling interval",
			prime: poll{100, 1, 10},
			polls: []poll{
				{110, 1, 20},  // clean: 10, 10
				{120, 2, 3},   // straddles: dropped
				{130, 2, 13}}, // clean: 10, 10
			wantSum: 20, wantGen: 20, wantRotations: 1,
		},
		{
			name:  "several rotations",
			prime: poll{0, 1, 0},
			polls: []poll{
				{10, 1, 10},
				{20, 2, 2},
				{30, 2, 12},
				{40, 3, 1},
				{50, 4, 1},
				{60, 4, 11}},
			wantSum: 30, wantGen: 30, wantRotations: 3,
		},
		{
			name:  "two rotations inside one interval count as one change",
			prime: poll{0, 1, 0},
			polls: []poll{
				{10, 1, 10},
				{20, 3, 4},
				{30, 3, 14}},
			wantSum: 20, wantGen: 20, wantRotations: 1,
		},
		{
			name:    "prime only",
			prime:   poll{5, 1, 5},
			wantSum: 0, wantGen: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := foldAll(tt.prime, tt.polls)
			if st.SumClean != tt.wantSum || st.GenClean != tt.wantGen || st.Rotations != tt.wantRotations {
				t.Errorf("got sum %d gen %d rotations %d, want %d %d %d",
					st.SumClean, st.GenClean, st.Rotations, tt.wantSum, tt.wantGen, tt.wantRotations)
			}
			if st.Regressions != 0 {
				t.Errorf("Regressions = %d, want 0", st.Regressions)
			}
		})
	}
}

func TestFoldTopSampleRegression(t *testing.T) {
	st := foldAll(poll{0, 1, 10}, []poll{{10, 1, 5}, {20, 1, 15}})
	if st.Regressions != 1 {
		t.Errorf("Regressions = %d, want 1", st.Regressions)
	}
	if st.SumClean != 10 || st.GenClean != 10 {
		t.Errorf("sum %d gen %d, want 10 10 (the regressed interval is skipped)", st.SumClean, st.GenClean)
	}
}

func TestFoldForeignComm(t *testing.T) {
	// Own and foreign edges are folded separately from the same polls.
	own := foldAll(poll{0, 1, 0}, []poll{{10, 1, 10}, {20, 1, 20}})
	foreign := foldAll(poll{0, 1, 0}, []poll{{10, 1, 0}, {20, 1, 2}})
	if own.SumClean != 20 || foreign.SumClean != 2 {
		t.Errorf("own %d foreign %d, want 20 and 2", own.SumClean, foreign.SumClean)
	}
}

func TestLossStatus(t *testing.T) {
	base := lossStatusInputs{Coverage: 1, Tolerance: 3, HasTolerance: true}
	with := func(f func(*lossStatusInputs)) lossStatusInputs {
		in := base
		f(&in)
		return in
	}
	tests := []struct {
		name string
		in   lossStatusInputs
		want string
	}{
		{"foreign traffic", with(func(i *lossStatusInputs) { i.Foreign = 1 }), lossContaminated},
		{"foreign traffic beats missing tolerance", lossStatusInputs{Foreign: 1, Coverage: 1}, lossContaminated},
		{"missing below -tolerance", with(func(i *lossStatusInputs) { i.Missing = -4; i.LowerBound = -4 }), lossContaminated},
		{"missing at -tolerance is not contaminated", with(func(i *lossStatusInputs) { i.Missing = -3; i.LowerBound = -3 }), lossNone},
		{"no tolerance", lossStatusInputs{Coverage: 1, Missing: 500, LowerBound: 500}, lossNotEvaluated},
		{"no tolerance, negative missing", lossStatusInputs{Coverage: 1, Missing: -500}, lossNotEvaluated},
		{"coverage below floor", with(func(i *lossStatusInputs) { i.Coverage = 0.8999 }), lossUndetermined},
		{"coverage at floor", with(func(i *lossStatusInputs) { i.Coverage = 0.90 }), lossNone},
		{"backlog above tolerance", with(func(i *lossStatusInputs) { i.Backlog = 4 }), lossUndetermined},
		{"backlog at tolerance", with(func(i *lossStatusInputs) { i.Backlog = 3 }), lossNone},
		{"negative backlog beyond tolerance", with(func(i *lossStatusInputs) { i.Backlog = -2000; i.Missing = 2; i.LowerBound = 2 }), lossUndetermined},
		{"negative backlog at tolerance", with(func(i *lossStatusInputs) { i.Backlog = -3 }), lossNone},
		{"interval straddles tolerance", with(func(i *lossStatusInputs) { i.Missing = 10; i.LowerBound = 3 }), lossUndetermined},
		{"interval straddles, lower bound well below", with(func(i *lossStatusInputs) { i.Missing = 4; i.LowerBound = 0 }), lossUndetermined},
		{"missing at tolerance", with(func(i *lossStatusInputs) { i.Missing = 3; i.LowerBound = 0 }), lossNone},
		{"lower bound just above tolerance", with(func(i *lossStatusInputs) { i.Missing = 9; i.LowerBound = 4 }), lossPresent},
		{"lower bound at tolerance with missing above", with(func(i *lossStatusInputs) { i.Missing = 9; i.LowerBound = 3 }), lossUndetermined},
		{"explained negative reverses the interval", with(func(i *lossStatusInputs) { i.Missing = 2; i.LowerBound = 8 }), lossUndetermined},
		{"all zero", base, lossNone},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := lossStatus(tt.in); got != tt.want {
				t.Errorf("lossStatus(%+v) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func cleanClaim() claimInputs {
	return claimInputs{
		LossStatus: lossNone, DrainStable: true, GeneratorDrained: true,
		Coverage: 0.95, Recursion: recursionResult{Available: true},
	}
}

func TestClaimBlockers(t *testing.T) {
	if b := claimBlockers(cleanClaim()); len(b) != 0 {
		t.Fatalf("clean inputs have blockers %v", b)
	}
	tests := []struct {
		name string
		flip func(*claimInputs)
		want string
	}{
		{"pipeline residual", func(c *claimInputs) { c.PipelineResidual = -1 }, "pipeline_residual_nonzero"},
		{"decode errors", func(c *claimInputs) { c.DecodeErrorsDelta = 1 }, "decode_errors"},
		{"ring read errors", func(c *claimInputs) { c.RingReadErrorsDelta = 1 }, "ring_read_errors"},
		{"both error counters", func(c *claimInputs) { c.DecodeErrorsDelta, c.RingReadErrorsDelta = 2, 3 }, "decode_errors,ring_read_errors"},
		{"hook gap", func(c *claimInputs) { c.HookGap = 1 }, "hook_gap_positive,hook_gap_with_observer"},
		{"hook gap hidden by observer connects", func(c *claimInputs) { c.HookGap = -2; c.ObserverConnects = 5 }, "hook_gap_with_observer"},
		{"observer connects cover the negative gap", func(c *claimInputs) { c.HookGap = -5; c.ObserverConnects = 5 }, ""},
		{"loss present", func(c *claimInputs) { c.LossStatus = lossPresent }, "loss_status_present"},
		{"loss not evaluated", func(c *claimInputs) { c.LossStatus = lossNotEvaluated }, "loss_status_not_evaluated"},
		{"insert fail", func(c *claimInputs) { c.MetadataInsertFailDelta = 1 }, "metadata_insert_fail_nonzero"},
		{"drain unstable", func(c *claimInputs) { c.DrainStable = false }, "drain_unstable"},
		{"generator not drained", func(c *claimInputs) { c.GeneratorDrained = false }, "generator_not_drained"},
		{"preconnect errors", func(c *claimInputs) { c.GeneratorPreconnectErrors = 1 }, "generator_preconnect_errors"},
		{"coverage", func(c *claimInputs) { c.Coverage = 0.89 }, "coverage_below_floor"},
		{"coverage NaN", func(c *claimInputs) { c.Coverage = math.NaN() }, "coverage_below_floor"},
		{"rotation mismatch", func(c *claimInputs) { c.RotationMismatch = true }, "rotation_mismatch"},
		{"recursion unavailable", func(c *claimInputs) { c.Recursion.Available = false }, "recursion_unavailable"},
		{"recursion connect entry", func(c *claimInputs) { c.Recursion.MissesConnectEntry = 1 }, "recursion_misses_nonzero"},
		{"recursion connect exit", func(c *claimInputs) { c.Recursion.MissesConnectExit = 1 }, "recursion_misses_nonzero"},
		// Reported with the skipped-work bound at the fixed rate, or under the
		// loss tolerance.
		{"recursion state change", func(c *claimInputs) { c.Recursion.MissesStateChange = 1 }, ""},
		{"recursion state change b", func(c *claimInputs) { c.Recursion.MissesStateChangeB = 1 }, ""},
		{"recursion retransmit", func(c *claimInputs) { c.Recursion.MissesRetransmit = 1 }, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := cleanClaim()
			tt.flip(&in)
			if b := claimBlockers(in); !slices.Equal(b, wantList(tt.want)) {
				t.Errorf("blockers = %v, want %q", b, tt.want)
			}
		})
	}
}

func TestComputeClean(t *testing.T) {
	pre := map[string]uint64{
		"bpf_started_reserve_failed": 0, "bpf_connect_started_emitted": 100,
		"go_queue_overflow": 0, "go_edge_cardinality_overflow": 0, "go_aggregator_windows_completed": 5,
	}
	post := map[string]uint64{
		"bpf_started_reserve_failed": 5, "bpf_connect_started_emitted": 1097,
		"go_queue_overflow": 4, "go_edge_cardinality_overflow": 1, "go_aggregator_windows_completed": 6,
	}
	own := foldState{SumClean: 900, GenClean: 950, Rotations: 1}
	got, err := computeClean(own, foldState{SumClean: 2}, 1000, pre, post)
	if err != nil {
		t.Fatal(err)
	}
	want := cleanResult{
		GeneratorNClean: 950, ObservedAttemptsClean: 900, ForeignAttemptsClean: 2,
		WindowRotations: 1, WindowsCompletedDelta: 1, Coverage: 0.95,
		MissingAttemptsClean: 50, ConnectPathRingFailures: 5, DeltaGoQueueOverflow: 4, DeltaGoEdgeCardOverflow: 1,
		ExplainedClean: 10, UnexplainedCleanLowerBound: 40,
	}
	if got != want {
		t.Errorf("got %+v\nwant %+v", got, want)
	}

	// Rotation check is within one either way.
	for _, tt := range []struct {
		rotations int64
		mismatch  bool
	}{{0, false}, {1, false}, {2, false}, {3, true}} {
		own.Rotations = tt.rotations
		r, err := computeClean(own, foldState{}, 1000, pre, post)
		if err != nil {
			t.Fatal(err)
		}
		if r.RotationMismatch != tt.mismatch {
			t.Errorf("rotations %d vs delta 1: mismatch = %v, want %v", tt.rotations, r.RotationMismatch, tt.mismatch)
		}
	}
	own.Rotations = 6
	if r, _ := computeClean(own, foldState{}, 1000, pre, post); !r.RotationMismatch {
		t.Error("6 rotations vs delta 1 not flagged")
	}

	// Negative missing is kept signed.
	over := foldState{SumClean: 12, GenClean: 10}
	if r, _ := computeClean(over, foldState{}, 10, pre, post); r.MissingAttemptsClean != -2 {
		t.Errorf("MissingAttemptsClean = %d, want -2", r.MissingAttemptsClean)
	}

	for name, f := range map[string]func() error{
		"regression": func() error { _, e := computeClean(foldState{Regressions: 1}, foldState{}, 10, pre, post); return e },
		"zero n":     func() error { _, e := computeClean(foldState{}, foldState{}, 0, pre, post); return e },
		"clean > n":  func() error { _, e := computeClean(foldState{GenClean: 11}, foldState{}, 10, pre, post); return e },
		"missing key": func() error {
			_, e := computeClean(foldState{}, foldState{}, 10, pre, map[string]uint64{})
			return e
		},
	} {
		if f() == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestComputeRecursion(t *testing.T) {
	keys := []string{
		"bpf_recursion_misses_connect_entry", "bpf_recursion_misses_connect_exit",
		"bpf_recursion_misses_state_change", "bpf_recursion_misses_state_change_b",
		"bpf_recursion_misses_retransmit", "go_recursion_read_errors",
	}
	mk := func(v uint64) map[string]uint64 {
		m := map[string]uint64{}
		for _, k := range keys {
			m[k] = v
		}
		return m
	}
	post := mk(10)
	post["bpf_recursion_misses_state_change"] = 13
	r := computeRecursion(mk(10), post)
	if !r.Available || r.MissesStateChange != 3 || r.MissesConnectEntry != 0 {
		t.Errorf("got %+v", r)
	}

	// The second close handler is summed too, and its absence makes the counters
	// unavailable rather than zero.
	postB := mk(10)
	postB["bpf_recursion_misses_state_change_b"] = 12
	rb := computeRecursion(mk(10), postB)
	if !rb.Available || rb.MissesStateChangeB != 2 || rb.MissesStateChange != 0 || !rb.anyMiss() {
		t.Errorf("state_change_b: got %+v", rb)
	}
	if computeRecursion(mk(10), mk(10)).anyMiss() {
		t.Error("no misses reported as a miss")
	}
	noB := mk(10)
	delete(noB, "bpf_recursion_misses_state_change_b")
	if computeRecursion(mk(10), noB).Available {
		t.Error("missing state_change_b still available")
	}

	withErr := mk(10)
	withErr["go_recursion_read_errors"] = 11
	if computeRecursion(mk(10), withErr).Available {
		t.Error("read errors still available")
	}
	missing := mk(10)
	delete(missing, "bpf_recursion_misses_retransmit")
	if computeRecursion(mk(10), missing).Available {
		t.Error("missing key still available")
	}
	if computeRecursion(mk(10), nil).Available {
		t.Error("nil post still available")
	}
}

func TestComputeThroughput(t *testing.T) {
	tests := []struct {
		name         string
		n, errs      uint64
		secs         float64
		target       int
		wantAttempts float64
		wantSucc     float64
		onTarget     bool
		wantErr      bool
	}{
		{"on target", 1000, 0, 10, 100, 100, 100, true, false},
		{"within 2 percent", 1020, 20, 10, 100, 102, 100, true, false},
		{"just outside 2 percent", 1021, 0, 10, 100, 102.1, 102.1, false, false},
		{"below", 900, 100, 10, 100, 90, 80, false, false},
		{"on target attempts but errors", 1000, 300, 10, 100, 100, 70, false, false},
		{"zero seconds", 10, 0, 0, 100, 0, 0, false, true},
		{"nan seconds", 10, 0, math.NaN(), 100, 0, 0, false, true},
		{"errors exceed attempts", 10, 11, 1, 100, 0, 0, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := computeThroughput(tt.n, tt.errs, tt.secs, tt.target)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if math.Abs(got.AchievedAttemptsPerSec-tt.wantAttempts) > 1e-9 || math.Abs(got.AchievedSuccessfulPerSec-tt.wantSucc) > 1e-9 || got.OnTarget != tt.onTarget {
				t.Errorf("got %+v", got)
			}
			if got.SteadyMeasuredSeconds != tt.secs {
				t.Errorf("SteadyMeasuredSeconds = %v, want %v", got.SteadyMeasuredSeconds, tt.secs)
			}
		})
	}
}

func TestAggregatePoint(t *testing.T) {
	good := runResult{throughput: throughput{AchievedAttemptsPerSec: 100, AchievedSuccessfulPerSec: 90, OnTarget: true}, NoUnexplainedLossSupported: true}
	bad := good
	bad.NoUnexplainedLossSupported = false
	bad.NoUnexplainedLossBlockers = []string{"hook_gap_positive"}
	off := good
	off.OnTarget = false
	off.AchievedAttemptsPerSec = 300
	off.AchievedSuccessfulPerSec = 270

	tests := []struct {
		name         string
		runs         []runResult
		wantFlag     bool
		wantOnTarget bool
		wantMedian   float64
	}{
		{"all good", []runResult{good, good, good}, true, true, 100},
		{"one failing repeat fails the point", []runResult{good, bad, good}, false, true, 100},
		{"one off-target repeat", []runResult{good, good, off}, true, false, 100},
		{"median not mean", []runResult{good, off, off}, true, false, 300},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := ratePointResult{Runs: tt.runs}
			aggregatePoint(&p)
			if p.NoUnexplainedLossSupported != tt.wantFlag || p.OnTarget != tt.wantOnTarget || p.AchievedAttemptsPerSecRunMedian != tt.wantMedian {
				t.Errorf("got flag %v onTarget %v median %v", p.NoUnexplainedLossSupported, p.OnTarget, p.AchievedAttemptsPerSecRunMedian)
			}
			if !tt.wantFlag && len(p.NoUnexplainedLossBlockers) == 0 {
				t.Error("failed point lists no blockers")
			}
		})
	}
}

func wantList(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, ",")
}
