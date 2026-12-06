package main

import (
	"fmt"
	"math"
)

// Package vars so tests can vary them.
var (
	// coverageFloor is the smallest generator_n_clean / generator_n at which
	// a loss verdict is attempted.
	coverageFloor = 0.90
	// onTargetTolerance is how far achieved attempts/s may sit from the
	// target rate and still count as on target.
	onTargetTolerance = 0.02
)

// Loss statuses.
const (
	lossContaminated = "contaminated"
	lossNotEvaluated = "not_evaluated"
	lossUndetermined = "undetermined"
	lossPresent      = "present"
	lossNone         = "none_within_tolerance"
)

// cleanResult is the clean-interval accounting for one steady phase.
type cleanResult struct {
	GeneratorNClean       uint64  `json:"generator_n_clean"`
	ObservedAttemptsClean uint64  `json:"observed_attempts_clean"`
	ForeignAttemptsClean  uint64  `json:"foreign_attempts_clean"`
	WindowRotations       int64   `json:"window_rotations"`
	WindowsCompletedDelta int64   `json:"windows_completed_delta"`
	RotationMismatch      bool    `json:"rotation_mismatch"`
	Coverage              float64 `json:"coverage"`

	// MissingAttemptsClean is generator_n_clean - observed_attempts_clean,
	// signed and not clamped.
	MissingAttemptsClean int64 `json:"missing_attempts_clean"`
	// ConnectPathRingFailures is fentryRuns - delta(connect_started_emitted),
	// which is delta(started_reserve_failed), over the steady phase.
	ConnectPathRingFailures int64 `json:"connect_path_ring_failures_steady"`
	DeltaGoQueueOverflow    int64 `json:"delta_go_queue_overflow_steady"`
	DeltaGoEdgeCardOverflow int64 `json:"delta_go_edge_cardinality_overflow_steady"`
	// ExplainedClean is host-wide, so it can only be overcounted, which leans
	// favorable.
	ExplainedClean int64 `json:"explained_clean"`
	// UnexplainedCleanLowerBound is missing_attempts_clean - explained_clean,
	// signed.
	UnexplainedCleanLowerBound int64 `json:"unexplained_clean_lower_bound"`

	LossStatus string `json:"loss_status"`
}

// lossStatusInputs are the values the loss-status decision reads.
type lossStatusInputs struct {
	Foreign      uint64
	Missing      int64
	LowerBound   int64
	Coverage     float64
	Backlog      int64
	Tolerance    int64
	HasTolerance bool
}

// lossStatus applies the decision order: contaminated, not_evaluated,
// undetermined, present, none_within_tolerance.
func lossStatus(in lossStatusInputs) string {
	if in.Foreign > 0 || (in.HasTolerance && in.Missing < -in.Tolerance) {
		return lossContaminated
	}
	if !in.HasTolerance {
		return lossNotEvaluated
	}
	lo, hi := min(in.LowerBound, in.Missing), max(in.LowerBound, in.Missing)
	// Backlog is counted in events, not attempts, which is conservative: one
	// attempt can emit several events. A backlog that drained during the steady
	// phase (negative) understates missing_attempts_clean as much as a growing
	// one overstates it, so its magnitude is compared.
	if in.Coverage < coverageFloor || in.Backlog > in.Tolerance || -in.Backlog > in.Tolerance || (lo <= in.Tolerance && hi > in.Tolerance) {
		return lossUndetermined
	}
	if in.LowerBound > in.Tolerance {
		return lossPresent
	}
	return lossNone
}

// computeClean derives the clean-interval figures. own and foreign are the
// sampler's folds; generatorN is the steady-phase attempt count. The deltas
// come from the inner (steady) bracket. The loss status is left for the
// caller, which also knows the backlog change.
func computeClean(own, foreign foldState, generatorN uint64, innerPre, innerPost map[string]uint64) (cleanResult, error) {
	if own.Regressions > 0 || foreign.Regressions > 0 {
		return cleanResult{}, fmt.Errorf("top sample went backwards within one window (%d own, %d foreign intervals)", own.Regressions, foreign.Regressions)
	}
	if generatorN == 0 || generatorN > uint64(1<<62) || own.GenClean > generatorN {
		return cleanResult{}, fmt.Errorf("generator counts out of range: steady %d, clean %d", generatorN, own.GenClean)
	}
	d, err := deltas(innerPre, innerPost,
		"go_queue_overflow", "go_edge_cardinality_overflow", "go_aggregator_windows_completed")
	if err != nil {
		return cleanResult{}, fmt.Errorf("inner bracket: %w", err)
	}
	runs, err := metricsStatDeltas(innerPre, innerPost, statStartedEmitted, statStartedReserveFail)
	if err != nil {
		return cleanResult{}, fmt.Errorf("inner bracket: %w", err)
	}
	fentry, err := fentryRuns(runs)
	if err != nil {
		return cleanResult{}, fmt.Errorf("inner bracket: %w", err)
	}
	res := cleanResult{
		GeneratorNClean:         own.GenClean,
		ObservedAttemptsClean:   own.SumClean,
		ForeignAttemptsClean:    foreign.SumClean,
		WindowRotations:         own.Rotations,
		WindowsCompletedDelta:   d[2],
		Coverage:                float64(own.GenClean) / float64(generatorN),
		MissingAttemptsClean:    int64(own.GenClean) - int64(own.SumClean),
		ConnectPathRingFailures: fentry - runs[statStartedEmitted],
		DeltaGoQueueOverflow:    d[0],
		DeltaGoEdgeCardOverflow: d[1],
	}
	diff := res.WindowRotations - res.WindowsCompletedDelta
	res.RotationMismatch = diff > 1 || diff < -1
	res.ExplainedClean = res.ConnectPathRingFailures + res.DeltaGoQueueOverflow + res.DeltaGoEdgeCardOverflow
	res.UnexplainedCleanLowerBound = res.MissingAttemptsClean - res.ExplainedClean
	return res, nil
}

// recursionResult holds the BPF recursion-guard miss counts over the outer
// bracket. state_change and state_change_b are the two identical close
// handlers; a close is lost only if both skip, but each miss is reported. They are only meaningful when Available.
type recursionResult struct {
	Available          bool  `json:"recursion_available"`
	MissesConnectEntry int64 `json:"recursion_misses_connect_entry"`
	MissesConnectExit  int64 `json:"recursion_misses_connect_exit"`
	MissesStateChange  int64 `json:"recursion_misses_state_change"`
	MissesStateChangeB int64 `json:"recursion_misses_state_change_b"`
	MissesRetransmit   int64 `json:"recursion_misses_retransmit"`
}

// anyMiss reports whether any program recorded a recursion-guard miss.
func (r recursionResult) anyMiss() bool {
	return r.MissesConnectEntry != 0 || r.MissesConnectExit != 0 || r.MissesStateChange != 0 ||
		r.MissesStateChangeB != 0 || r.MissesRetransmit != 0
}

// computeRecursion reads the five miss counters. A missing key, a counter
// that went down, or any go_recursion_read_errors makes it unavailable.
func computeRecursion(outerPre, outerPost map[string]uint64) recursionResult {
	d, err := deltas(outerPre, outerPost,
		"bpf_recursion_misses_connect_entry", "bpf_recursion_misses_connect_exit",
		"bpf_recursion_misses_state_change", "bpf_recursion_misses_state_change_b", "bpf_recursion_misses_retransmit",
		"go_recursion_read_errors")
	if err != nil || d[5] > 0 {
		return recursionResult{}
	}
	return recursionResult{Available: true, MissesConnectEntry: d[0], MissesConnectExit: d[1], MissesStateChange: d[2], MissesStateChangeB: d[3], MissesRetransmit: d[4]}
}

// claimInputs are the values the no-unexplained-loss flag reads.
type claimInputs struct {
	PipelineResidual          int64
	DecodeErrorsDelta         int64
	RingReadErrorsDelta       int64
	HookGap                   int64
	ObserverConnects          int64
	LossStatus                string
	MetadataInsertFailDelta   int64
	DrainStable               bool
	GeneratorDrained          bool
	GeneratorPreconnectErrors uint64
	Coverage                  float64
	RotationMismatch          bool
	Recursion                 recursionResult
	// Agent is the rule mapper's result for the run, as a loss run (the fixed-rate
	// claim input): its findings that the conditions above do not already name
	// are blockers too. Nil leaves the flag to the conditions above.
	Agent *agentGateResult
}

// claimCoveredItems are the mapper items the older conditions of
// claimBlockers already name, so they are not listed twice.
var claimCoveredItems = map[string]bool{
	"pipeline_residual": true, "decode_errors": true, "ring_read_errors": true, "hook_gap": true,
	"metadata_insert_fail": true, statInsertFailE2big: true, statInsertFailLock: true, statInsertFailOther: true,
	"recursion_misses_connect_entry": true, "recursion_misses_connect_exit": true,
}

// claimBlockers names every failed condition of the no-unexplained-loss
// flag; the flag is true exactly when the list is empty.
func claimBlockers(in claimInputs) []string {
	blockers := []string{}
	add := func(failed bool, name string) {
		if failed {
			blockers = append(blockers, name)
		}
	}
	r := in.Recursion
	add(in.PipelineResidual != 0, "pipeline_residual_nonzero")
	add(in.DecodeErrorsDelta > 0, "decode_errors")
	add(in.RingReadErrorsDelta > 0, "ring_read_errors")
	add(in.HookGap > 0, "hook_gap_positive")
	add(in.HookGap+in.ObserverConnects > 0, "hook_gap_with_observer")
	add(in.LossStatus != lossNone, "loss_status_"+in.LossStatus)
	add(in.MetadataInsertFailDelta != 0, "metadata_insert_fail_nonzero")
	add(!in.DrainStable, "drain_unstable")
	add(!in.GeneratorDrained, "generator_not_drained")
	add(in.GeneratorPreconnectErrors != 0, "generator_preconnect_errors")
	add(math.IsNaN(in.Coverage) || in.Coverage < coverageFloor, "coverage_below_floor")
	add(in.RotationMismatch, "rotation_mismatch")
	add(!r.Available, "recursion_unavailable")
	// Only connect_entry and connect_exit misses block here: a state_change miss
	// is reported and priced in the skipped-work bound, and a retransmit miss
	// counts as lost events in the loss fraction, which the loss tolerance judges.
	add(r.Available && (r.MissesConnectEntry != 0 || r.MissesConnectExit != 0), "recursion_misses_nonzero")
	if in.Agent != nil {
		for _, f := range in.Agent.Findings {
			if !claimCoveredItems[f.Item] {
				blockers = append(blockers, f.Code+":"+f.Item)
			}
		}
	}
	return blockers
}

// throughput holds the achieved-load labels for one steady phase.
type throughput struct {
	SteadyMeasuredSeconds    float64 `json:"steady_measured_seconds"`
	AchievedAttemptsPerSec   float64 `json:"achieved_attempts_per_sec"`
	AchievedSuccessfulPerSec float64 `json:"achieved_successful_per_sec"`
	OnTarget                 bool    `json:"on_target"`
	TopPollIntervalMS        float64 `json:"top_poll_interval_ms"`
}

// computeThroughput derives the achieved rates from the measured steady
// seconds (G_start to G_end clock reads).
func computeThroughput(generatorN, dialErrors uint64, seconds float64, target int) (throughput, error) {
	if !(seconds > 0) || math.IsInf(seconds, 0) {
		return throughput{}, fmt.Errorf("measured steady seconds %v is not positive", seconds)
	}
	if dialErrors > generatorN {
		return throughput{}, fmt.Errorf("dial errors %d exceed attempts %d", dialErrors, generatorN)
	}
	t := throughput{
		SteadyMeasuredSeconds:    seconds,
		AchievedAttemptsPerSec:   float64(generatorN) / seconds,
		AchievedSuccessfulPerSec: float64(generatorN-dialErrors) / seconds,
		TopPollIntervalMS:        float64(topSamplerPollInterval.Milliseconds()),
	}
	t.OnTarget = target > 0 && math.Abs(t.AchievedSuccessfulPerSec-float64(target)) <= onTargetTolerance*float64(target)
	return t, nil
}
