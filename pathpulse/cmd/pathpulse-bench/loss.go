package main

import (
	"context"
	"fmt"
	"time"
)

// Package vars so tests can shorten the run sequence's waits.
var (
	// idleDuration is how long runRatePoint watches the daemon with no
	// generator running, to measure background connect traffic.
	idleDuration = 5 * time.Second
	// drainInterval is the gap between go_events_processed reads; a counter
	// unchanged across one interval means the pipeline has drained.
	drainInterval = 500 * time.Millisecond
	// drainLimit bounds the wait for the drain.
	drainLimit = 10 * time.Second
	// observerDuration is how long runRatePoint polls /api/v1/top with no
	// generator running, to measure the agent CPU the observer itself costs.
	// Zero skips the window.
	observerDuration = 5 * time.Second
)

// lossResult holds the per-run loss items, all derived from /metrics deltas.
// The outer bracket is M_outer_pre (taken before the generator starts) to
// M_outer_post (taken after the generator stopped and the pipeline drained);
// the inner bracket is the steady phase only.
type lossResult struct {
	// Item 1: (ring_reserve_failed + outcome_dropped + go_queue_overflow +
	// recursion_misses_retransmit) over (connect_started + outcome + retransmit
	// emitted + ring_reserve_failed + outcome_dropped +
	// recursion_misses_retransmit), outer bracket. A skipped retransmit run is an
	// event the agent never emitted, so it is in both.
	EventLossNumerator   int64   `json:"event_loss_numerator"`
	EventLossDenominator int64   `json:"event_loss_denominator"`
	EventLossFraction    float64 `json:"event_loss_fraction"`

	// Item 2: emitted - go_events_processed - go_queue_overflow -
	// go_decode_errors over the drained outer bracket. Expected 0 exactly;
	// reported signed. Decode errors are subtracted so they show up in their
	// own fields rather than as an unexplained residual.
	PipelineResidual int64 `json:"pipeline_residual"`

	// DecodeErrorsDelta and RingReadErrorsDelta are the outer-bracket deltas
	// of go_decode_errors and go_ring_read_errors. Any nonzero value blocks
	// the no-unexplained-loss claim.
	DecodeErrorsDelta   int64 `json:"decode_errors_delta"`
	RingReadErrorsDelta int64 `json:"ring_read_errors_delta"`

	// Item 3: generator attempts - pre-connect dial errors - fentryRuns,
	// outer bracket. Expected <= 0. The fentry-run count only shows that the
	// hook ran; it explains nothing.
	HookGap int64 `json:"hook_gap"`

	// MetadataInsertFailDelta is a first-class loss field, not an
	// explanation: a failed insert can leave a connection reported under a
	// stale identity or lose its outcome. Any nonzero value fails the claim.
	MetadataInsertOkDelta   int64 `json:"metadata_insert_ok_delta"`
	MetadataInsertFailDelta int64 `json:"metadata_insert_fail_delta"`

	// BacklogChangeEventsSteady is the change in (emitted - processed -
	// overflow) from M_inner_pre to M_inner_post: in-flight backlog growth
	// during the steady phase.
	BacklogChangeEventsSteady int64 `json:"backlog_change_events_steady"`
}

// emittedKeys are the cumulative event-emission counters.
var emittedKeys = [3]string{"bpf_connect_started_emitted", "bpf_outcome_emitted", "bpf_retransmit_emitted"}

// deltas returns counterDelta for each key, in order.
func deltas(pre, post map[string]uint64, keys ...string) ([]int64, error) {
	out := make([]int64, len(keys))
	for i, k := range keys {
		d, err := counterDelta(pre, post, k)
		if err != nil {
			return nil, err
		}
		out[i] = d
	}
	return out, nil
}

// computeLoss derives the loss items. generatorN and preconnectErrors are the
// generator's attempts and socket()-stage dial errors over the outer bracket.
// A zero event-loss denominator, a missing counter, or a counter that went
// down is an error.
func computeLoss(outerPre, outerPost, innerPre, innerPost map[string]uint64, generatorN, preconnectErrors uint64) (lossResult, error) {
	o, err := deltas(outerPre, outerPost,
		emittedKeys[0], emittedKeys[1], emittedKeys[2],
		"bpf_ring_reserve_failed", "bpf_outcome_dropped", "go_queue_overflow",
		"go_events_processed", "bpf_metadata_insert_ok", "bpf_metadata_insert_fail",
		"go_decode_errors", "go_ring_read_errors", "bpf_recursion_misses_retransmit")
	if err != nil {
		return lossResult{}, fmt.Errorf("outer bracket: %w", err)
	}
	started, outcome, retransmit := o[0], o[1], o[2]
	ringFail, outcomeDropped, queueOverflow := o[3], o[4], o[5]
	processed, insertOk, insertFail := o[6], o[7], o[8]
	decodeErrors, ringReadErrors := o[9], o[10]
	retransmitMisses := o[11]
	runs, err := metricsFentryRuns(outerPre, outerPost)
	if err != nil {
		return lossResult{}, fmt.Errorf("outer bracket: %w", err)
	}

	in, err := deltas(innerPre, innerPost,
		emittedKeys[0], emittedKeys[1], emittedKeys[2], "go_events_processed", "go_queue_overflow")
	if err != nil {
		return lossResult{}, fmt.Errorf("inner bracket: %w", err)
	}

	if generatorN > uint64(1<<62) || preconnectErrors > generatorN {
		return lossResult{}, fmt.Errorf("generator counts out of range: attempts %d, pre-connect errors %d", generatorN, preconnectErrors)
	}

	res := lossResult{
		EventLossNumerator:        ringFail + outcomeDropped + queueOverflow + retransmitMisses,
		EventLossDenominator:      started + outcome + retransmit + ringFail + outcomeDropped + retransmitMisses,
		PipelineResidual:          started + outcome + retransmit - processed - queueOverflow - decodeErrors,
		DecodeErrorsDelta:         decodeErrors,
		RingReadErrorsDelta:       ringReadErrors,
		HookGap:                   int64(generatorN) - int64(preconnectErrors) - runs,
		MetadataInsertOkDelta:     insertOk,
		MetadataInsertFailDelta:   insertFail,
		BacklogChangeEventsSteady: in[0] + in[1] + in[2] - in[3] - in[4],
	}
	if res.EventLossDenominator == 0 {
		return lossResult{}, fmt.Errorf("event-loss denominator is zero: the daemon emitted no events over the outer bracket")
	}
	res.EventLossFraction = float64(res.EventLossNumerator) / float64(res.EventLossDenominator)
	return res, nil
}

// idleConnectRate is the daemon's connect_started rate while no generator
// runs, in connects per second.
func idleConnectRate(idleStart, outerPre map[string]uint64, elapsed time.Duration) (float64, error) {
	d, err := counterDelta(idleStart, outerPre, emittedKeys[0])
	if err != nil {
		return 0, fmt.Errorf("idle window: %w", err)
	}
	if elapsed <= 0 {
		return 0, fmt.Errorf("idle window elapsed %v is not positive", elapsed)
	}
	return float64(d) / elapsed.Seconds(), nil
}

// drainKeys are the counters that must all hold still across one
// drainInterval for the pipeline to count as drained.
var drainKeys = []string{
	emittedKeys[0], emittedKeys[1], emittedKeys[2],
	"go_events_processed", "go_queue_overflow", "go_decode_errors", "go_ring_read_errors",
}

// ringPollIntervalMS returns the daemon's ring_poll_interval_ms gauge. A
// missing key is an error: an older daemon has no paced reader.
func ringPollIntervalMS(m map[string]uint64) (uint64, error) {
	v, ok := m["ring_poll_interval_ms"]
	if !ok {
		return 0, fmt.Errorf("gauge %q missing from /metrics; the daemon predates the paced reader", "ring_poll_interval_ms")
	}
	return v, nil
}

// ringPollRate returns the go_ring_polls delta per second over elapsed.
func ringPollRate(pre, post map[string]uint64, elapsed time.Duration) (float64, error) {
	d, err := counterDelta(pre, post, "go_ring_polls")
	if err != nil {
		return 0, fmt.Errorf("ring polls: %w", err)
	}
	if elapsed <= 0 {
		return 0, fmt.Errorf("ring poll window %v is not positive", elapsed)
	}
	return float64(d) / elapsed.Seconds(), nil
}

// waitDrain polls fetch until every drainKeys counter is unchanged across one
// drainInterval, or drainLimit passes. It returns whether they were stable.
// A missing key or a decrease is an error, and so is a daemon whose reader
// pause is more than half a drainInterval: one quiet interval would then not
// guarantee the reader had a poll in it.
func waitDrain(ctx context.Context, fetch func() (map[string]uint64, error)) (stable bool, err error) {
	prev, err := fetch()
	if err != nil {
		return false, fmt.Errorf("drain fetch: %w", err)
	}
	pollMS, err := ringPollIntervalMS(prev)
	if err != nil {
		return false, fmt.Errorf("drain: %w", err)
	}
	if 2*time.Duration(pollMS)*time.Millisecond > drainInterval {
		return false, fmt.Errorf("drain: 2 x ring_poll_interval_ms (%d ms) exceeds the %v drain interval", pollMS, drainInterval)
	}
	deadline := time.Now().Add(drainLimit)
	for {
		select {
		case <-time.After(drainInterval):
		case <-ctx.Done():
			return false, ctx.Err()
		}
		cur, err := fetch()
		if err != nil {
			return false, fmt.Errorf("drain fetch: %w", err)
		}
		d, err := deltas(prev, cur, drainKeys...)
		if err != nil {
			return false, fmt.Errorf("drain: %w", err)
		}
		moved := false
		for _, v := range d {
			if v != 0 {
				moved = true
			}
		}
		if !moved {
			return true, nil
		}
		if !time.Now().Before(deadline) {
			return false, nil
		}
		prev = cur
	}
}
