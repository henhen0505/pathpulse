package agent

import (
	"sync/atomic"

	"pathpulse/internal/classify"
)

// outcomeClasses are the kernel outcome names the engine counts, in a fixed
// order. internal_inconsistency is the kernel's own name for an outcome whose
// flag combination was impossible.
var outcomeClasses = [...]string{
	"established", "setup_error", "close_error", "unknown_canceled", "internal_inconsistency",
}

// oldStateBuckets are classify.OldStateBucket's values, in a fixed order.
var oldStateBuckets = [...]string{"none", "syn_sent", "inferred", "other"}

// outcomeCounters counts connection outcome events by class and by the class
// of their old_state, so an inferred establishment (old_state past
// ESTABLISHED) is visible apart from one seen at the handshake. Every counter
// exists from the start, so a zero is reported rather than absent.
type outcomeCounters struct {
	byClass [len(outcomeClasses)][len(oldStateBuckets)]atomic.Uint64
	// inconsistent counts events the hooks cannot have produced: an outcome
	// name outside outcomeClasses, the kernel's internal_inconsistency, or a
	// class/old_state pair classify.ConsistentOutcome rejects.
	inconsistent atomic.Uint64
}

func indexOf(names []string, s string) int {
	for i, n := range names {
		if n == s {
			return i
		}
	}
	return -1
}

// observe counts one connection outcome event.
func (o *outcomeCounters) observe(outcome string, oldState uint8) {
	if !classify.ConsistentOutcome(outcome, oldState) {
		o.inconsistent.Add(1)
	}
	c := indexOf(outcomeClasses[:], outcome)
	if c < 0 {
		return
	}
	b := indexOf(oldStateBuckets[:], classify.OldStateBucket(oldState))
	o.byClass[c][b].Add(1)
}

// snapshot returns every class-by-bucket counter keyed
// outcome_<class>_<bucket>.
func (o *outcomeCounters) snapshot() map[string]uint64 {
	out := make(map[string]uint64, len(outcomeClasses)*len(oldStateBuckets))
	for c, class := range outcomeClasses {
		for b, bucket := range oldStateBuckets {
			out["outcome_"+class+"_"+bucket] = o.byClass[c][b].Load()
		}
	}
	return out
}
