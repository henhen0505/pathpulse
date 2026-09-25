package agent

import "pathpulse/internal/bpf"

// subscriberOp is the sole channel through which pipelineG's live-subscriber
// set is mutated (ADR 0005, "Subscriber registration is owned by pipelineG,
// not a shared slice with a mutex"). add distinguishes registration from
// deregistration; ch is only populated for a registration.
type subscriberOp struct {
	id  uint64
	add bool
	ch  chan bpf.Event
}
