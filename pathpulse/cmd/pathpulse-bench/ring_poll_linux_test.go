package main

import (
	"testing"

	"pathpulse/internal/agent"
)

// shippedRingPollMS is what overhead-report requires of every on arm; it must
// be the daemon's real default.
func TestShippedRingPollMatchesAgentDefault(t *testing.T) {
	if got := agent.DefaultRingPollInterval.Milliseconds(); got != shippedRingPollMS {
		t.Errorf("agent.DefaultRingPollInterval = %d ms, shippedRingPollMS = %d", got, shippedRingPollMS)
	}
}
