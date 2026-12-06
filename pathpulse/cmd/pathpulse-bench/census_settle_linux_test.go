//go:build linux

package main

import (
	"testing"
	"time"

	"pathpulse/internal/bpf"
)

// The settle is the agent's CensusOldAge plus 1 s: an entry younger than
// CensusOldAge is not listed, so the closing census must wait that long.
func TestCensusSettleCoversTheAgentOldAge(t *testing.T) {
	if want := bpf.CensusOldAge + time.Second; censusSettle != want {
		t.Fatalf("censusSettle = %v, want bpf.CensusOldAge + 1s = %v", censusSettle, want)
	}
}
