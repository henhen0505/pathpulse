//go:build linux

package main

import (
	"context"

	"pathpulse/internal/agent"
	"pathpulse/internal/bpf"
)

// queryCensusLive asks the daemon on socketPath for a census over its Unix
// socket (agent.QueryCensus) and converts it.
func queryCensusLive(ctx context.Context, socketPath string) (censusRecord, error) {
	r, err := agent.QueryCensus(ctx, socketPath)
	if err != nil {
		return censusRecord{}, err
	}
	return censusFromBPF(r), nil
}

func censusFromBPF(r bpf.CensusResult) censusRecord {
	entries := func(in []bpf.CensusEntry) []censusEntry {
		if in == nil {
			return nil
		}
		out := make([]censusEntry, len(in))
		for i, e := range in {
			out[i] = censusEntry{Cookie: e.Cookie, Flags: e.Flags, AgeNS: e.AgeNS}
		}
		return out
	}
	return censusRecord{
		Status: r.Status, Reason: r.Reason, Attempts: r.Attempts,
		Counters: r.Counters, Total: r.Total, Unclaimed: r.Unclaimed, ByFlag: r.ByFlag,
		Old: entries(r.Old), OldTotal: r.OldTotal, OldTruncated: r.OldTruncated,
		Stuck: entries(r.Stuck), StatSumsError: r.StatSumsError,
	}
}
