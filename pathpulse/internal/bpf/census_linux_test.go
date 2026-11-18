//go:build linux

package bpf

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// scriptedCensus is a scripted censusBackend. Each attempt consumes one script
// step; the last step repeats.
type scriptedCensus struct {
	steps     []censusStep
	i         int
	now       uint64
	cur       *censusStep
	inAttempt bool
}

type censusStep struct {
	pre, post map[string]uint64
	entries   []censusEntry
	scanErr   error
}

func (f *scriptedCensus) stats() (map[string]uint64, error) {
	if !f.inAttempt {
		step := f.steps[min(f.i, len(f.steps)-1)]
		f.cur = &step
		f.i++
		f.inAttempt = true
		return cloneStats(f.cur.pre), nil
	}
	f.inAttempt = false
	return cloneStats(f.cur.post), nil
}

func (f *scriptedCensus) scan() ([]censusEntry, error) {
	if f.cur.scanErr != nil {
		f.inAttempt = false // the attempt ends without its second counter read
	}
	return f.cur.entries, f.cur.scanErr
}
func (f *scriptedCensus) nowNS() (uint64, error) { return f.now, nil }

func cloneStats(m map[string]uint64) map[string]uint64 {
	out := make(map[string]uint64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// quietStats is a consistent counter set: three fentry runs, all started.
func quietStats() map[string]uint64 {
	m := make(map[string]uint64, statCount)
	for _, n := range statNames {
		m[n] = 0
	}
	m["fentry_entered"] = 3
	m["connect_started_emitted"] = 3
	m["metadata_insert_ok"] = 3
	return m
}

func run(t *testing.T, f *scriptedCensus, st *censusState) CensusResult {
	t.Helper()
	res, err := runCensus(context.Background(), f, st, 0)
	if err != nil {
		t.Fatalf("runCensus: %v", err)
	}
	return res
}

func TestCensusAcceptsQuietSnapshot(t *testing.T) {
	q := quietStats()
	done := flagFexitReady | flagOutcomeClaimed | flagOutcomeDone
	f := &scriptedCensus{now: 10e9, steps: []censusStep{{pre: q, post: q, entries: []censusEntry{
		{key: 1, cookie: 11, flags: done, start: 9.5e9},
		{key: 2, cookie: 12, flags: flagFexitReady, start: 1e9},
		{key: 3, cookie: 13, flags: done, start: 2e9},
	}}}}
	res := run(t, f, &censusState{})
	if res.Status != CensusOK || res.Attempts != 1 {
		t.Fatalf("status %q attempts %d reason %q", res.Status, res.Attempts, res.Reason)
	}
	if res.Total != 3 || res.Unclaimed != 1 {
		t.Errorf("total %d unclaimed %d, want 3 and 1", res.Total, res.Unclaimed)
	}
	if res.ByFlag["outcome_claimed"] != 2 || res.ByFlag["fexit_ready"] != 3 {
		t.Errorf("by flag %v", res.ByFlag)
	}
	if res.OldTotal != 2 || len(res.Old) != 2 || res.Old[0].Cookie != 12 || res.Old[0].AgeNS != 9e9 {
		t.Errorf("old entries %+v (total %d), want cookies 12 then 13", res.Old, res.OldTotal)
	}
	if res.Counters["fentry_entered"] != 3 {
		t.Errorf("counters not returned: %v", res.Counters)
	}
	if res.StatSumsError != "" {
		t.Errorf("stat sums: %s", res.StatSumsError)
	}
}

func TestCensusRejections(t *testing.T) {
	q := quietStats()
	moved := quietStats()
	moved["outcome_emitted"]++
	inflightFentry := quietStats()
	inflightFentry["fentry_entered"]++

	claimed := []censusEntry{{key: 1, cookie: 1, flags: flagFexitReady | flagOutcomeClaimed}}
	deleting := []censusEntry{{key: 1, cookie: 1, flags: flagFexitReady | flagDeleteClaimed}}

	cases := []struct {
		name   string
		step   censusStep
		reason string
	}{
		{"counter moved during the scan", censusStep{pre: q, post: moved}, CensusReasonCountersChanged},
		{"fentry between its entered and started counters", censusStep{pre: inflightFentry, post: inflightFentry}, CensusReasonFentryInFlight},
		{"claimed without done", censusStep{pre: q, post: q, entries: claimed}, CensusReasonOutcomeInFlight},
		{"delete claimed, never clearing", censusStep{pre: q, post: q, entries: deleting}, CensusReasonStuckDelete},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &scriptedCensus{steps: []censusStep{c.step}}
			res := run(t, f, &censusState{})
			if res.Status != CensusUnstable || res.Attempts != CensusMaxAttempts {
				t.Fatalf("status %q after %d attempts, want unstable after %d", res.Status, res.Attempts, CensusMaxAttempts)
			}
			if res.Reason != c.reason {
				t.Errorf("reason %q, want %q", res.Reason, c.reason)
			}
			if res.Counters != nil {
				t.Error("an unstable result must not return counters")
			}
		})
	}
}

func TestCensusRetriesThenAccepts(t *testing.T) {
	q := quietStats()
	moved := quietStats()
	moved["outcome_emitted"]++
	f := &scriptedCensus{steps: []censusStep{{pre: q, post: moved}, {pre: q, post: moved}, {pre: q, post: q}}}
	res := run(t, f, &censusState{})
	if res.Status != CensusOK || res.Attempts != 3 {
		t.Fatalf("status %q attempts %d, want ok on attempt 3", res.Status, res.Attempts)
	}
}

// An injected batch error is an unstable attempt that counts toward the limit;
// entries read before the error are never returned as a census.
func TestCensusBatchErrorIsUnstableAttempt(t *testing.T) {
	q := quietStats()
	boom := errors.New("injected bucket lock failure")
	partial := []censusEntry{{key: 1, cookie: 1, flags: flagOutcomeClaimed | flagOutcomeDone}}

	t.Run("always failing", func(t *testing.T) {
		f := &scriptedCensus{steps: []censusStep{{pre: q, post: q, entries: partial, scanErr: boom}}}
		res := run(t, f, &censusState{})
		if res.Status != CensusUnstable || res.Reason != CensusReasonBatchReadFailed || res.Attempts != CensusMaxAttempts {
			t.Fatalf("got status %q reason %q attempts %d", res.Status, res.Reason, res.Attempts)
		}
		if res.Total != 0 || res.Counters != nil {
			t.Errorf("partial scan leaked into the result: total %d counters %v", res.Total, res.Counters)
		}
	})
	t.Run("recovers", func(t *testing.T) {
		f := &scriptedCensus{steps: []censusStep{
			{pre: q, post: q, scanErr: boom},
			{pre: q, post: q, entries: partial},
		}}
		res := run(t, f, &censusState{})
		if res.Status != CensusOK || res.Attempts != 2 || res.Total != 1 {
			t.Fatalf("status %q attempts %d total %d, want ok on attempt 2 with 1 entry", res.Status, res.Attempts, res.Total)
		}
	})
}

func TestCensusStuckDeleteClaimed(t *testing.T) {
	q := quietStats()
	deleting := []censusEntry{{key: 7, cookie: 70, flags: flagFexitReady | flagDeleteClaimed, start: 1}}
	f := &scriptedCensus{now: 5e9, steps: []censusStep{{pre: q, post: q, entries: deleting}}}
	st := &censusState{}
	res := run(t, f, st)
	if res.Status != CensusUnstable || res.Reason != CensusReasonStuckDelete {
		t.Fatalf("status %q reason %q, want unstable stuck", res.Status, res.Reason)
	}
	if len(res.Stuck) != 1 || res.Stuck[0].Cookie != 70 {
		t.Errorf("stuck %+v, want cookie 70", res.Stuck)
	}
	// The first two snapshots saw it as in flight, the third as stuck.
	f2 := &scriptedCensus{now: 5e9, steps: []censusStep{{pre: q, post: q, entries: deleting}, {pre: q, post: q}}}
	res = run(t, f2, &censusState{})
	if res.Status != CensusOK {
		t.Errorf("an entry that went away must clear the in-flight count, got %q (%s)", res.Status, res.Reason)
	}
}

func TestCensusOldListIsCapped(t *testing.T) {
	q := quietStats()
	var entries []censusEntry
	for i := 0; i < CensusMaxOldEntries+50; i++ {
		entries = append(entries, censusEntry{key: uint64(i), cookie: uint64(i + 1), flags: flagOutcomeClaimed | flagOutcomeDone, start: 1})
	}
	f := &scriptedCensus{now: 100e9, steps: []censusStep{{pre: q, post: q, entries: entries}}}
	res := run(t, f, &censusState{})
	if res.Status != CensusOK {
		t.Fatalf("status %q (%s)", res.Status, res.Reason)
	}
	if len(res.Old) != CensusMaxOldEntries || !res.OldTruncated || res.OldTotal != uint64(len(entries)) {
		t.Errorf("old %d truncated %v total %d", len(res.Old), res.OldTruncated, res.OldTotal)
	}
}

func TestCensusReportsImpossibleCounters(t *testing.T) {
	q := quietStats()
	q["metadata_insert_fail"] = 1 // no errno bucket accounts for it
	f := &scriptedCensus{steps: []censusStep{{pre: q, post: q}}}
	res := run(t, f, &censusState{})
	if res.Status != CensusOK || res.StatSumsError == "" {
		t.Fatalf("status %q sum error %q, want ok with a sum error", res.Status, res.StatSumsError)
	}
}

func TestCensusHonorsCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := runCensus(ctx, &scriptedCensus{steps: []censusStep{{}}}, &censusState{}, time.Millisecond)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestBatchScanDedupAndErrors(t *testing.T) {
	// A fake kernel with 2500 entries, 1000 per call, then ErrKeyNotExist.
	const total = 2500
	lookup := func(failAt int, enospcBelow int) batchLookupFunc {
		pos := 0
		calls := 0
		return func(c *ebpf.MapBatchCursor, keysOut, valuesOut any, _ *ebpf.BatchOptions) (int, error) {
			keys := keysOut.([]uint64)
			vals := valuesOut.([]connectSockMetadata)
			if len(keys) < enospcBelow {
				return 0, fmt.Errorf("map batch lookup: %w", unix.ENOSPC)
			}
			calls++
			if calls == failAt {
				return 0, errors.New("injected")
			}
			n := 0
			for n < len(keys) && n < 1000 && pos < total {
				keys[n] = uint64(pos)
				vals[n].Cookie = uint64(pos) + 1
				n++
				pos++
			}
			if pos >= total {
				return n, fmt.Errorf("map batch lookup: %w", ebpf.ErrKeyNotExist)
			}
			return n, nil
		}
	}

	got, err := batchScan(lookup(0, 0))
	if err != nil || len(got) != total {
		t.Fatalf("scan: %d entries, err %v", len(got), err)
	}
	if _, err := batchScan(lookup(2, 0)); err == nil {
		t.Fatal("a mid-scan error must fail the scan, not return the partial map")
	}
	got, err = batchScan(lookup(0, 2048))
	if err != nil || len(got) != total {
		t.Fatalf("scan after ENOSPC growth: %d entries, err %v", len(got), err)
	}
}
