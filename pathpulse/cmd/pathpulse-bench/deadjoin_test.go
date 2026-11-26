package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func cookies(ids ...uint64) map[uint64]struct{} {
	m := map[uint64]struct{}{}
	for _, id := range ids {
		m[id] = struct{}{}
	}
	return m
}

// joinScript drives censusWithDeadJoin with scripted dumps and censuses and
// records the call order.
type joinScript struct {
	dumps   []map[uint64]struct{}
	dumpErr map[int]error // by dump call index
	census  []censusRecord
	calls   []string
}

func (s *joinScript) dump(context.Context) (map[uint64]struct{}, error) {
	i := 0
	for _, c := range s.calls {
		if c == "dump" {
			i++
		}
	}
	s.calls = append(s.calls, "dump")
	if err := s.dumpErr[i]; err != nil {
		return nil, err
	}
	return s.dumps[i], nil
}

func (s *joinScript) take(context.Context) censusRecord {
	i := 0
	for _, c := range s.calls {
		if c == "census" {
			i++
		}
	}
	s.calls = append(s.calls, "census")
	return s.census[min(i, len(s.census)-1)]
}

func okCensus(old ...censusEntry) censusRecord {
	return censusRecord{Status: censusStatusOK, Counters: map[string]uint64{}, Old: old, OldTotal: uint64(len(old))}
}

func TestDeadJoinOrderAndCounts(t *testing.T) {
	const claimed = censusFlagOutcomeClaimed
	s := &joinScript{
		dumps: []map[uint64]struct{}{cookies(1, 2), cookies(1, 2)},
		census: []censusRecord{okCensus(
			censusEntry{Cookie: 1, Flags: 0},       // live, unclaimed
			censusEntry{Cookie: 2, Flags: claimed}, // live
			censusEntry{Cookie: 3, Flags: 0},       // dead, unclaimed
			censusEntry{Cookie: 4, Flags: claimed}, // dead, claimed
			censusEntry{Cookie: 5, Flags: 0},       // dead, unclaimed
		)},
	}
	rec, join := censusWithDeadJoin(context.Background(), s.take, s.dump, 3)
	if !slices.Equal(s.calls, []string{"dump", "census", "dump"}) {
		t.Errorf("call order = %v, want dump, census, dump", s.calls)
	}
	if join.Status != deadJoinOK || join.Attempts != 1 {
		t.Fatalf("join = %+v", join)
	}
	if join.Dead != 3 || join.DeadUnclaimed != 2 || join.Joined != 5 || join.DumpSockets != [2]int{2, 2} {
		t.Errorf("dead %d unclaimed %d joined %d dumps %v, want 3 2 5 [2 2]", join.Dead, join.DeadUnclaimed, join.Joined, join.DumpSockets)
	}
	if len(join.DeadEntries) != 3 || join.DeadEntries[0].Cookie != 3 {
		t.Errorf("dead entries = %v", join.DeadEntries)
	}
	if rec.Status != censusStatusOK || join.Scope == "" {
		t.Errorf("census %+v scope %q", rec, join.Scope)
	}
}

// TestDeadJoinRetriesOnInstability: a cookie in one dump and not the other
// means a socket closed during the census; the sequence repeats with a fresh
// census, and the accepted result comes from the stable attempt.
func TestDeadJoinRetriesOnInstability(t *testing.T) {
	s := &joinScript{
		// attempt 1: cookie 7 vanishes between the dumps; attempt 2 is stable.
		dumps: []map[uint64]struct{}{cookies(7), cookies(), cookies(), cookies()},
		census: []censusRecord{
			okCensus(censusEntry{Cookie: 7}),
			okCensus(censusEntry{Cookie: 7}, censusEntry{Cookie: 8}),
		},
	}
	rec, join := censusWithDeadJoin(context.Background(), s.take, s.dump, 3)
	if !slices.Equal(s.calls, []string{"dump", "census", "dump", "dump", "census", "dump"}) {
		t.Errorf("calls = %v", s.calls)
	}
	if join.Status != deadJoinOK || join.Attempts != 2 || join.Dead != 2 || join.Joined != 2 {
		t.Errorf("join = %+v", join)
	}
	if len(rec.Old) != 2 {
		t.Errorf("returned census is not the accepted attempt's: %+v", rec)
	}
}

func TestDeadJoinUnstableAfterAllAttempts(t *testing.T) {
	flip := []map[uint64]struct{}{cookies(7), cookies(), cookies(7), cookies(), cookies(7), cookies()}
	s := &joinScript{dumps: flip, census: []censusRecord{okCensus(censusEntry{Cookie: 7})}}
	rec, join := censusWithDeadJoin(context.Background(), s.take, s.dump, 3)
	if join.Status != deadJoinUnstable || join.Attempts != 3 || !strings.Contains(join.Reason, "cookie 7") {
		t.Errorf("join = %+v", join)
	}
	if join.Dead != 0 || join.DeadUnclaimed != 0 || len(join.DeadEntries) != 0 {
		t.Errorf("an unstable join reports dead entries: %+v", join)
	}
	if rec.Status != censusStatusOK { // the census still stands for H and R
		t.Errorf("census = %+v", rec)
	}
	if got := len(s.calls); got != 9 {
		t.Errorf("%d calls, want 3 attempts x 3", got)
	}
}

// TestDeadJoinStabilityCoversOnlyTrackedCookies: sockets that come and go but
// hold no tracked entry do not make the join unstable.
func TestDeadJoinStabilityCoversOnlyTrackedCookies(t *testing.T) {
	s := &joinScript{
		dumps:  []map[uint64]struct{}{cookies(1, 100, 101), cookies(1, 102)},
		census: []censusRecord{okCensus(censusEntry{Cookie: 1}, censusEntry{Cookie: 9})},
	}
	_, join := censusWithDeadJoin(context.Background(), s.take, s.dump, 3)
	if join.Status != deadJoinOK || join.Dead != 1 || join.Attempts != 1 {
		t.Errorf("join = %+v", join)
	}
}

func TestDeadJoinUnusableCensusAndDumpErrors(t *testing.T) {
	t.Run("census unstable", func(t *testing.T) {
		s := &joinScript{dumps: []map[uint64]struct{}{cookies(), cookies()},
			census: []censusRecord{{Status: censusStatusUnstable, Reason: "fentry_in_flight"}}}
		rec, join := censusWithDeadJoin(context.Background(), s.take, s.dump, 3)
		if join.Status != deadJoinCensusUnusable || !strings.Contains(join.Reason, "fentry_in_flight") || join.Attempts != 1 {
			t.Errorf("join = %+v", join)
		}
		if rec.Status != censusStatusUnstable {
			t.Errorf("census = %+v", rec)
		}
	})
	t.Run("dump error", func(t *testing.T) {
		s := &joinScript{dumps: []map[uint64]struct{}{nil, cookies()}, dumpErr: map[int]error{0: errors.New("netlink: EPERM")},
			census: []censusRecord{okCensus()}}
		rec, join := censusWithDeadJoin(context.Background(), s.take, s.dump, 3)
		if join.Status != deadJoinDumpError || !strings.Contains(join.Reason, "EPERM") {
			t.Errorf("join = %+v", join)
		}
		// The census was still taken: H and R do not depend on the dump.
		if rec.Status != censusStatusOK || !slices.Equal(s.calls, []string{"dump", "census", "dump"}) {
			t.Errorf("census %+v, calls %v", rec, s.calls)
		}
	})
	t.Run("no dumper", func(t *testing.T) {
		s := &joinScript{census: []censusRecord{okCensus()}}
		rec, join := censusWithDeadJoin(context.Background(), s.take, nil, 3)
		if join.Status != deadJoinNotTaken || rec.Status != censusStatusOK {
			t.Errorf("join %+v census %+v", join, rec)
		}
	})
}

func TestDeadJoinTruncatedCensusIsRecorded(t *testing.T) {
	c := okCensus(censusEntry{Cookie: 1})
	c.OldTotal, c.OldTruncated = 5000, true
	s := &joinScript{dumps: []map[uint64]struct{}{cookies(1), cookies(1)}, census: []censusRecord{c}}
	_, join := censusWithDeadJoin(context.Background(), s.take, s.dump, 3)
	if join.Status != deadJoinOK || join.Joined != 1 || join.OldTotal != 5000 || !join.OldTruncated {
		t.Errorf("join = %+v", join)
	}
}

func TestDeadEntriesListIsCapped(t *testing.T) {
	var entries []censusEntry
	for i := range deadEntriesRecorded + 10 {
		entries = append(entries, censusEntry{Cookie: uint64(i + 1)})
	}
	dead, unclaimed, listed := deadEntries(entries, cookies())
	if dead != deadEntriesRecorded+10 || unclaimed != dead || len(listed) != deadEntriesRecorded {
		t.Errorf("dead %d unclaimed %d listed %d", dead, unclaimed, len(listed))
	}
}

// TestCensusSourceTake: a source that cannot ask records why instead of
// returning a result that looks measured.
func TestCensusSourceTake(t *testing.T) {
	ctx := context.Background()
	if r := (censusSource{}).take(ctx); r.Status != censusStatusNotTaken || !strings.Contains(r.Reason, "socket") {
		t.Errorf("no socket: %+v", r)
	}
	if r := (censusSource{Socket: "/x"}).take(ctx); r.Status != censusStatusNotTaken {
		t.Errorf("no query: %+v", r)
	}
	failing := censusSource{Socket: "/x", Query: func(context.Context, string) (censusRecord, error) {
		return censusRecord{}, errors.New("dial /x: no such file")
	}}
	if r := failing.take(ctx); r.Status != censusStatusError || !strings.Contains(r.Error, "no such file") {
		t.Errorf("failing: %+v", r)
	}
	blank := censusSource{Socket: "/x", Query: func(context.Context, string) (censusRecord, error) { return censusRecord{}, nil }}
	if r := blank.take(ctx); r.Status != censusStatusError {
		t.Errorf("blank status accepted: %+v", r)
	}
	var gotSocket string
	good := censusSource{Socket: "/run/x.sock", Query: func(_ context.Context, s string) (censusRecord, error) {
		gotSocket = s
		return okCensus(), nil
	}}
	if r := good.take(ctx); r.Status != censusStatusOK || gotSocket != "/run/x.sock" {
		t.Errorf("good: %+v socket %q", r, gotSocket)
	}
}
