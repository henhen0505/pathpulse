package main

// Dead-entry join. A census entry is "dead" when its socket no longer exists:
// its cookie (the census's cookie equals the idiag_cookie an inet_diag dump
// reports, kernel facts R7) is in neither dump of the host's full TCP sockets.
//
// Order is dump, census, dump. A socket that closes while the census runs is
// in one dump and not the other, so the join is accepted only when every
// cookie the census lists is in both dumps or in neither. Otherwise the whole
// sequence is repeated, up to deadJoinAttempts times, and then recorded as
// unstable.
//
// Only FULL sockets are dumped (not TIME_WAIT, not request sockets): a
// TIME_WAIT row carries the dead socket's cookie, which would hide exactly the
// entries this looks for.
//
// Scope, recorded with the result: the dump covers the bench's network
// namespace, the census covers every namespace; and the census lists only
// entries older than one second, at most 1,000 of them. Entries outside either
// scope are not joined. Gating on the result is the gate code's job.

import (
	"context"
	"fmt"
)

// deadJoinAttempts bounds the dump, census, dump repeats.
const deadJoinAttempts = 3

// deadEntriesRecorded caps the dead entries listed in a report; Dead is the
// full count.
const deadEntriesRecorded = 50

// Dead-join statuses.
const (
	deadJoinOK             = "ok"
	deadJoinUnstable       = "unstable"
	deadJoinCensusUnusable = "census_unusable"
	deadJoinDumpError      = "dump_error"
	deadJoinNotTaken       = "not_taken"
)

const deadJoinScope = "AF_INET full TCP sockets (not TIME_WAIT, not request) in the bench's network namespace; census entries older than 1 s, at most 1000"

// deadJoinResult is the outcome of the join.
type deadJoinResult struct {
	Status   string `json:"status"`
	Reason   string `json:"reason,omitempty"`
	Attempts int    `json:"attempts"`
	Scope    string `json:"scope"`

	// DumpSockets is the number of cookies in each dump of the last attempt.
	DumpSockets [2]int `json:"dump_sockets"`
	// Joined is how many census entries were checked; OldTotal and
	// OldTruncated say how many the census had beyond that.
	Joined       int    `json:"joined"`
	OldTotal     uint64 `json:"old_total"`
	OldTruncated bool   `json:"old_truncated"`

	Dead          int           `json:"dead"`
	DeadUnclaimed int           `json:"dead_unclaimed"`
	DeadEntries   []censusEntry `json:"dead_entries,omitempty"`
}

// sockDumper returns the cookies of the host's full AF_INET TCP sockets.
type sockDumper func(ctx context.Context) (map[uint64]struct{}, error)

// censusWithDeadJoin runs dump, census, dump and joins them. take is the
// census; the returned census is the one the join accepted (or the last one),
// and it is the closing census whose counters feed H and R. A nil dump leaves
// the census taken and the join not_taken.
func censusWithDeadJoin(ctx context.Context, take func(context.Context) censusRecord, dump sockDumper, attempts int) (censusRecord, deadJoinResult) {
	join := deadJoinResult{Scope: deadJoinScope}
	if dump == nil {
		join.Status, join.Reason = deadJoinNotTaken, "no socket dump source"
		return take(ctx), join
	}
	var rec censusRecord
	for join.Attempts = 1; join.Attempts <= attempts; join.Attempts++ {
		d1, err1 := dump(ctx)
		rec = take(ctx)
		d2, err2 := dump(ctx)
		if err := firstErr(err1, err2); err != nil {
			join.Status, join.Reason = deadJoinDumpError, err.Error()
			return rec, join
		}
		if why := rec.unusableReason(); why != "" {
			join.Status, join.Reason = deadJoinCensusUnusable, why
			return rec, join
		}
		join.DumpSockets = [2]int{len(d1), len(d2)}
		join.Joined, join.OldTotal, join.OldTruncated = len(rec.Old), rec.OldTotal, rec.OldTruncated
		if cookie, stable := stableAcross(rec.Old, d1, d2); !stable {
			join.Reason = fmt.Sprintf("cookie %d is in one dump and not the other", cookie)
			continue
		}
		join.Reason = ""
		join.Dead, join.DeadUnclaimed, join.DeadEntries = deadEntries(rec.Old, d1)
		join.Status = deadJoinOK
		return rec, join
	}
	join.Attempts = attempts
	join.Status = deadJoinUnstable
	return rec, join
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

// stableAcross reports whether every entry's cookie is in both dumps or in
// neither; if not it returns the first offender.
func stableAcross(entries []censusEntry, d1, d2 map[uint64]struct{}) (uint64, bool) {
	for _, e := range entries {
		_, in1 := d1[e.Cookie]
		_, in2 := d2[e.Cookie]
		if in1 != in2 {
			return e.Cookie, false
		}
	}
	return 0, true
}

// deadEntries returns the dead count, the dead-and-unclaimed count and the
// first deadEntriesRecorded dead entries. d is either dump of a stable pair.
func deadEntries(entries []censusEntry, d map[uint64]struct{}) (dead, deadUnclaimed int, listed []censusEntry) {
	for _, e := range entries {
		if _, live := d[e.Cookie]; live {
			continue
		}
		dead++
		if e.Flags&censusFlagOutcomeClaimed == 0 {
			deadUnclaimed++
		}
		if len(listed) < deadEntriesRecorded {
			listed = append(listed, e)
		}
	}
	return dead, deadUnclaimed, listed
}
