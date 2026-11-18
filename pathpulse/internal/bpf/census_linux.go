//go:build linux

package bpf

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// Census limits and parameters.
const (
	// CensusMaxAttempts is how many snapshots Census tries before it gives up
	// and reports the result unstable. A failed batch read counts as an attempt.
	CensusMaxAttempts = 5
	// CensusStuckSnapshots is how many consecutive snapshots an entry with
	// DELETE_CLAIMED must appear in before it is reported as stuck rather than
	// in flight.
	CensusStuckSnapshots = 3
	// CensusOldAge is the age beyond which an entry is listed individually.
	CensusOldAge = time.Second
	// CensusMaxOldEntries caps the individually listed old entries.
	CensusMaxOldEntries = 1000

	censusRetryPause = 5 * time.Millisecond
	censusBatchStart = 1024
	// censusBatchMax is the connections map's max_entries.
	censusBatchMax = 65536
)

// Census result statuses.
const (
	CensusOK       = "ok"
	CensusUnstable = "unstable"
)

// Reasons an attempt, and so a final result, is not accepted.
const (
	CensusReasonCountersChanged  = "counters_changed"
	CensusReasonFentryInFlight   = "fentry_in_flight"
	CensusReasonOutcomeInFlight  = "outcome_in_flight"
	CensusReasonDeleteInFlight   = "delete_in_flight"
	CensusReasonStuckDelete      = "stuck_delete_claimed"
	CensusReasonBatchReadFailed  = "batch_read_failed"
	CensusReasonCounterReadError = "counter_read_failed"
)

// Flag bits of the kernel state word (connect.bpf.c PATHPULSE_FLAG_*).
const (
	flagFexitReady       uint64 = 1 << 0
	flagEstablishedReady uint64 = 1 << 1
	flagCloseReady       uint64 = 1 << 2
	flagOutcomeClaimed   uint64 = 1 << 3
	flagOutcomeDone      uint64 = 1 << 4
	flagDeleteClaimed    uint64 = 1 << 5
	flagFexitNegative    uint64 = 1 << 6
	flagFexitPositive    uint64 = 1 << 7
)

var flagNames = []struct {
	bit  uint64
	name string
}{
	{flagFexitReady, "fexit_ready"},
	{flagEstablishedReady, "established_ready"},
	{flagCloseReady, "close_ready"},
	{flagOutcomeClaimed, "outcome_claimed"},
	{flagOutcomeDone, "outcome_done"},
	{flagDeleteClaimed, "delete_claimed"},
	{flagFexitNegative, "fexit_negative"},
	{flagFexitPositive, "fexit_positive"},
}

// CensusEntry describes one old or stuck entry. It never carries the map key,
// which is a kernel address.
type CensusEntry struct {
	Cookie uint64 `json:"cookie"`
	Flags  uint64 `json:"flags"`
	AgeNS  uint64 `json:"age_ns"`
}

// CensusResult is one census. Counters is set only when Status is "ok": it is
// the counter snapshot that was validated against the entries, and the only
// counters a conservation check may use with them.
type CensusResult struct {
	Status   string `json:"status"`
	Reason   string `json:"reason,omitempty"`
	Attempts int    `json:"attempts"`

	Counters map[string]uint64 `json:"counters,omitempty"`

	// Total is the number of entries, Unclaimed (U) those without
	// OUTCOME_CLAIMED. ByFlag counts entries per flag bit by name.
	Total     uint64            `json:"total"`
	Unclaimed uint64            `json:"unclaimed"`
	ByFlag    map[string]uint64 `json:"by_flag,omitempty"`

	// Old lists entries older than CensusOldAge, oldest first, capped at
	// CensusMaxOldEntries; OldTotal is the uncapped count.
	Old          []CensusEntry `json:"old,omitempty"`
	OldTotal     uint64        `json:"old_total"`
	OldTruncated bool          `json:"old_truncated"`

	// Stuck lists DELETE_CLAIMED entries seen in CensusStuckSnapshots
	// consecutive snapshots: a delete that failed and will never complete.
	Stuck []CensusEntry `json:"stuck,omitempty"`

	// StatSumsError is non-empty when the validated counters violate a sum
	// identity (an impossible counter).
	StatSumsError string `json:"stat_sums_error,omitempty"`
}

// censusEntry is one entry as read by the scan. key stays inside the agent.
type censusEntry struct {
	key    uint64
	cookie uint64
	flags  uint64
	start  uint64
}

// censusBackend is what one census attempt reads from.
type censusBackend interface {
	stats() (map[string]uint64, error)
	// scan returns every entry, each exactly once, or an error. It never
	// returns a partial scan together with a nil error.
	scan() ([]censusEntry, error)
	nowNS() (uint64, error)
}

// censusState carries what must persist between attempts and calls: how many
// consecutive snapshots each DELETE_CLAIMED entry has appeared in.
type censusState struct {
	deleteSeen map[censusID]int
}

type censusID struct {
	key    uint64
	cookie uint64
}

// runCensus performs up to CensusMaxAttempts snapshots. pause is slept between
// attempts.
func runCensus(ctx context.Context, b censusBackend, st *censusState, pause time.Duration) (CensusResult, error) {
	if st.deleteSeen == nil {
		st.deleteSeen = make(map[censusID]int)
	}
	var res CensusResult
	for attempt := 1; attempt <= CensusMaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return CensusResult{}, err
		}
		if attempt > 1 && pause > 0 {
			select {
			case <-ctx.Done():
				return CensusResult{}, ctx.Err()
			case <-time.After(pause):
			}
		}
		res = censusAttempt(b, st)
		res.Attempts = attempt
		if res.Status == CensusOK {
			return res, nil
		}
	}
	return res, nil
}

// censusAttempt reads the counters, scans the map, reads the counters again
// and applies the acceptance rules.
func censusAttempt(b censusBackend, st *censusState) CensusResult {
	unstable := func(reason string) CensusResult {
		return CensusResult{Status: CensusUnstable, Reason: reason}
	}

	pre, err := b.stats()
	if err != nil {
		return unstable(CensusReasonCounterReadError)
	}
	entries, err := b.scan()
	if err != nil {
		// A failed or partial scan is never a census.
		return unstable(CensusReasonBatchReadFailed)
	}
	post, err := b.stats()
	if err != nil {
		return unstable(CensusReasonCounterReadError)
	}
	now, err := b.nowNS()
	if err != nil {
		return unstable(CensusReasonCounterReadError)
	}

	res := CensusResult{
		Total:  uint64(len(entries)),
		ByFlag: make(map[string]uint64, len(flagNames)),
	}
	for _, f := range flagNames {
		res.ByFlag[f.name] = 0
	}

	var claimedNotDone, deleteClaimed int
	seenDelete := make(map[censusID]int)
	for _, e := range entries {
		for _, f := range flagNames {
			if e.flags&f.bit != 0 {
				res.ByFlag[f.name]++
			}
		}
		if e.flags&flagOutcomeClaimed == 0 {
			res.Unclaimed++
		}
		if e.flags&flagOutcomeClaimed != 0 && e.flags&flagOutcomeDone == 0 {
			claimedNotDone++
		}
		age := uint64(0)
		if now > e.start {
			age = now - e.start
		}
		if e.flags&flagDeleteClaimed != 0 {
			deleteClaimed++
			id := censusID{e.key, e.cookie}
			seenDelete[id] = st.deleteSeen[id] + 1
			if seenDelete[id] >= CensusStuckSnapshots {
				res.Stuck = append(res.Stuck, CensusEntry{Cookie: e.cookie, Flags: e.flags, AgeNS: age})
			}
		}
		if age > uint64(CensusOldAge) {
			res.OldTotal++
			res.Old = append(res.Old, CensusEntry{Cookie: e.cookie, Flags: e.flags, AgeNS: age})
		}
	}
	st.deleteSeen = seenDelete

	slices.SortFunc(res.Old, func(a, b CensusEntry) int {
		switch {
		case a.AgeNS > b.AgeNS:
			return -1
		case a.AgeNS < b.AgeNS:
			return 1
		}
		return 0
	})
	if len(res.Old) > CensusMaxOldEntries {
		res.Old = res.Old[:CensusMaxOldEntries]
		res.OldTruncated = true
	}

	reject := func(reason string) CensusResult {
		res.Status = CensusUnstable
		res.Reason = reason
		res.ByFlag = nil
		return res
	}

	// Every statistic is a monotone counter, so equal reads before and after
	// the scan mean none moved during it.
	if len(pre) != len(post) {
		return reject(CensusReasonCountersChanged)
	}
	for name, v := range pre {
		if p, ok := post[name]; !ok || p != v {
			return reject(CensusReasonCountersChanged)
		}
	}
	// A fentry run bumps fentry_entered before its insert and the started
	// counters after it; equality means none was between the two.
	if pre[statNames[statFentryEntered]] !=
		pre[statNames[statConnectStartedEmitted]]+pre[statNames[statStartedReserveFailed]] {
		return reject(CensusReasonFentryInFlight)
	}
	if claimedNotDone > 0 {
		return reject(CensusReasonOutcomeInFlight)
	}
	if deleteClaimed > 0 {
		if len(res.Stuck) > 0 {
			return reject(CensusReasonStuckDelete)
		}
		return reject(CensusReasonDeleteInFlight)
	}

	res.Status = CensusOK
	res.Counters = pre
	if err := CheckStatSums(pre); err != nil {
		res.StatSumsError = err.Error()
	}
	return res
}

// mapBackend reads the live Source.
type mapBackend struct {
	s *Source
}

func (m mapBackend) stats() (map[string]uint64, error) { return m.s.ReadStats() }

func (mapBackend) nowNS() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	return uint64(ts.Nano()), nil
}

func (m mapBackend) scan() ([]censusEntry, error) {
	return batchScan(m.s.objects.Connections.BatchLookup)
}

// batchLookupFunc is Map.BatchLookup's shape, so a test can inject errors.
type batchLookupFunc func(cursor *ebpf.MapBatchCursor, keysOut, valuesOut any, opts *ebpf.BatchOptions) (int, error)

// batchScan walks the whole map with BPF_MAP_LOOKUP_BATCH, which copies each
// bucket under its lock. A bucket larger than the buffer returns ENOSPC; the
// scan restarts with a bigger buffer. Any other error discards everything read.
func batchScan(lookup batchLookupFunc) ([]censusEntry, error) {
	size := censusBatchStart
	for {
		out, err := batchScanSize(lookup, size)
		if errors.Is(err, unix.ENOSPC) && size < censusBatchMax {
			size = min(size*2, censusBatchMax)
			continue
		}
		return out, err
	}
}

func batchScanSize(lookup batchLookupFunc, size int) ([]censusEntry, error) {
	keys := make([]uint64, size)
	vals := make([]connectSockMetadata, size)
	var cursor ebpf.MapBatchCursor
	seen := make(map[uint64]struct{})
	var out []censusEntry
	for {
		n, err := lookup(&cursor, keys, vals, nil)
		for i := 0; i < n; i++ {
			// A key can be returned twice if the cursor restarts a bucket.
			if _, dup := seen[keys[i]]; dup {
				continue
			}
			seen[keys[i]] = struct{}{}
			out = append(out, censusEntry{
				key:    keys[i],
				cookie: vals[i].Cookie,
				flags:  vals[i].StateWord,
				start:  vals[i].ConnectStartNs,
			})
		}
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("batch lookup of connections: %w", err)
		}
		if n == 0 {
			return nil, errors.New("batch lookup of connections made no progress")
		}
	}
}

// Census takes a snapshot of the connections map validated against the
// counters. Calls are serialized. The result is ok only if no monotone counter
// moved during the scan, no fentry was in flight, and no entry was mid-claim or
// mid-delete; after CensusMaxAttempts failed attempts it reports unstable.
func (s *Source) Census(ctx context.Context) (CensusResult, error) {
	select {
	case s.censusSem() <- struct{}{}:
	case <-ctx.Done():
		return CensusResult{}, ctx.Err()
	}
	defer func() { <-s.censusSem() }()
	return runCensus(ctx, mapBackend{s}, &s.censusSt, censusRetryPause)
}
