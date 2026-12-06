package main

// The bench's side of the agent's census (ADR 0008, "Census"). The census is
// a request on the daemon's Unix socket, so it makes no tracked TCP connect.
// It scans the whole connections map and costs O(65,536) buckets, so it is
// taken only at quiescent points: before the load starts and after the drain,
// never inside a measurement window.
//
// censusRecord mirrors bpf.CensusResult so this file builds on every
// platform; census_linux.go does the conversion.

import (
	"context"
	"fmt"
	"time"
)

// Census statuses the bench records. ok and unstable are the agent's; the
// other two are the bench's own: no census was asked for, or the request
// failed.
const (
	censusStatusOK       = "ok"
	censusStatusUnstable = "unstable"
	censusStatusNotTaken = "not_taken"
	censusStatusError    = "error"
)

// censusTimeout bounds one census request. The daemon tries up to five
// snapshots, 5 ms apart, so this is generous.
const censusTimeout = 30 * time.Second

// censusFlagOutcomeClaimed is PATHPULSE_FLAG_OUTCOME_CLAIMED in connect.bpf.c.
// An entry without it is "unclaimed" (counted in U). TestCensusFlagMatchesBPF
// checks it against the C source.
const censusFlagOutcomeClaimed uint64 = 1 << 3

// censusEntry is one old or stuck entry as the census reports it.
type censusEntry struct {
	Cookie uint64 `json:"cookie"`
	Flags  uint64 `json:"flags"`
	AgeNS  uint64 `json:"age_ns"`
}

// censusRecord is one census as recorded in a report, raw.
type censusRecord struct {
	Status   string `json:"status"`
	Reason   string `json:"reason,omitempty"`
	Error    string `json:"error,omitempty"`
	Attempts int    `json:"attempts,omitempty"`

	// Counters is the snapshot the census validated; present only when ok.
	Counters map[string]uint64 `json:"counters,omitempty"`

	Total     uint64            `json:"total"`
	Unclaimed uint64            `json:"unclaimed"`
	ByFlag    map[string]uint64 `json:"by_flag,omitempty"`

	Old          []censusEntry `json:"old,omitempty"`
	OldTotal     uint64        `json:"old_total"`
	OldTruncated bool          `json:"old_truncated"`
	Stuck        []censusEntry `json:"stuck,omitempty"`

	StatSumsError string `json:"stat_sums_error,omitempty"`
}

// statSumIdentities are the exact identities between a total stat and its split
// buckets. The two newest stats (repair connects and vanished lookups) are in
// none of them.
var statSumIdentities = []struct {
	total string
	parts []string
}{
	{statInsertFail, []string{statInsertFailE2big, statInsertFailLock, statInsertFailOther}},
	{statMetadataMiss, []string{statMetadataMissFexit, statMetadataMissRetrans}},
	{statRingReserveFailed, []string{statStartedReserveFail, statRetransmitReserveFail}},
}

// sumsError is the first sum identity the census's counters break, or "". It
// is the daemon's own verdict when it recorded one; otherwise the bench checks
// the snapshot itself (the counters as they stand, not their change over a
// bracket), so a daemon that recorded no violation is not taken on its word. A
// counter the snapshot lacks is not judged here: the stat read reports it.
func (c *censusRecord) sumsError() string {
	if c.StatSumsError != "" {
		return c.StatSumsError
	}
	for _, id := range statSumIdentities {
		total, ok := c.Counters[id.total]
		if !ok {
			continue
		}
		var sum uint64
		complete := true
		for _, p := range id.parts {
			v, ok := c.Counters[p]
			if !ok {
				complete = false
				break
			}
			sum += v
		}
		if complete && sum != total {
			return fmt.Sprintf("%s = %d, but its parts %v sum to %d", id.total, total, id.parts, sum)
		}
	}
	return ""
}

// unusableReason is why this census cannot feed H and R, or "" when it can.
// A nil record is one that was never taken.
func (c *censusRecord) unusableReason() string {
	switch {
	case c == nil:
		return "not taken"
	case c.Status == censusStatusOK && c.Counters == nil:
		return "ok census carries no counters"
	case c.Status == censusStatusOK && c.StatSumsError != "":
		return "counters violate a sum identity: " + c.StatSumsError
	case c.Status == censusStatusOK:
		return ""
	case c.Status == censusStatusUnstable:
		return "unstable: " + c.Reason
	case c.Error != "":
		return c.Status + ": " + c.Error
	default:
		return c.Status + ": " + c.Reason
	}
}

// censusQueryFn asks the daemon on socketPath for one census.
type censusQueryFn func(ctx context.Context, socketPath string) (censusRecord, error)

// censusSource is what a collection point needs to take censuses. A zero
// Socket or nil Query yields not_taken records, which leave H and R as
// inputs missing.
type censusSource struct {
	Socket string
	Query  censusQueryFn
	Dump   sockDumper
}

// liveCensusSource is the real source for socket: the daemon's census request
// and the kernel's inet_diag dump.
func liveCensusSource(socket string) censusSource {
	return censusSource{Socket: socket, Query: queryCensusLive, Dump: dumpFullTCPCookies}
}

// take is one census. It never returns an error: a failed request is a
// record with status error, so the report shows it.
func (s censusSource) take(ctx context.Context) censusRecord {
	switch {
	case s.Socket == "":
		return censusRecord{Status: censusStatusNotTaken, Reason: "no daemon socket path is known"}
	case s.Query == nil:
		return censusRecord{Status: censusStatusNotTaken, Reason: "no census source"}
	}
	cctx, cancel := context.WithTimeout(ctx, censusTimeout)
	defer cancel()
	rec, err := s.Query(cctx, s.Socket)
	if err != nil {
		return censusRecord{Status: censusStatusError, Error: err.Error()}
	}
	if rec.Status == "" {
		return censusRecord{Status: censusStatusError, Error: "census response has no status"}
	}
	return rec
}

// pre takes the census at a bracket's start.
func (s censusSource) pre(ctx context.Context) *censusRecord {
	rec := s.take(ctx)
	return &rec
}

// post takes the closing census with the dead-entry join around it
// (dump, census, dump). Without a dumper the census is still taken.
func (s censusSource) post(ctx context.Context) (*censusRecord, *deadJoinResult) {
	rec, join := censusWithDeadJoin(ctx, s.take, s.Dump, deadJoinAttempts)
	return &rec, &join
}

// censusSettle is how long after the load's last dial the closing census
// waits: the agent's CensusOldAge (1 s) plus 1 s. The census skips entries
// younger than CensusOldAge, so a connect still in flight at the drain would
// be neither listed nor counted as lost.
const censusSettle = 2 * time.Second

// minCensusSettleMS is the shortest settle the mapper accepts.
const minCensusSettleMS = int64(censusSettle / time.Millisecond)

// settleClock is the clock a bracket settles on. now reads CLOCK_MONOTONIC in
// ns, the unit of drainEndNS; sleep waits. The zero value has no clock: the
// bracket records no settle, which the mapper reads as inputs missing.
type settleClock struct {
	now   func() uint64
	sleep func(context.Context, time.Duration) error
}

// liveSettleClock is the host's CLOCK_MONOTONIC and a context-aware sleep.
func liveSettleClock() settleClock { return settleClock{now: monoNowNS, sleep: sleepCtx} }

// nowNS reads the clock; 0 when there is none.
func (c settleClock) nowNS() uint64 {
	if c.now == nil {
		return 0
	}
	return c.now()
}

// censusSettling is one bracket's settle: when its load drained, and whether
// it did.
type censusSettling struct {
	Clock      settleClock
	DrainEndNS uint64
	Drained    bool
}

// wait sleeps until DrainEndNS + censusSettle. The drain and quiesce waits
// before it count toward the settle. Without a clock it returns at once.
func (s censusSettling) wait(ctx context.Context) error {
	if s.Clock.now == nil || s.Clock.sleep == nil {
		return nil
	}
	now := s.Clock.now()
	due := s.DrainEndNS + uint64(censusSettle)
	if now >= due {
		return nil
	}
	return s.Clock.sleep(ctx, time.Duration(due-now))
}

// sinceDrainMS is the time from the drain to now, in whole ms.
func (s censusSettling) sinceDrainMS() int64 {
	now := s.Clock.now()
	if now < s.DrainEndNS {
		return 0
	}
	return int64((now - s.DrainEndNS) / uint64(time.Millisecond))
}

// accountingEvidence is what one bracket records about the exact accounting:
// both censuses raw, the dead-entry join, the H/R result and the settle the
// closing census waited for. It is embedded in every report record that has a
// bracket.
type accountingEvidence struct {
	CensusPre  *censusRecord   `json:"census_pre,omitempty"`
	CensusPost *censusRecord   `json:"census_post,omitempty"`
	DeadJoin   *deadJoinResult `json:"dead_join,omitempty"`
	// CensusSettleMS is the time from the load's drain to the start of the
	// closing census read; absent when no clock was available. LoadDrained is
	// whether the load had drained, which is what makes that drain time real.
	CensusSettleMS *int64           `json:"census_settle_ms,omitempty"`
	LoadDrained    bool             `json:"census_load_drained"`
	Accounting     *exactAccounting `json:"exact_accounting,omitempty"`
}

// closeAccounting records the closing census and join and forms H and R from
// the two censuses. pre must be the census taken at the bracket's start. The
// caller has already waited out the settle. A drain reading of 0 is a clock
// that returned nothing, so no settle is recorded for it.
func (e *accountingEvidence) closeAccounting(ctx context.Context, s censusSource, st censusSettling) {
	if st.Clock.now != nil && st.DrainEndNS != 0 {
		ms := st.sinceDrainMS()
		e.CensusSettleMS = &ms
	}
	e.LoadDrained = st.Drained
	e.CensusPost, e.DeadJoin = s.post(ctx)
	a := censusAccounting(e.CensusPre, e.CensusPost)
	e.Accounting = &a
}
