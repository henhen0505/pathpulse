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

// accountingEvidence is what one bracket records about the exact accounting:
// both censuses raw, the dead-entry join and the H/R result. It is embedded in
// every report record that has a bracket.
type accountingEvidence struct {
	CensusPre  *censusRecord    `json:"census_pre,omitempty"`
	CensusPost *censusRecord    `json:"census_post,omitempty"`
	DeadJoin   *deadJoinResult  `json:"dead_join,omitempty"`
	Accounting *exactAccounting `json:"exact_accounting,omitempty"`
}

// closeAccounting records the closing census and join and forms H and R from
// the two censuses. pre must be the census taken at the bracket's start.
func (e *accountingEvidence) closeAccounting(ctx context.Context, s censusSource) {
	e.CensusPost, e.DeadJoin = s.post(ctx)
	a := censusAccounting(e.CensusPre, e.CensusPost)
	e.Accounting = &a
}
