package main

// Attempt-loss accounting formula (rate-sweep mode).
//
// Over the steady phase, polls of /api/v1/top are folded per aggregator
// window: for each pair of consecutive polls in the same window, the change
// in the own-comm attempts sum goes to observed_attempts_clean and the change
// in the generator's attempt count goes to generator_n_clean. A poll interval
// that straddles a rotation is left out of both, which removes the bias of
// counting a window only up to its last poll. Then, with d(X) = the steady
// phase's /metrics delta:
//
//	missing_attempts_clean = generator_n_clean - observed_attempts_clean
//	explained_clean        = connect-path ring failures
//	                         + d(go_queue_overflow)
//	                         + d(go_edge_cardinality_overflow)
//	unexplained_clean_lower_bound = missing_attempts_clean - explained_clean
//
// Every AF_INET fentry run increments exactly one of
// connect_started_emitted / started_reserve_failed, so
//
//	fentryRuns = d(connect_started_emitted) + d(started_reserve_failed)
//
// and connect-path ring failures = d(started_reserve_failed). A replaced
// stale entry is not a fentry run, so it never enters this figure. The
// counters are host-wide, so explained_clean can only be overcounted, which
// leans favorable; that is why the figure is a lower bound.
//
// bpf_metadata_insert_fail is not an explanation. A failed insert can leave a
// connection reported under a stale identity or lose its outcome, so any
// nonzero delta is reported as metadata_insert_fail_delta and fails the claim.
//
// bpf_outcome_dropped is not in explained_clean: it counts dropped
// connect_outcome events, which never make an attempt unobserved.
//
// loss_status is decided against a tolerance fixed before the run
// (--loss-tolerance), because latency offsets cancel only in expectation and
// clean runs show small signed values. Foreign-comm edges to the destination
// or a missing count below -tolerance make a run contaminated.
//
// Exact conservation (this file, below). With F = fentryRuns over a bracket,
// and every delta taken between two census-validated counter snapshots:
//
//	H = F - d(insert_ok) - d(insert_fail)                     must be 0
//	R = F - d(outcome_emitted) - d(outcome_dropped)
//	      - d(stale_outcome_lost) - d(U) - d(insert_fail_e2big)   must be 0
//
// U is the census's count of entries that have not claimed an outcome. H and
// R read ONLY the counters a census returned with its entries (never
// /metrics), because any TCP activity between a separate counter read and a
// census breaks exactness. A bracket whose census is missing or unstable has
// no H or R: they are "inputs missing", not computed from anything else.
//
// Reports taken before the census existed carry /metrics counters only.
// legacyAccounting computes R from them with the terms they lack set to 0
// (stale_outcome_lost, insert_fail_e2big, U) and the ring-failure split
// replaced by its total. That value is an upper bound and is labelled so:
// R != 0 is an agent_residual candidate, R = 0 with a missing term is inputs
// missing. This file records; the gates that act on it live elsewhere.

import (
	"fmt"
	"strings"
)

// Bare stat names, as the census returns them. /metrics prefixes each with
// "bpf_".
const (
	statStartedEmitted      = "connect_started_emitted"
	statStartedReserveFail  = "started_reserve_failed"
	statRingReserveFailed   = "ring_reserve_failed"
	statInsertOK            = "metadata_insert_ok"
	statInsertFail          = "metadata_insert_fail"
	statInsertFailE2big     = "insert_fail_e2big"
	statOutcomeEmitted      = "outcome_emitted"
	statOutcomeDropped      = "outcome_dropped"
	statStaleOutcomeLost    = "stale_outcome_lost"
	statMetadataDeleteOK    = "metadata_delete_ok"
	termU                   = "U"
	metricsStatPrefix       = "bpf_"
	missingStartedReserve   = "started_reserve_failed (ring_reserve_failed total used)"
	accountingSourceCensus  = "census"
	accountingSourceLegacy  = "legacy_metrics"
	accountingVerdictZero   = "r_zero"
	accountingVerdictResid  = "agent_residual_candidate"
	accountingVerdictNoData = "inputs_missing"
)

// statDeltas maps a bare stat name to its change over a bracket.
type statDeltas map[string]int64

// fentryRuns is the number of AF_INET fentry runs the bracket saw:
// d(connect_started_emitted) + d(started_reserve_failed). A run that ended in
// a replaced stale entry still ends in exactly one of insert_ok/insert_fail
// and one of started_emitted/started_reserve_failed, so replacement does not
// enter it.
func fentryRuns(d statDeltas) (int64, error) {
	started, ok := d[statStartedEmitted]
	if !ok {
		return 0, fmt.Errorf("fentryRuns: %s delta missing", statStartedEmitted)
	}
	failed, ok := d[statStartedReserveFail]
	if !ok {
		return 0, fmt.Errorf("fentryRuns: %s delta missing", statStartedReserveFail)
	}
	return started + failed, nil
}

// metricsStatDeltas returns the deltas of the named stats between two
// /metrics snapshots. A missing key or a counter that went down is an error.
func metricsStatDeltas(pre, post map[string]uint64, names ...string) (statDeltas, error) {
	out := make(statDeltas, len(names))
	for _, n := range names {
		v, err := counterDelta(pre, post, metricsStatPrefix+n)
		if err != nil {
			return nil, err
		}
		out[n] = v
	}
	return out, nil
}

// metricsFentryRuns is fentryRuns over a /metrics bracket.
func metricsFentryRuns(pre, post map[string]uint64) (int64, error) {
	d, err := metricsStatDeltas(pre, post, statStartedEmitted, statStartedReserveFail)
	if err != nil {
		return 0, err
	}
	return fentryRuns(d)
}

// exactAccounting is the H/R record of one bracket. H and R are nil when the
// inputs were missing and no value could be formed.
type exactAccounting struct {
	// Source is accountingSourceCensus (validated snapshots) or
	// accountingSourceLegacy (an old-schema report's /metrics counters).
	Source string `json:"source"`
	// Verdict is r_zero (R = 0, every term present), agent_residual_candidate
	// (R != 0) or inputs_missing. Recorded only; a gate decides what it means.
	Verdict string `json:"verdict"`
	F       *int64 `json:"f,omitempty"`
	H       *int64 `json:"h,omitempty"`
	R       *int64 `json:"r,omitempty"`
	// Terms are the deltas that went into F, H and R, by bare name; "U" is the
	// change in the census's unclaimed count.
	Terms statDeltas `json:"terms,omitempty"`
	// UpperBound is true when a term was missing and substituted; MissingTerms
	// names them and Label is the sentence to print next to the value.
	UpperBound   bool     `json:"upper_bound"`
	MissingTerms []string `json:"missing_terms"`
	Label        string   `json:"label,omitempty"`
	// Reason says why there is no value (inputs_missing without a figure).
	Reason string `json:"reason,omitempty"`

	CensusPreStatus  string  `json:"census_pre_status"`
	CensusPostStatus string  `json:"census_post_status"`
	UnclaimedPre     *uint64 `json:"unclaimed_pre,omitempty"`
	UnclaimedPost    *uint64 `json:"unclaimed_post,omitempty"`
	// Occupancy is metadata_insert_ok - metadata_delete_ok from the census's
	// own counters, at pre and post.
	OccupancyPre  *int64  `json:"occupancy_pre,omitempty"`
	OccupancyPost *int64  `json:"occupancy_post,omitempty"`
	TotalPre      *uint64 `json:"census_total_pre,omitempty"`
	TotalPost     *uint64 `json:"census_total_post,omitempty"`
}

func (a *exactAccounting) noInputs(reason string) {
	a.Verdict = accountingVerdictNoData
	a.Reason = reason
	a.MissingTerms = []string{}
}

// terms reads one named delta; ok is false when the stat is absent from either
// snapshot. A counter that went down is an error.
type termReader func(name string) (v int64, ok bool, err error)

// solveAccounting forms F, H and R from the reader. With strict, a missing
// term leaves the bracket without a value. Without it (legacy), the terms an
// old schema lacks are replaced and named. deltaU is nil when no census
// supplied U.
func solveAccounting(a *exactAccounting, read termReader, deltaU *int64, strict bool) {
	a.MissingTerms = []string{}
	a.Terms = statDeltas{}
	get := func(name string) (int64, bool, error) {
		v, ok, err := read(name)
		if err == nil && ok {
			a.Terms[name] = v
		}
		return v, ok, err
	}
	need := func(name string) (int64, bool) {
		v, ok, err := get(name)
		if err != nil {
			a.noInputs(err.Error())
			return 0, false
		}
		if !ok {
			a.noInputs(fmt.Sprintf("term %s is missing", name))
			return 0, false
		}
		return v, true
	}
	// soft reads a term that a legacy report may lack: 0 and named when it
	// does, a missing-input failure under strict.
	soft := func(name, label string) (int64, bool) {
		v, ok, err := get(name)
		if err != nil {
			a.noInputs(err.Error())
			return 0, false
		}
		if !ok {
			if strict {
				a.noInputs(fmt.Sprintf("term %s is missing", name))
				return 0, false
			}
			a.MissingTerms = append(a.MissingTerms, label)
			return 0, true
		}
		return v, true
	}

	started, ok := need(statStartedEmitted)
	if !ok {
		return
	}
	reserveFailed, ok := soft(statStartedReserveFail, missingStartedReserve)
	if !ok {
		return
	}
	if len(a.MissingTerms) > 0 { // legacy: the ring total stands in for the split
		total, present, err := get(statRingReserveFailed)
		if err != nil || !present {
			a.noInputs("neither started_reserve_failed nor ring_reserve_failed is present")
			return
		}
		reserveFailed = total
	}
	insertOK, ok := need(statInsertOK)
	if !ok {
		return
	}
	insertFail, ok := need(statInsertFail)
	if !ok {
		return
	}
	emitted, ok := need(statOutcomeEmitted)
	if !ok {
		return
	}
	dropped, ok := soft(statOutcomeDropped, statOutcomeDropped)
	if !ok {
		return
	}
	lost, ok := soft(statStaleOutcomeLost, statStaleOutcomeLost)
	if !ok {
		return
	}
	e2big, ok := soft(statInsertFailE2big, statInsertFailE2big)
	if !ok {
		return
	}
	var du int64
	if deltaU != nil {
		du = *deltaU
		a.Terms[termU] = du
	} else if strict {
		a.noInputs("census unclaimed count U is missing")
		return
	} else {
		a.MissingTerms = append(a.MissingTerms, termU)
	}

	f := started + reserveFailed
	h := f - insertOK - insertFail
	r := f - emitted - dropped - lost - du - e2big
	a.F, a.H, a.R = &f, &h, &r
	if len(a.MissingTerms) > 0 {
		a.UpperBound = true
		a.Label = fmt.Sprintf("upper bound, missing: [%s]", strings.Join(a.MissingTerms, ", "))
	}
	switch {
	case r != 0:
		a.Verdict = accountingVerdictResid
	case len(a.MissingTerms) > 0:
		a.Verdict = accountingVerdictNoData
		a.Reason = "R = 0 but terms are missing, so exactness is not shown"
	default:
		a.Verdict = accountingVerdictZero
	}
}

// censusAccounting forms H and R from a pre and post census. It reads only
// the counters the censuses validated. A missing, errored or unstable census,
// or one whose counters violate a sum identity, gives no value.
func censusAccounting(pre, post *censusRecord) exactAccounting {
	a := exactAccounting{Source: accountingSourceCensus, MissingTerms: []string{}}
	a.CensusPreStatus, a.CensusPostStatus = censusStatusOf(pre), censusStatusOf(post)
	fillCensusFacts(&a, pre, post)
	for _, c := range []struct {
		name string
		rec  *censusRecord
	}{{"pre", pre}, {"post", post}} {
		if why := c.rec.unusableReason(); why != "" {
			a.noInputs(fmt.Sprintf("census %s: %s", c.name, why))
			return a
		}
	}
	read := func(name string) (int64, bool, error) {
		p, okP := pre.Counters[name]
		q, okQ := post.Counters[name]
		if !okP || !okQ {
			return 0, false, nil
		}
		if q < p {
			return 0, false, fmt.Errorf("census counter %s went down (%d to %d): the daemon restarted between the censuses", name, p, q)
		}
		return int64(q - p), true, nil
	}
	du := int64(post.Unclaimed) - int64(pre.Unclaimed)
	solveAccounting(&a, read, &du, true)
	return a
}

// legacyAccounting computes the bracket from an old-schema report's /metrics
// counters (keys prefixed bpf_). Terms the old schema lacks are 0 and named,
// so the result is an upper bound whenever any is missing.
func legacyAccounting(pre, post map[string]uint64) exactAccounting {
	a := exactAccounting{Source: accountingSourceLegacy, MissingTerms: []string{}}
	read := func(name string) (int64, bool, error) {
		p, okP := pre[metricsStatPrefix+name]
		q, okQ := post[metricsStatPrefix+name]
		if !okP || !okQ {
			return 0, false, nil
		}
		if q < p {
			return 0, false, fmt.Errorf("counter %s went down (%d to %d)", metricsStatPrefix+name, p, q)
		}
		return int64(q - p), true, nil
	}
	solveAccounting(&a, read, nil, false)
	return a
}

func censusStatusOf(c *censusRecord) string {
	if c == nil {
		return censusStatusNotTaken
	}
	return c.Status
}

// fillCensusFacts copies U, total and occupancy from whichever censuses
// carry them. Occupancy is signed: insert_ok - delete_ok from the census's
// own counters.
func fillCensusFacts(a *exactAccounting, pre, post *censusRecord) {
	one := func(c *censusRecord) (u, total *uint64, occ *int64) {
		if c == nil || c.Status != censusStatusOK {
			return nil, nil, nil
		}
		uu, tt := c.Unclaimed, c.Total
		u, total = &uu, &tt
		ok, okIns := c.Counters[statInsertOK]
		del, okDel := c.Counters[statMetadataDeleteOK]
		if okIns && okDel {
			o := int64(ok) - int64(del)
			occ = &o
		}
		return u, total, occ
	}
	a.UnclaimedPre, a.TotalPre, a.OccupancyPre = one(pre)
	a.UnclaimedPost, a.TotalPost, a.OccupancyPost = one(post)
}
