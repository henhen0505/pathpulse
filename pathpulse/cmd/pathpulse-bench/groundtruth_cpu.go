package main

// Ground truth for a CPU block (observer off, default 5 s window): the edge
// stats of EVERY completed aggregator window of the arm, summed per edge key,
// checked against the generator's own counts. There is no live tap and no
// window change.
//
// This file is the checking half only. It takes the arm's windows as input.
// The daemon keeps no history of completed windows and /api/v1/top answers
// from the window in progress, so nothing in the bench can produce that input
// for a claim-configuration arm yet (see the runbook, "Generator ground
// truth"). The one path the daemon has, the collector batch output, needs
// --collector-url, which a claim run must not set.
//
// Checks, with the arm's identity (comm, and tgid where the pid namespace
// makes it checkable):
//
//	foreign identity   an edge to the target under another comm or tgid
//	failed             generator edges report Failed == 0 (every dial succeeded)
//	count completeness sum(generator Established) == arm successes and
//	                   sum(generator Attempts) == arm attempts that reached
//	                   connect(2), exactly: every counted loss is 0 in a block

import (
	"fmt"
	"slices"
	"strings"

	"pathpulse/internal/aggregate"
)

// gtEdge is one edge of one window.
type gtEdge struct {
	TGID                          uint32
	Command, DestAddr             string
	DestPort                      uint16
	Attempts, Established, Failed uint64
}

// edgesFromTop reads the edges of a /api/v1/top body.
func edgesFromTop(top topResponse) []gtEdge {
	out := make([]gtEdge, 0, len(top.Ranked))
	for _, e := range top.Ranked {
		out = append(out, gtEdge{
			TGID: e.Key.TGID, Command: e.Key.Command, DestAddr: e.Key.DestinationAddr, DestPort: e.Key.DestinationPort,
			Attempts: e.Stats.Attempts, Established: e.Stats.Established, Failed: e.Stats.Failed,
		})
	}
	return out
}

// edgeStatsKey is the part of aggregate.EdgeKey the bench distinguishes edges
// by: identity and destination (cgroup and family do not change what a window
// sum means here).
type edgeStatsKey struct {
	TGID    uint32
	Command string
	Dest    string
}

// sumEdgeWindows sums the windows' edges per (tgid, comm, destination).
func sumEdgeWindows(windows [][]gtEdge) map[edgeStatsKey]aggregate.EdgeStats {
	out := map[edgeStatsKey]aggregate.EdgeStats{}
	for _, w := range windows {
		for _, e := range w {
			k := edgeStatsKey{TGID: e.TGID, Command: e.Command, Dest: fmt.Sprintf("%s:%d", e.DestAddr, e.DestPort)}
			s := out[k]
			s.Attempts += e.Attempts
			s.Established += e.Established
			s.Failed += e.Failed
			out[k] = s
		}
	}
	return out
}

// Reasons a CPU-block ground-truth result has missing inputs.
const gtMissNoWindows = "no_completed_windows"

// cpuBlockInput is one arm.
type cpuBlockInput struct {
	// Windows is every window of the arm, the one in progress at its end
	// included.
	Windows [][]gtEdge
	Comm    string
	TGID    uint32
	PIDNS   pidNSCheck
	// Targets are the generator's "ip:port" destinations.
	Targets map[string]bool
	// ExpectedAttempts is the arm's attempts less its pre-connect errors (the
	// connect hook never saw those); ExpectedSuccesses its dials that returned
	// no error.
	ExpectedAttempts, ExpectedSuccesses uint64
}

// cpuBlockGroundTruth is the ground_truth section of a CPU arm.
type cpuBlockGroundTruth struct {
	Status        string   `json:"status"`
	InputsMissing []string `json:"inputs_missing"`
	Failures      []string `json:"failures"`

	PIDNamespace pidNSCheck `json:"pid_namespace"`
	TGIDChecked  bool       `json:"tgid_checked"`

	WindowsSummed         int       `json:"windows_summed"`
	ForeignEdges          uint64    `json:"foreign_identity_edges"`
	ForeignExamples       []gtEdgeX `json:"foreign_identity_examples"`
	GeneratorEdges        int       `json:"generator_edges"`
	GeneratorFailed       uint64    `json:"generator_failed"`
	GeneratorEstablished  uint64    `json:"generator_established"`
	ExpectedSuccesses     uint64    `json:"expected_successes"`
	EstablishedMatches    bool      `json:"established_matches_successes"`
	GeneratorAttempts     uint64    `json:"generator_attempts"`
	ExpectedAttempts      uint64    `json:"expected_attempts"`
	AttemptsMatch         bool      `json:"attempts_match"`
	GeneratorEdgeExamples []gtEdgeX `json:"generator_edges_listed"`
}

// gtEdgeX is an edge for a report's capped lists.
type gtEdgeX struct {
	TGID        uint32 `json:"tgid"`
	Command     string `json:"command"`
	Destination string `json:"destination"`
	Attempts    uint64 `json:"attempts"`
	Established uint64 `json:"established"`
	Failed      uint64 `json:"failed"`
}

// checkCPUBlock sums the arm's windows and runs the checks. fail needs a failed
// check; with none, a missing input makes it inputs_missing.
func checkCPUBlock(in cpuBlockInput) cpuBlockGroundTruth {
	res := cpuBlockGroundTruth{
		InputsMissing: []string{}, Failures: []string{}, PIDNamespace: in.PIDNS, TGIDChecked: in.PIDNS.tgidUsable(),
		WindowsSummed: len(in.Windows), ForeignExamples: []gtEdgeX{}, GeneratorEdgeExamples: []gtEdgeX{},
		ExpectedSuccesses: in.ExpectedSuccesses, ExpectedAttempts: in.ExpectedAttempts,
	}
	if len(in.Windows) == 0 {
		res.InputsMissing = append(res.InputsMissing, gtMissNoWindows)
	}
	if !in.PIDNS.tgidUsable() {
		res.InputsMissing = append(res.InputsMissing, gtMissPIDNamespace)
	}
	sums := sumEdgeWindows(in.Windows)
	keys := make([]edgeStatsKey, 0, len(sums))
	for k := range sums {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b edgeStatsKey) int {
		if a.Command != b.Command {
			return strings.Compare(a.Command, b.Command)
		}
		if a.Dest != b.Dest {
			return strings.Compare(a.Dest, b.Dest)
		}
		return int(a.TGID) - int(b.TGID)
	})
	for _, k := range keys {
		if !in.Targets[k.Dest] {
			continue
		}
		s := sums[k]
		x := gtEdgeX{TGID: k.TGID, Command: k.Command, Destination: k.Dest, Attempts: s.Attempts, Established: s.Established, Failed: s.Failed}
		sameIdentity := k.Command == in.Comm && (!in.PIDNS.tgidUsable() || k.TGID == in.TGID)
		if !sameIdentity {
			res.ForeignEdges++
			if len(res.ForeignExamples) < gtExampleCap {
				res.ForeignExamples = append(res.ForeignExamples, x)
			}
			continue
		}
		res.GeneratorEdges++
		res.GeneratorFailed += s.Failed
		res.GeneratorEstablished += s.Established
		res.GeneratorAttempts += s.Attempts
		if len(res.GeneratorEdgeExamples) < gtExampleCap {
			res.GeneratorEdgeExamples = append(res.GeneratorEdgeExamples, x)
		}
	}
	res.EstablishedMatches = res.GeneratorEstablished == in.ExpectedSuccesses
	res.AttemptsMatch = res.GeneratorAttempts == in.ExpectedAttempts

	if res.ForeignEdges > 0 {
		res.Failures = append(res.Failures, "foreign_identity_edges")
	}
	if res.GeneratorFailed != 0 {
		res.Failures = append(res.Failures, "generator_failed_nonzero")
	}
	// Totals over a run with no windows are not evidence of anything.
	if len(in.Windows) > 0 {
		if !res.EstablishedMatches {
			res.Failures = append(res.Failures, "established_count_mismatch")
		}
		if !res.AttemptsMatch {
			res.Failures = append(res.Failures, "attempts_count_mismatch")
		}
	}
	switch {
	case len(res.Failures) > 0:
		res.Status = gtFail
	case len(res.InputsMissing) > 0:
		res.Status = gtInputsMissing
	default:
		res.Status = gtPass
	}
	return res
}
