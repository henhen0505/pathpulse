package main

// Ground truth for a CPU block (observer off, default 5 s window): the edge
// stats of EVERY completed aggregator window of the arm, summed per edge key,
// checked against the generator's own counts. There is no live tap and no
// window change.
//
// This file is the checking half. It takes the arm's windows as input;
// groundtruth_cpu_history.go gets them from the daemon's window history (see
// the runbook, "Generator ground truth").
//
// The generator counts C, the connect(2) calls its dialer made (in its Control
// hook), and S, the dials that succeeded; X = C - S failed. Checks, with the
// arm's identity (comm, and tgid where the pid namespace makes it checkable):
//
//	foreign identity   an edge to the target under another comm or tgid
//	overcounts         the generator's edge sums A (attempts), E (established)
//	                   and F (failed) must not exceed C, S and X: the agent
//	                   cannot see more than the generator made
//
// That the agent saw as many as the generator made is not decided here: the
// agent-gate mapper covers C - A, S - E and X - F with the bracket's counted
// losses (gtCompleteness).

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
const (
	gtMissNoWindows    = "no_completed_windows"
	gtMissEdgeOverflow = "edge_cardinality_overflow"
)

// Failures of a CPU-block ground-truth result.
const (
	gtFailForeignEdges         = "foreign_identity_edges"
	gtFailAttemptsOvercount    = "attempts_overcount"
	gtFailEstablishedOvercount = "established_overcount"
	gtFailFailedOvercount      = "failed_overcount"
)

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
	// ConnectCalls is C, the connect(2) calls the arm's dialer made, and
	// Successes is S, its dials that returned no error.
	ConnectCalls, Successes uint64
}

// cpuBlockGroundTruth is the ground_truth section of a CPU arm.
type cpuBlockGroundTruth struct {
	Status        string   `json:"status"`
	InputsMissing []string `json:"inputs_missing"`
	Failures      []string `json:"failures"`

	PIDNamespace pidNSCheck `json:"pid_namespace"`
	TGIDChecked  bool       `json:"tgid_checked"`

	WindowsSummed   int       `json:"windows_summed"`
	ForeignEdges    uint64    `json:"foreign_identity_edges"`
	ForeignExamples []gtEdgeX `json:"foreign_identity_examples"`
	GeneratorEdges  int       `json:"generator_edges"`
	// ConnectCalls is C, Successes is S and FailedConnects is X = C - S.
	ConnectCalls   uint64 `json:"connect_calls"`
	Successes      uint64 `json:"successes"`
	FailedConnects uint64 `json:"failed_connects"`
	// GeneratorAttempts, GeneratorEstablished and GeneratorFailed are the
	// generator's edge sums A, E and F over the arm's windows.
	GeneratorAttempts     uint64    `json:"generator_attempts"`
	GeneratorEstablished  uint64    `json:"generator_established"`
	GeneratorFailed       uint64    `json:"generator_failed"`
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
		ConnectCalls: in.ConnectCalls, Successes: in.Successes,
	}
	// More successes than connect calls means a dial path the generator does
	// not count. X = C - S has no meaning then, and the check that reads it is
	// skipped.
	consistent := in.Successes <= in.ConnectCalls
	if consistent {
		res.FailedConnects = in.ConnectCalls - in.Successes
	} else {
		res.InputsMissing = append(res.InputsMissing, gtMissCountsInconsist)
	}
	if in.ConnectCalls == 0 || in.Successes == 0 {
		res.InputsMissing = append(res.InputsMissing, gtMissNoLoad)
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

	if res.ForeignEdges > 0 {
		res.Failures = append(res.Failures, gtFailForeignEdges)
	}
	if res.GeneratorAttempts > in.ConnectCalls {
		res.Failures = append(res.Failures, gtFailAttemptsOvercount)
	}
	if res.GeneratorEstablished > in.Successes {
		res.Failures = append(res.Failures, gtFailEstablishedOvercount)
	}
	if consistent && res.GeneratorFailed > res.FailedConnects {
		res.Failures = append(res.Failures, gtFailFailedOvercount)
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
