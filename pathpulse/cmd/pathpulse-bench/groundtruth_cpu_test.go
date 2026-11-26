package main

import (
	"slices"
	"testing"

	"pathpulse/internal/aggregate"
)

var cpuTargets = map[string]bool{"127.0.0.1:9000": true}

func genEdge(attempts, established, failed uint64) gtEdge {
	return gtEdge{TGID: gtTestTGID, Command: gtTestComm, DestAddr: "127.0.0.1", DestPort: 9000, Attempts: attempts, Established: established, Failed: failed}
}

func cpuInput(windows ...[]gtEdge) cpuBlockInput {
	return cpuBlockInput{
		Windows: windows, Comm: gtTestComm, TGID: gtTestTGID, PIDNS: pidNSCheck{Status: pidNSInit},
		Targets: cpuTargets, ExpectedAttempts: 600, ExpectedSuccesses: 600,
	}
}

func TestSumEdgeWindows(t *testing.T) {
	other := gtEdge{TGID: 9, Command: "curl", DestAddr: "10.0.0.1", DestPort: 80, Attempts: 5}
	sums := sumEdgeWindows([][]gtEdge{
		{genEdge(100, 100, 0), other},
		{genEdge(250, 250, 0)},
		{genEdge(250, 250, 0), other},
	})
	g := sums[edgeStatsKey{TGID: gtTestTGID, Command: gtTestComm, Dest: "127.0.0.1:9000"}]
	if g.Attempts != 600 || g.Established != 600 || g.Failed != 0 {
		t.Fatalf("generator sum = %+v", g)
	}
	if c := sums[edgeStatsKey{TGID: 9, Command: "curl", Dest: "10.0.0.1:80"}]; c.Attempts != 10 {
		t.Fatalf("other sum = %+v", c)
	}
}

func TestCPUBlockSumsEveryWindow(t *testing.T) {
	// 600 dials spread over three windows: the sum is the arm, no one window is.
	res := checkCPUBlock(cpuInput([]gtEdge{genEdge(100, 100, 0)}, []gtEdge{genEdge(250, 250, 0)}, []gtEdge{genEdge(250, 250, 0)}))
	if res.Status != gtPass || res.WindowsSummed != 3 || res.GeneratorEstablished != 600 || res.GeneratorAttempts != 600 {
		t.Fatalf("result = %+v", res)
	}
	// A window the sum misses is a count mismatch, not a quiet pass.
	res = checkCPUBlock(cpuInput([]gtEdge{genEdge(100, 100, 0)}, []gtEdge{genEdge(250, 250, 0)}))
	if res.Status != gtFail || !slices.Contains(res.Failures, "established_count_mismatch") || !slices.Contains(res.Failures, "attempts_count_mismatch") {
		t.Fatalf("missing window: status %s failures %v", res.Status, res.Failures)
	}
}

func TestCPUBlockCountCompleteness(t *testing.T) {
	in := cpuInput([]gtEdge{genEdge(600, 599, 0)})
	res := checkCPUBlock(in)
	if res.Status != gtFail || !slices.Contains(res.Failures, "established_count_mismatch") || res.AttemptsMatch != true || res.EstablishedMatches {
		t.Fatalf("one outcome short: %+v", res)
	}
	res = checkCPUBlock(cpuInput([]gtEdge{genEdge(601, 600, 0)}))
	if res.Status != gtFail || !slices.Contains(res.Failures, "attempts_count_mismatch") {
		t.Fatalf("one extra attempt: %+v", res)
	}
}

func TestCPUBlockFailedAndForeignEdges(t *testing.T) {
	res := checkCPUBlock(cpuInput([]gtEdge{genEdge(600, 600, 2)}))
	if res.Status != gtFail || !slices.Contains(res.Failures, "generator_failed_nonzero") || res.GeneratorFailed != 2 {
		t.Fatalf("failed: %+v", res)
	}

	foreign := gtEdge{TGID: 77, Command: "nginx", DestAddr: "127.0.0.1", DestPort: 9000, Attempts: 3, Established: 3}
	res = checkCPUBlock(cpuInput([]gtEdge{genEdge(600, 600, 0), foreign}))
	if res.Status != gtFail || res.ForeignEdges != 1 || len(res.ForeignExamples) != 1 || res.ForeignExamples[0].Command != "nginx" {
		t.Fatalf("foreign comm: %+v", res)
	}
	if res.GeneratorAttempts != 600 {
		t.Fatalf("a foreign edge was counted as the generator's: %+v", res)
	}

	sameCommOtherTGID := gtEdge{TGID: 77, Command: gtTestComm, DestAddr: "127.0.0.1", DestPort: 9000, Attempts: 3, Established: 3}
	res = checkCPUBlock(cpuInput([]gtEdge{genEdge(600, 600, 0), sameCommOtherTGID}))
	if res.Status != gtFail || res.ForeignEdges != 1 {
		t.Fatalf("foreign tgid: %+v", res)
	}

	elsewhere := gtEdge{TGID: 77, Command: "nginx", DestAddr: "10.0.0.1", DestPort: 80, Attempts: 99, Failed: 9}
	if res := checkCPUBlock(cpuInput([]gtEdge{genEdge(600, 600, 0), elsewhere})); res.Status != gtPass {
		t.Fatalf("an edge to another destination failed the arm: %+v", res)
	}
}

func TestCPUBlockInputsMissing(t *testing.T) {
	res := checkCPUBlock(cpuInput())
	if res.Status != gtInputsMissing || !slices.Contains(res.InputsMissing, gtMissNoWindows) || len(res.Failures) != 0 {
		t.Fatalf("no windows: %+v", res)
	}

	// A nested pid namespace: tgid is not compared, the comm check still runs.
	in := cpuInput([]gtEdge{{TGID: 777, Command: gtTestComm, DestAddr: "127.0.0.1", DestPort: 9000, Attempts: 600, Established: 600}})
	in.PIDNS = pidNSCheck{Status: pidNSNotInit}
	res = checkCPUBlock(in)
	if res.Status != gtInputsMissing || !slices.Contains(res.InputsMissing, gtMissPIDNamespace) || res.TGIDChecked {
		t.Fatalf("nested namespace: %+v", res)
	}
	in.Windows = append(in.Windows, []gtEdge{{TGID: 5, Command: "nginx", DestAddr: "127.0.0.1", DestPort: 9000, Attempts: 1}})
	if res := checkCPUBlock(in); res.Status != gtFail || res.ForeignEdges != 1 {
		t.Fatalf("foreign comm in a nested namespace: %+v", res)
	}
}

func TestEdgesFromTop(t *testing.T) {
	var top topResponse
	top.Ranked = []aggregate.RankedEdge{{
		Key:   aggregate.EdgeKey{TGID: 3, Command: "x", DestinationAddr: "1.2.3.4", DestinationPort: 5},
		Stats: aggregate.EdgeStats{Attempts: 7, Established: 6, Failed: 1},
	}}
	got := edgesFromTop(top)
	want := gtEdge{TGID: 3, Command: "x", DestAddr: "1.2.3.4", DestPort: 5, Attempts: 7, Established: 6, Failed: 1}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("edges = %+v", got)
	}
}
