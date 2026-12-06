package main

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

const (
	gtTestComm = "pathpulse-bench"
	gtTestTGID = 4242
)

var (
	gtLoop   = [4]byte{127, 0, 0, 1}
	gtTarget = gtEndpoint{Addr: gtLoop, Port: 9000}
	gtOther  = gtEndpoint{Addr: [4]byte{127, 0, 0, 2}, Port: 9000}
	gtDaemon = gtEndpoint{Addr: gtLoop, Port: 7780}
	// gtTIDs is the thread pool of the generator: a few goroutine threads, so
	// events of different connects share a tid and only the start time tells
	// them apart.
	gtTIDs = [4]uint32{7, 8, 9, 10}
)

// gtFix builds a synthetic dial list and event stream in the shape the agent
// emits: a started event has no source address (0.0.0.0:0) and its
// observed_at_ns is the connect_start_ns every later event of the connect
// carries, and an outcome or retransmit has the real source port.
type gtFix struct {
	t      *testing.T
	dials  []dialRecord
	events []gtEvent
	strs   *gtStrings
	// targets are the generator's destinations (gtTarget by default).
	targets []gtEndpoint
	// extraCalls are connect calls beyond one per recorded dial (failed dials
	// and redials); dialErrors the dials Go reported as failed.
	extraCalls, dialErrors uint64
	daemon                 *gtEndpoint
	benchConnects          uint64
	// failed are the windows of the failed dials, failedTruncated whether more
	// failed than were kept.
	failed          []failedDial
	failedTruncated bool
}

func newGTFix(t *testing.T) *gtFix {
	t.Helper()
	return &gtFix{t: t, strs: newGTStrings(), targets: []gtEndpoint{gtTarget}}
}

// dial adds a successful dial from 127.0.0.1:port over [start, end] to the first target.
func (f *gtFix) dial(port uint16, start, end uint64) int {
	return f.dialTo(port, start, end, 0)
}

func (f *gtFix) dialTo(port uint16, start, end uint64, dest uint16) int {
	f.dials = append(f.dials, dialRecord{StartNS: start, EndNS: end, Addr: gtLoop, Port: port, Dest: dest})
	return len(f.dials) - 1
}

// add appends an event. A started event must have no source: the fixtures
// cannot encode a stream the agent never produces.
func (f *gtFix) add(kind uint8, comm, outcome string, tgid, tid uint32, src, dst gtEndpoint, start uint64, old uint8) {
	f.t.Helper()
	if kind == gtKindStarted && src != (gtEndpoint{}) {
		f.t.Fatalf("a started event has no source address, fixture gave %v", src)
	}
	if kind != gtKindStarted && src.Port == 0 && outcome != gtOutcomeSetupError {
		f.t.Fatalf("an outcome or retransmit carries its real port, fixture gave %v", src)
	}
	f.events = append(f.events, gtEvent{
		StartNS: start, TGID: tgid, TID: tid, Src: src, Dst: dst,
		Comm: f.strs.id(comm), Outcome: f.strs.id(outcome), Kind: kind, OldState: old,
	})
}

func from(port uint16) gtEndpoint { return gtEndpoint{Addr: gtLoop, Port: port} }

func tidFor(port uint16) uint32 { return gtTIDs[int(port)%len(gtTIDs)] }

// started adds the generator's started event for the connect that began at at.
func (f *gtFix) started(tid uint32, at uint64, dst gtEndpoint) {
	f.t.Helper()
	f.add(gtKindStarted, gtTestComm, "", gtTestTGID, tid, gtEndpoint{}, dst, at, 0)
}

// outcome adds the generator's outcome for the connect that began at at.
func (f *gtFix) outcome(name string, tid uint32, port uint16, dst gtEndpoint, at uint64) {
	f.t.Helper()
	old := uint8(tcpSynSentState)
	if name == gtOutcomeSetupError {
		old = 0
	}
	f.add(gtKindOutcome, gtTestComm, name, gtTestTGID, tid, from(port), dst, at, old)
}

func (f *gtFix) retransmit(tid uint32, port uint16, dst gtEndpoint, at uint64) {
	f.t.Helper()
	f.add(gtKindRetransmit, gtTestComm, "", gtTestTGID, tid, from(port), dst, at, 0)
}

// pair adds a started and an established outcome for a dial of the generator.
func (f *gtFix) pair(port uint16, at uint64) {
	f.t.Helper()
	tid := tidFor(port)
	f.started(tid, at, gtTarget)
	f.outcome(gtOutcomeEstablished, tid, port, gtTarget, at)
}

// okDial is a dial with its pair: the window brackets at.
func (f *gtFix) okDial(port uint16, at uint64) {
	f.t.Helper()
	f.dial(port, at-5, at+20)
	f.pair(port, at)
}

// failedDial adds a dial Go reported as failed: its last connect(2) ran over
// [start, end] to target dest. It counts as a dial error and a connect call.
func (f *gtFix) failedDial(start, end uint64, dest uint16) {
	f.failed = append(f.failed, failedDial{StartNS: start, EndNS: end, Dest: dest})
	f.extraCalls++
	f.dialErrors++
}

func (f *gtFix) input(checkable bool) gtJoinInput {
	return gtJoinInput{
		Dials: f.dials, Events: f.events, Strings: f.strs, Targets: f.targets,
		GenComm: gtTestComm, GenTGID: gtTestTGID, TGIDCheckable: checkable,
		Daemon: f.daemon, ConnectCalls: uint64(len(f.dials)) + f.extraCalls, Successes: uint64(len(f.dials)),
		BenchConnects: f.benchConnects, DialErrors: f.dialErrors,
		Failed: f.failed, FailedTruncated: f.failedTruncated,
	}
}

func (f *gtFix) run(initNS bool) gtRun {
	pre, post := map[string]uint64{"go_live_subscriber_drops": 0}, map[string]uint64{"go_live_subscriber_drops": 0}
	ns := pidNSCheck{Status: pidNSInit, Namespace: initPIDNamespace}
	if !initNS {
		ns = pidNSCheck{Status: pidNSNotInit, Namespace: "pid:[4026532221]"}
	}
	zero := int64(0)
	return gtRun{
		Dials: f.dials, DialCap: 100, ConnectCalls: uint64(len(f.dials)) + f.extraCalls, Successes: uint64(len(f.dials)),
		DialErrors: f.dialErrors, FailedDials: f.failed, FailedTruncated: f.failedTruncated, Events: f.events, Strings: f.strs,
		EventsTotal: uint64(len(f.events)), QuietReached: true, GenComm: gtTestComm, GenTGID: gtTestTGID,
		PIDNS: ns, Targets: f.targets, Daemon: f.daemon, BenchConnects: f.benchConnects,
		Drops: &zero, MetricsPre: pre, MetricsPost: post, Drained: true,
	}
}

func hasFailure(res groundTruthResult, name string) bool { return slices.Contains(res.Failures, name) }

// A clean run has source-less started events, as the agent emits them: every
// started event links to its outcome by (tid, connect start), and nothing is
// misattributed.
func TestJoinSourcelessStartedEvents(t *testing.T) {
	f := newGTFix(t)
	for i := uint16(0); i < 50; i++ {
		f.okDial(40000+i, 1000+uint64(i)*100)
	}
	j := joinGroundTruth(f.input(true))
	if j.StartedEvents != 50 || j.StartedLinked != 50 || j.StartedUnlinked != 0 || j.OutcomesUnlinked != 0 || j.NeitherEvent != 0 || j.EstablishedMatchedDial != 50 {
		t.Fatalf("join = %+v", j)
	}
	if j.Misattributed != 0 || j.Misclassified != 0 || j.OneToOneViolations != 0 || j.EventsIgnored != 0 || j.EstablishedNotFromSynSent != 0 {
		t.Fatalf("clean run flagged: %+v", j)
	}
	res := evaluateGroundTruth(f.run(true))
	if res.Status != gtPass || len(res.Failures) != 0 || len(res.InputsMissing) != 0 {
		t.Fatalf("status %s failures %v missing %v", res.Status, res.Failures, res.InputsMissing)
	}
	if res.ConnectCalls != 50 || res.DialSuccesses != 50 || res.StartedLinked != 50 {
		t.Fatalf("P, C and S should agree: %+v", res)
	}
}

func TestJoinSourcePortReuse(t *testing.T) {
	f := newGTFix(t)
	// The same port, twice, in distinct windows: each outcome joins its own dial.
	f.okDial(41000, 150)
	f.okDial(41000, 550)
	j := joinGroundTruth(f.input(true))
	if j.EstablishedMatchedDial != 2 || j.OneToOneViolations != 0 || j.Misattributed != 0 {
		t.Fatalf("port reuse join = %+v", j)
	}

	// An established outcome between the windows has no containing dial.
	f.pair(41000, 350)
	j = joinGroundTruth(f.input(true))
	if j.Misattributed != 1 || j.MisattributedByReason["no_containing_dial"] != 1 {
		t.Fatalf("an event between the windows: %+v", j)
	}
	if len(j.MisattributedExamples) != 1 || j.MisattributedExamples[0].StartNS != 350 {
		t.Fatalf("examples = %+v", j.MisattributedExamples)
	}
}

func TestJoinIgnoresUnrelatedTraffic(t *testing.T) {
	f := newGTFix(t)
	f.okDial(42000, 150)
	// Another process, another port, another destination: not the generator's.
	f.add(gtKindStarted, "curl", "", 11, 11, gtEndpoint{}, gtEndpoint{Addr: [4]byte{10, 1, 1, 1}, Port: 443}, 160, 0)
	f.add(gtKindOutcome, "curl", gtOutcomeEstablished, 11, 11, from(55555), gtEndpoint{Addr: [4]byte{10, 1, 1, 1}, Port: 443}, 160, tcpSynSentState)
	j := joinGroundTruth(f.input(true))
	if j.EventsIgnored != 2 || j.Misattributed != 0 || j.ForeignTraffic != 0 {
		t.Fatalf("unrelated events: %+v", j)
	}
}

// A dial that timed out: the kernel gave up after its SYN retransmits, so there
// is a started event, an unknown_canceled outcome with the real port and a linked
// retransmit, and no dial record. It is a failure after connect returned.
func TestJoinTimedOutDial(t *testing.T) {
	f := newGTFix(t)
	f.okDial(40100, 1000)
	f.started(7, 2000, gtTarget)
	f.retransmit(7, 40101, gtTarget, 2000)
	f.outcome(gtOutcomeUnknownCanceled, 7, 40101, gtTarget, 2000)
	f.extraCalls, f.dialErrors = 1, 1
	j := joinGroundTruth(f.input(true))
	if j.PostConnectFailures != 1 || j.RetransmitsLinked != 1 || j.Misclassified != 0 || j.Misattributed != 0 {
		t.Fatalf("join = %+v", j)
	}
	if j.StartedLinked != 2 || j.StartedUnlinked != 0 || j.OutcomesUnlinked != 0 || j.NeitherEvent != 0 {
		t.Fatalf("every connect should be accounted for: %+v", j)
	}
	if res := evaluateGroundTruth(f.run(true)); res.Status != gtPass {
		t.Fatalf("status %s failures %v missing %v", res.Status, res.Failures, res.InputsMissing)
	}
}

func TestJoinRefusedDial(t *testing.T) {
	f := newGTFix(t)
	f.okDial(40200, 1000)
	f.started(8, 2000, gtTarget)
	f.outcome(gtOutcomeCloseError, 8, 40201, gtTarget, 2000)
	f.extraCalls, f.dialErrors = 1, 1
	j := joinGroundTruth(f.input(true))
	if j.PostConnectFailures != 1 || j.Misclassified != 0 || j.Misattributed != 0 {
		t.Fatalf("join = %+v", j)
	}
	if res := evaluateGroundTruth(f.run(true)); res.Status != gtPass {
		t.Fatalf("status %s failures %v missing %v", res.Status, res.Failures, res.InputsMissing)
	}
}

// A failed-looking outcome that source-joins a successful dial is the agent
// reporting a connect Go saw succeed as failed.
func TestJoinCloseErrorOnSuccessfulDial(t *testing.T) {
	f := newGTFix(t)
	f.dial(40300, 995, 1020)
	f.started(tidFor(40300), 1000, gtTarget)
	f.outcome(gtOutcomeCloseError, tidFor(40300), 40300, gtTarget, 1000)
	j := joinGroundTruth(f.input(true))
	if j.Misclassified != 1 || j.MisclassifiedByOutcome[gtOutcomeCloseError] != 1 || j.PostConnectFailures != 0 {
		t.Fatalf("join = %+v", j)
	}
	if len(j.MisclassifiedExamples) != 1 || j.MisclassifiedExamples[0].Reason != "outcome_close_error_on_successful_dial" {
		t.Fatalf("examples = %+v", j.MisclassifiedExamples)
	}
	if res := evaluateGroundTruth(f.run(true)); res.Status != gtFail || !hasFailure(res, gtFailMisclass) {
		t.Fatalf("status %s failures %v", res.Status, res.Failures)
	}
}

func TestJoinUnmatchedEstablished(t *testing.T) {
	build := func() *gtFix {
		f := newGTFix(t)
		f.okDial(40400, 1000)
		// An established outcome on a port no dial used: a second connect call.
		f.pair(40401, 2000)
		f.extraCalls = 1
		return f
	}

	// With dial records dropped the outcome may belong to one: inputs missing.
	f := build()
	r := f.run(true)
	r.Unrecorded, r.Successes = 1, r.Successes+1
	res := evaluateGroundTruth(r)
	if res.Status != gtInputsMissing || res.UnmatchedEstablished != 1 || res.Misattributed != 0 || !slices.Contains(res.InputsMissing, gtMissDialTruncated) {
		t.Fatalf("status %s unmatched %d misattributed %d missing %v", res.Status, res.UnmatchedEstablished, res.Misattributed, res.InputsMissing)
	}

	// With every dial recorded it is on no dial of the generator's.
	res = evaluateGroundTruth(build().run(true))
	if res.Status != gtFail || res.MisattributedByReason["no_containing_dial"] != 1 || !hasFailure(res, gtFailMisattribution) {
		t.Fatalf("status %s by reason %v", res.Status, res.MisattributedByReason)
	}
}

// Go redials a connect that failed at once (a setup_error from 127.0.0.1:0): one
// more connect call than dials, no dial error.
func TestJoinRedial(t *testing.T) {
	f := newGTFix(t)
	f.okDial(40500, 1000)
	f.started(9, 1500, gtTarget)
	f.outcome(gtOutcomeSetupError, 9, 0, gtTarget, 1500)
	f.extraCalls = 1
	j := joinGroundTruth(f.input(true))
	if j.SetupErrors != 1 || j.Misattributed != 0 || j.Misclassified != 0 {
		t.Fatalf("join = %+v", j)
	}
	if res := evaluateGroundTruth(f.run(true)); res.Status != gtPass {
		t.Fatalf("status %s failures %v missing %v", res.Status, res.Failures, res.InputsMissing)
	}
}

func TestJoinFailedAttemptOvercount(t *testing.T) {
	// Two dials, one fully lost and one phantom failure: C - S is 0 but a
	// setup_error with its started event was seen.
	f := newGTFix(t)
	f.okDial(40600, 1000)
	f.dial(40601, 2000, 2025)
	f.started(9, 1500, gtTarget)
	f.outcome(gtOutcomeSetupError, 9, 0, gtTarget, 1500)
	res := evaluateGroundTruth(f.run(true))
	if res.Status != gtFail || !hasFailure(res, gtFailFailedAttemptOvercount) || hasFailure(res, gtFailAttemptOvercount) {
		t.Fatalf("status %s failures %v neither %d", res.Status, res.Failures, res.NeitherEvent)
	}
}

// The pre-fix agent reported a started event's identity on a later outcome of
// the same thread: the outcome carries an older connect start on a new dial's
// port. It joins no dial, shares its started event with the older outcome, and
// leaves the new started event without one.
func TestJoinPreFixShape(t *testing.T) {
	f := newGTFix(t)
	f.okDial(41000, 150)
	f.dial(41001, 545, 570)
	f.started(tidFor(41000), 550, gtTarget)
	// An older started event's (tid, start) on the new dial's port.
	f.outcome(gtOutcomeEstablished, tidFor(41000), 41001, gtTarget, 150)
	j := joinGroundTruth(f.input(true))
	if j.MisattributedByReason["no_containing_dial"] != 1 || j.OneToOneByReason["started_has_several_outcomes"] != 1 {
		t.Fatalf("join = %+v", j)
	}
	if j.StartedUnlinked != 1 {
		t.Fatalf("the new started event should have no outcome: %+v", j)
	}
	if res := evaluateGroundTruth(f.run(true)); res.Status != gtFail || !hasFailure(res, gtFailMisattribution) || !hasFailure(res, gtFailOneToOne) {
		t.Fatalf("status %s failures %v", res.Status, res.Failures)
	}
}

func TestJoinStartedKeyDuplicate(t *testing.T) {
	f := newGTFix(t)
	f.okDial(41100, 150)
	f.started(tidFor(41100), 150, gtTarget)
	j := joinGroundTruth(f.input(true))
	if j.OneToOneByReason["started_key_duplicate"] != 1 || j.StartedEvents != 2 {
		t.Fatalf("join = %+v", j)
	}
	if res := evaluateGroundTruth(f.run(true)); res.Status != gtFail || !hasFailure(res, gtFailOneToOne) {
		t.Fatalf("status %s failures %v", res.Status, res.Failures)
	}
}

func TestJoinStartedOutcomeDisagree(t *testing.T) {
	f := newGTFix(t)
	f.targets = []gtEndpoint{gtTarget, gtOther}
	f.dialTo(41200, 145, 170, 1)
	f.started(7, 150, gtTarget)
	f.outcome(gtOutcomeEstablished, 7, 41200, gtOther, 150)
	j := joinGroundTruth(f.input(true))
	if j.MisattributedByReason["started_outcome_disagree"] != 1 || j.Misattributed != 1 {
		t.Fatalf("join = %+v", j)
	}
}

func TestJoinForeignIdentity(t *testing.T) {
	t.Run("foreign started event to a target", func(t *testing.T) {
		f := newGTFix(t)
		f.okDial(41300, 150)
		f.add(gtKindStarted, "nginx", "", 99, 5, gtEndpoint{}, gtTarget, 300, 0)
		res := evaluateGroundTruth(f.run(true))
		if res.Status != gtInputsMissing || !slices.Contains(res.InputsMissing, gtMissForeignTraffic) || res.Misattributed != 0 {
			t.Fatalf("status %s missing %v misattributed %d", res.Status, res.InputsMissing, res.Misattributed)
		}
	})
	t.Run("foreign outcome that joins a dial", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			comm   string
			tgid   uint32
			reason string
		}{{"another comm", "nginx", gtTestTGID, "comm"}, {"another tgid", gtTestComm, 999, "tgid"}} {
			t.Run(tc.name, func(t *testing.T) {
				f := newGTFix(t)
				f.dial(41301, 100, 200)
				f.add(gtKindOutcome, tc.comm, gtOutcomeEstablished, tc.tgid, 7, from(41301), gtTarget, 150, tcpSynSentState)
				res := evaluateGroundTruth(f.run(true))
				if res.Status != gtFail || res.MisattributedByReason[tc.reason] != 1 || slices.Contains(res.InputsMissing, gtMissForeignTraffic) {
					t.Fatalf("status %s by reason %v missing %v", res.Status, res.MisattributedByReason, res.InputsMissing)
				}
			})
		}
	})
	t.Run("foreign outcome that joins nothing", func(t *testing.T) {
		f := newGTFix(t)
		f.okDial(41302, 150)
		f.add(gtKindOutcome, "nginx", gtOutcomeEstablished, 99, 5, from(41399), gtTarget, 150, tcpSynSentState)
		res := evaluateGroundTruth(f.run(true))
		if res.Status != gtInputsMissing || !slices.Contains(res.InputsMissing, gtMissForeignTraffic) || res.Misattributed != 0 {
			t.Fatalf("status %s missing %v misattributed %d", res.Status, res.InputsMissing, res.Misattributed)
		}
	})
	t.Run("generator event to another destination", func(t *testing.T) {
		f := newGTFix(t)
		f.okDial(41303, 150)
		f.started(7, 400, gtOther)
		f.outcome(gtOutcomeEstablished, 7, 41390, gtOther, 400)
		j := joinGroundTruth(f.input(true))
		if j.MisattributedByReason["started_unexpected_destination"] != 1 || j.MisattributedByReason["outcome_unexpected_destination"] != 1 {
			t.Fatalf("join = %+v", j.MisattributedByReason)
		}
	})
}

func TestJoinRetransmits(t *testing.T) {
	f := newGTFix(t)
	f.targets = []gtEndpoint{gtTarget, gtOther}
	f.okDial(41400, 150)
	f.retransmit(tidFor(41400), 41400, gtTarget, 150)
	j := joinGroundTruth(f.input(true))
	if j.RetransmitsLinked != 1 || j.Misattributed != 0 {
		t.Fatalf("a linked retransmit: %+v", j)
	}

	// A retransmit that agrees with no started event in destination.
	f.retransmit(tidFor(41400), 41400, gtOther, 150)
	j = joinGroundTruth(f.input(true))
	if j.MisattributedByReason["retransmit_disagrees_with_started"] != 1 {
		t.Fatalf("a disagreeing retransmit: %+v", j.MisattributedByReason)
	}

	// A generator retransmit with no started event is counted, not a failure.
	f = newGTFix(t)
	f.okDial(41401, 150)
	f.retransmit(7, 41499, gtTarget, 999)
	res := evaluateGroundTruth(f.run(true))
	if res.RetransmitsUnlinked != 1 || res.Status != gtPass {
		t.Fatalf("status %s unlinked %d failures %v", res.Status, res.RetransmitsUnlinked, res.Failures)
	}
}

func TestJoinDaemonEndpoint(t *testing.T) {
	build := func(k uint64) *gtFix {
		f := newGTFix(t)
		f.okDial(41500, 150)
		f.daemon, f.benchConnects = &gtDaemon, k
		// The bench's own poll of the daemon: the generator's identity, its comm
		// and tgid, to the daemon's HTTP port.
		f.started(7, 300, gtDaemon)
		f.outcome(gtOutcomeEstablished, 7, 52000, gtDaemon, 300)
		return f
	}
	t.Run("excluded within K", func(t *testing.T) {
		res := evaluateGroundTruth(build(1).run(true))
		if res.Status != gtPass || res.ExcludedStarted != 1 || res.ExcludedOutcomes != 1 || res.StartedEvents != 1 {
			t.Fatalf("status %s failures %v excluded %d/%d started %d", res.Status, res.Failures, res.ExcludedStarted, res.ExcludedOutcomes, res.StartedEvents)
		}
		if res.DaemonEndpoint != gtDaemon.String() || res.BenchConnects != 1 {
			t.Fatalf("endpoint %q K %d", res.DaemonEndpoint, res.BenchConnects)
		}
	})
	t.Run("K too small", func(t *testing.T) {
		res := evaluateGroundTruth(build(0).run(true))
		if res.Status != gtFail || res.MisattributedByReason["daemon_endpoint_overcount"] != 1 || !hasFailure(res, gtFailMisattribution) {
			t.Fatalf("status %s by reason %v", res.Status, res.MisattributedByReason)
		}
	})
	t.Run("one HTTP dial with two connect calls", func(t *testing.T) {
		// Go redialed: two Control calls, so K is 2, and the agent saw two
		// started events and two outcomes (a setup_error, then the success).
		f := newGTFix(t)
		f.okDial(41501, 150)
		f.daemon, f.benchConnects = &gtDaemon, 2
		f.started(7, 300, gtDaemon)
		f.outcome(gtOutcomeSetupError, 7, 0, gtDaemon, 300)
		f.started(7, 310, gtDaemon)
		f.outcome(gtOutcomeEstablished, 7, 52001, gtDaemon, 310)
		res := evaluateGroundTruth(f.run(true))
		if res.Status != gtPass || res.ExcludedStarted != 2 || res.ExcludedOutcomes != 2 {
			t.Fatalf("status %s failures %v excluded %d/%d", res.Status, res.Failures, res.ExcludedStarted, res.ExcludedOutcomes)
		}
	})
	t.Run("a foreign identity at the endpoint is ignored", func(t *testing.T) {
		f := build(1)
		f.add(gtKindStarted, "curl", "", 12, 12, gtEndpoint{}, gtDaemon, 400, 0)
		f.add(gtKindOutcome, "curl", gtOutcomeEstablished, 12, 12, from(52002), gtDaemon, 400, tcpSynSentState)
		res := evaluateGroundTruth(f.run(true))
		if res.Status != gtPass || res.EventsIgnored != 2 || res.ExcludedStarted != 1 {
			t.Fatalf("status %s failures %v ignored %d excluded %d", res.Status, res.Failures, res.EventsIgnored, res.ExcludedStarted)
		}
	})
}

// With several target addresses a source port is shared between dials to
// different ones, and the destination tells the dials apart.
func TestJoinNumIPs(t *testing.T) {
	f := newGTFix(t)
	f.targets = []gtEndpoint{gtTarget, gtOther}
	f.dialTo(43000, 100, 300, 0)
	f.dialTo(43000, 200, 400, 1)
	f.started(7, 250, gtTarget)
	f.outcome(gtOutcomeEstablished, 7, 43000, gtTarget, 250)
	f.started(8, 260, gtOther)
	f.outcome(gtOutcomeEstablished, 8, 43000, gtOther, 260)
	j := joinGroundTruth(f.input(true))
	if j.EstablishedMatchedDial != 2 || j.OneToOneViolations != 0 || j.Misattributed != 0 {
		t.Fatalf("overlapping dials to different destinations: %+v", j)
	}

	// A failed attempt to .2 on the port of a successful dial to .1 is not that dial's.
	f = newGTFix(t)
	f.targets = []gtEndpoint{gtTarget, gtOther}
	f.dialTo(43001, 100, 200, 0)
	f.started(7, 150, gtTarget)
	f.outcome(gtOutcomeEstablished, 7, 43001, gtTarget, 150)
	f.started(8, 150, gtOther)
	f.outcome(gtOutcomeCloseError, 8, 43001, gtOther, 150)
	f.extraCalls, f.dialErrors = 1, 1
	j = joinGroundTruth(f.input(true))
	if j.PostConnectFailures != 1 || j.Misclassified != 0 || j.Misattributed != 0 {
		t.Fatalf("a failed attempt on a reused port: %+v", j)
	}
}

func TestJoinInternalInconsistencyIsMisclassified(t *testing.T) {
	f := newGTFix(t)
	f.okDial(44000, 150)
	f.started(7, 300, gtTarget)
	f.outcome("internal_inconsistency", 7, 44001, gtTarget, 300)
	res := evaluateGroundTruth(f.run(true))
	if res.Status != gtFail || !hasFailure(res, gtFailMisclass) || res.MisclassifiedByOutcome["internal_inconsistency"] != 1 {
		t.Fatalf("status %s failures %v", res.Status, res.Failures)
	}
}

// The kernel can establish a dial that Go reported as failed (a timeout racing
// the handshake): an established outcome with no dial that started inside a
// failed dial's window. It is its own failure, not misattribution.
func TestJoinEstablishedAfterDialError(t *testing.T) {
	f := newGTFix(t)
	f.okDial(44100, 150)
	f.pair(44101, 300)
	f.failedDial(280, 2280, 0)
	res := evaluateGroundTruth(f.run(true))
	if res.Status != gtFail || res.EstablishedAfterDialError != 1 || !hasFailure(res, gtFailEstablishedAfterDialError) {
		t.Fatalf("status %s failures %v", res.Status, res.Failures)
	}
	if res.Misattributed != 0 || hasFailure(res, gtFailMisattribution) {
		t.Fatalf("labelled as misattribution: %v", res.MisattributedByReason)
	}
	if res.FailedDialsRecorded != 1 || res.FailedDialsTruncated {
		t.Fatalf("failed dials recorded %d truncated %v", res.FailedDialsRecorded, res.FailedDialsTruncated)
	}
	// Without a dial error Go reported, the same outcome is on no dial.
	f.dialErrors = 0
	if res := evaluateGroundTruth(f.run(true)); res.EstablishedAfterDialError != 0 || res.MisattributedByReason["no_containing_dial"] != 1 {
		t.Fatalf("no dial error: %+v", res.MisattributedByReason)
	}
}

// The label has to be earned: a failed dial's window to the same destination
// for each event, and failed connects enough to account for them. Anything
// less and every candidate is on no dial of the generator's.
func TestJoinEstablishedAfterDialErrorIsBounded(t *testing.T) {
	cases := []struct {
		name  string
		build func(f *gtFix)
		ead   uint64
		noDia uint64
	}{
		{"one event in one failed window", func(f *gtFix) {
			f.pair(44101, 300)
			f.failedDial(280, 2280, 0)
		}, 1, 0},
		{"two events, one failed dial", func(f *gtFix) {
			f.pair(44101, 300)
			f.pair(44102, 320)
			f.failedDial(280, 2280, 0)
			f.extraCalls++ // the failed connects could account for both
		}, 0, 2},
		{"two events, two failed dials", func(f *gtFix) {
			f.pair(44101, 300)
			f.pair(44102, 320)
			f.failedDial(280, 2280, 0)
			f.failedDial(290, 2290, 0)
		}, 2, 0},
		{"event outside every failed window", func(f *gtFix) {
			f.pair(44101, 300)
			f.failedDial(900, 2900, 0)
		}, 0, 1},
		{"failed dial to another destination", func(f *gtFix) {
			f.targets = []gtEndpoint{gtTarget, gtOther}
			f.pair(44101, 300)
			f.failedDial(280, 2280, 1)
		}, 0, 1},
		{"failed connects already taken by failure outcomes", func(f *gtFix) {
			f.started(9, 1500, gtTarget)
			f.outcome(gtOutcomeSetupError, 9, 0, gtTarget, 1500)
			f.pair(44101, 300)
			f.failedDial(280, 2280, 0)
		}, 0, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newGTFix(t)
			f.okDial(44100, 150)
			c.build(f)
			j := joinGroundTruth(f.input(true))
			if j.EstablishedAfterDialError != c.ead || j.MisattributedByReason["no_containing_dial"] != c.noDia || j.Misattributed != c.noDia {
				t.Fatalf("ead %d misattributed %d by reason %v, want ead %d no_containing_dial %d", j.EstablishedAfterDialError, j.Misattributed, j.MisattributedByReason, c.ead, c.noDia)
			}
		})
	}
}

// The pre-fix shape with the older started event's only outcome: the stale
// outcome is its started event's one link, so a dial error elsewhere in the
// run must not turn it into established_after_dial_error.
func TestJoinPreFixShapeSingleLink(t *testing.T) {
	f := newGTFix(t)
	f.dial(41000, 145, 170)
	f.started(tidFor(41000), 150, gtTarget)
	f.dial(41001, 545, 570)
	f.started(tidFor(41001), 550, gtTarget)
	// The older connect's identity on the new dial's port.
	f.outcome(gtOutcomeEstablished, tidFor(41000), 41001, gtTarget, 150)
	f.failedDial(900, 2900, 0)
	res := evaluateGroundTruth(f.run(true))
	if res.EstablishedAfterDialError != 0 || res.MisattributedByReason["no_containing_dial"] != 1 || res.Status != gtFail || !hasFailure(res, gtFailMisattribution) {
		t.Fatalf("status %s ead %d by reason %v failures %v", res.Status, res.EstablishedAfterDialError, res.MisattributedByReason, res.Failures)
	}
}

// With the failed dials' windows cut short, a candidate cannot be judged.
func TestJoinEstablishedAfterDialErrorTruncated(t *testing.T) {
	f := newGTFix(t)
	f.okDial(44100, 150)
	f.pair(44101, 300)
	f.failedDial(280, 2280, 0)
	f.failedTruncated = true
	res := evaluateGroundTruth(f.run(true))
	if res.Status != gtInputsMissing || !slices.Contains(res.InputsMissing, gtMissFailedTrunc) || res.EstablishedUnchecked != 1 ||
		res.EstablishedAfterDialError != 0 || res.Misattributed != 0 || !res.FailedDialsTruncated {
		t.Fatalf("status %s missing %v unchecked %d ead %d misattributed %d", res.Status, res.InputsMissing, res.EstablishedUnchecked, res.EstablishedAfterDialError, res.Misattributed)
	}
	// A truncated record cannot excuse more outcomes than there were failed
	// connects: those fail whatever the missing windows held.
	h := newGTFix(t)
	h.okDial(44100, 150)
	h.started(9, 1500, gtTarget)
	h.outcome(gtOutcomeSetupError, 9, 0, gtTarget, 1500)
	h.pair(44101, 300)
	h.failedDial(280, 2280, 0)
	h.failedTruncated = true
	if res := evaluateGroundTruth(h.run(true)); res.Status != gtFail || res.EstablishedUnchecked != 0 ||
		res.MisattributedByReason["no_containing_dial"] != 1 {
		t.Fatalf("status %s unchecked %d misattributed by reason %v", res.Status, res.EstablishedUnchecked, res.MisattributedByReason)
	}
	// Truncation alone, with nothing to judge, costs nothing.
	g := newGTFix(t)
	g.okDial(44200, 150)
	g.failedDial(280, 2280, 0)
	g.failedTruncated = true
	if res := evaluateGroundTruth(g.run(true)); slices.Contains(res.InputsMissing, gtMissFailedTrunc) {
		t.Fatalf("missing %v with no candidate", res.InputsMissing)
	}
}

// The assignment of failed dials to events does not depend on the order the
// events are given in: the early event must not take the window the later
// one needs.
func TestFailedDialsCoverOrderIndependent(t *testing.T) {
	events := []gtEvent{{StartNS: 300, Dst: gtTarget}, {StartNS: 500, Dst: gtTarget}}
	failed := []failedDial{{StartNS: 250, EndNS: 600}, {StartNS: 250, EndNS: 350}}
	targets := []gtEndpoint{gtTarget}
	for _, order := range [][]int{{0, 1}, {1, 0}} {
		if !failedDialsCover(events, order, failed, targets) {
			t.Errorf("order %v: no assignment found", order)
		}
		if !failedDialsCover(events, order, []failedDial{failed[1], failed[0]}, targets) {
			t.Errorf("order %v, windows reversed: no assignment found", order)
		}
	}
	// No assignment exists: both events can only use the first window.
	if failedDialsCover(events, []int{0, 1}, []failedDial{failed[0], {StartNS: 100, EndNS: 200}}, targets) {
		t.Error("found an assignment that does not exist")
	}
	if failedDialsCover(events, []int{0, 1}, failed[:1], targets) {
		t.Error("two events covered by one failed dial")
	}
}

// An event with several reasons counts once in Misattributed, and each reason
// is still in the map.
func TestMisattributedCountsEachEventOnce(t *testing.T) {
	f := newGTFix(t)
	f.add(gtKindStarted, gtTestComm, "", 1, 7, gtEndpoint{}, gtTarget, 300, 0)
	// An outcome whose started event has another tgid and that joins no dial.
	f.add(gtKindOutcome, gtTestComm, gtOutcomeEstablished, 2, 7, from(45000), gtTarget, 300, tcpSynSentState)
	f.extraCalls = 1
	j := joinGroundTruth(f.input(false))
	if j.Misattributed != 1 || j.MisattributedByReason["started_outcome_disagree"] != 1 || j.MisattributedByReason["no_containing_dial"] != 1 {
		t.Fatalf("misattributed %d by reason %v", j.Misattributed, j.MisattributedByReason)
	}
}

// Established outcomes on no dial are inputs missing only while dropped dial
// records can account for them; more than were dropped are on no dial.
func TestJoinUnmatchedEstablishedIsBoundedByUnrecorded(t *testing.T) {
	build := func(unmatched int) groundTruthResult {
		f := newGTFix(t)
		f.okDial(40400, 1000)
		for i := 0; i < unmatched; i++ {
			f.pair(uint16(40401+i), uint64(2000+100*i))
		}
		f.extraCalls = uint64(unmatched)
		r := f.run(true)
		r.Unrecorded, r.Successes = 1, r.Successes+1
		return evaluateGroundTruth(r)
	}
	if res := build(1); res.UnmatchedEstablished != 1 || res.Misattributed != 0 || res.Status != gtInputsMissing {
		t.Fatalf("one: status %s unmatched %d misattributed %d", res.Status, res.UnmatchedEstablished, res.Misattributed)
	}
	res := build(2)
	if res.UnmatchedEstablished != 0 || res.Misattributed != 2 || res.MisattributedByReason["no_containing_dial"] != 2 || res.Status != gtFail {
		t.Fatalf("two: status %s unmatched %d by reason %v", res.Status, res.UnmatchedEstablished, res.MisattributedByReason)
	}
}

// More successes than connect calls is a dial path the generator does not
// count: inputs missing, and no failure is derived from C - S.
func TestSuccessesAboveConnectCallsIsInputsMissing(t *testing.T) {
	f := newGTFix(t)
	f.okDial(46000, 150)
	r := f.run(true)
	r.Successes = r.ConnectCalls + 1
	res := evaluateGroundTruth(r)
	if res.Status != gtInputsMissing || !slices.Contains(res.InputsMissing, gtMissCountsInconsist) || len(res.Failures) != 0 {
		t.Fatalf("status %s missing %v failures %v", res.Status, res.InputsMissing, res.Failures)
	}
}

func TestEvaluateNoLoadAndUnknownKind(t *testing.T) {
	f := newGTFix(t)
	res := evaluateGroundTruth(f.run(true))
	if res.Status != gtInputsMissing || !slices.Contains(res.InputsMissing, gtMissNoLoad) {
		t.Fatalf("no dials: status %s missing %v", res.Status, res.InputsMissing)
	}
	// Dial calls without a success are no load either.
	r := f.run(true)
	r.ConnectCalls = 5
	if res := evaluateGroundTruth(r); !slices.Contains(res.InputsMissing, gtMissNoLoad) {
		t.Fatalf("no successes: missing %v", res.InputsMissing)
	}

	f = newGTFix(t)
	f.okDial(44200, 150)
	f.events = append(f.events, gtEvent{Kind: 9, Comm: f.strs.id(gtTestComm), Dst: gtTarget})
	res = evaluateGroundTruth(f.run(true))
	if res.Status != gtInputsMissing || !slices.Contains(res.InputsMissing, gtMissUnknownKind) || res.EventsUnknownKind != 1 {
		t.Fatalf("unknown kind: status %s missing %v", res.Status, res.InputsMissing)
	}
}

// Without a usable tgid the tgid is not compared, the result says why, and
// the event-against-event cross-check still sees the odd one out.
func TestJoinPIDNamespaceNotInit(t *testing.T) {
	f := newGTFix(t)
	for i := uint16(0); i < 4; i++ {
		at := 1000 + uint64(i)*100
		port := 45000 + i
		f.dial(port, at-5, at+20)
		// The bench's pid (4242) is not the kernel's tgid here: every event says 777.
		f.add(gtKindStarted, gtTestComm, "", 777, tidFor(port), gtEndpoint{}, gtTarget, at, 0)
		f.add(gtKindOutcome, gtTestComm, gtOutcomeEstablished, 777, tidFor(port), from(port), gtTarget, at, tcpSynSentState)
	}
	// One connect under a third tgid.
	f.dial(45100, 5000, 5100)
	f.add(gtKindStarted, gtTestComm, "", 888, 9, gtEndpoint{}, gtTarget, 5050, 0)
	f.add(gtKindOutcome, gtTestComm, gtOutcomeEstablished, 888, 9, from(45100), gtTarget, 5050, tcpSynSentState)

	res := evaluateGroundTruth(f.run(false))
	if res.TGIDChecked || res.GeneratorTGID != 0 {
		t.Fatalf("tgid checked in a nested namespace: %+v", res)
	}
	if res.Misattributed != 0 {
		t.Fatalf("tgid compared against the bench's pid: %+v", res.MisattributedByReason)
	}
	if res.Status != gtInputsMissing || !slices.Contains(res.InputsMissing, gtMissPIDNamespace) {
		t.Fatalf("status %s missing %v", res.Status, res.InputsMissing)
	}
	if cc := res.CrossCheck; cc.ModalTGID != 777 || cc.Disagreeing != 2 || cc.Events != 10 {
		t.Fatalf("cross-check = %+v", cc)
	}
}

func TestJoinOneToOne(t *testing.T) {
	t.Run("several outcomes on one dial", func(t *testing.T) {
		f := newGTFix(t)
		f.okDial(46000, 150)
		f.started(tidFor(46000), 155, gtTarget)
		f.outcome(gtOutcomeEstablished, tidFor(46000), 46000, gtTarget, 155)
		j := joinGroundTruth(f.input(true))
		if j.OneToOneByReason["dial_has_several_outcomes"] != 1 {
			t.Fatalf("join = %+v", j.OneToOneByReason)
		}
		if res := evaluateGroundTruth(f.run(true)); res.Status != gtFail || !hasFailure(res, gtFailOneToOne) {
			t.Fatalf("status %s failures %v", res.Status, res.Failures)
		}
	})
	t.Run("several outcomes on one started event", func(t *testing.T) {
		f := newGTFix(t)
		f.okDial(46001, 150)
		f.outcome(gtOutcomeEstablished, tidFor(46001), 46001, gtTarget, 150)
		j := joinGroundTruth(f.input(true))
		if j.OneToOneByReason["started_has_several_outcomes"] != 1 {
			t.Fatalf("join = %+v", j.OneToOneByReason)
		}
	})
	t.Run("one event in two dials", func(t *testing.T) {
		f := newGTFix(t)
		f.dial(46002, 100, 300)
		f.dial(46002, 200, 400) // overlapping windows on one port, one destination
		f.pair(46002, 250)
		j := joinGroundTruth(f.input(true))
		if j.OneToOneByReason["event_matches_several_dials"] != 1 || j.EstablishedMatchedDial != 0 {
			t.Fatalf("join = %+v", j)
		}
	})
}

func TestExamplesAreCapped(t *testing.T) {
	f := newGTFix(t)
	for i := uint16(0); i < 40; i++ {
		f.dial(47000+i, 100, 200)
		f.add(gtKindOutcome, "nginx", gtOutcomeEstablished, gtTestTGID, 7, from(47000+i), gtTarget, 150, tcpSynSentState)
	}
	j := joinGroundTruth(f.input(true))
	if j.Misattributed != 40 || len(j.MisattributedExamples) != gtExampleCap {
		t.Fatalf("misattributed %d with %d examples, want 40 with %d", j.Misattributed, len(j.MisattributedExamples), gtExampleCap)
	}
}

func TestSubscriberDrops(t *testing.T) {
	f := newGTFix(t)
	f.okDial(32000, 150)
	r := f.run(true)
	drops := int64(3)
	r.Drops = &drops
	if res := evaluateGroundTruth(r); res.Status != gtInputsMissing || !slices.Contains(res.InputsMissing, gtMissDrops) {
		t.Fatalf("drops 3: status %s missing %v", res.Status, res.InputsMissing)
	}
	r.Drops = nil
	if res := evaluateGroundTruth(r); res.Status != gtInputsMissing || !slices.Contains(res.InputsMissing, gtMissDropsRead) {
		t.Fatalf("unreadable: status %s missing %v", res.Status, res.InputsMissing)
	}
	r = f.run(true)
	r.MetricsPost = nil
	if res := evaluateGroundTruth(r); !slices.Contains(res.InputsMissing, gtMissLossesUnread) {
		t.Fatalf("no snapshots: missing %v", res.InputsMissing)
	}
}

// Identity evidence in the events that did arrive fails whatever the stream's
// integrity.
func TestBrokenStreamStillFailsOnMisattribution(t *testing.T) {
	f := newGTFix(t)
	f.okDial(33000, 150)
	f.add(gtKindOutcome, "nginx", gtOutcomeEstablished, 1, 1, from(33000), gtTarget, 150, tcpSynSentState)
	r := f.run(true)
	drops := int64(5)
	r.Drops = &drops
	if res := evaluateGroundTruth(r); res.Status != gtFail || !hasFailure(res, gtFailMisattribution) {
		t.Fatalf("status %s failures %v", res.Status, res.Failures)
	}
}

func TestTruncationIsInputsMissing(t *testing.T) {
	f := newGTFix(t)
	f.okDial(34000, 150)
	r := f.run(true)
	r.Unrecorded = 4
	r.Successes += 4
	r.ConnectCalls += 4
	res := evaluateGroundTruth(r)
	if !res.Truncated || !res.DialsTruncated || res.DialsUnrecorded != 4 || res.Status != gtInputsMissing || !slices.Contains(res.InputsMissing, gtMissDialTruncated) {
		t.Fatalf("dial truncation: %+v", res.InputsMissing)
	}
	r = f.run(true)
	r.EventsTruncated = true
	res = evaluateGroundTruth(r)
	if !res.Truncated || !res.EventsTruncated || !slices.Contains(res.InputsMissing, gtMissEventTrunc) {
		t.Fatalf("event truncation: %+v", res.InputsMissing)
	}
}

func TestCheckPIDNamespace(t *testing.T) {
	tests := []struct {
		name string
		link string
		err  error
		want string
	}{
		{"init namespace", initPIDNamespace, nil, pidNSInit},
		{"nested namespace", "pid:[4026532221]", nil, pidNSNotInit},
		{"unreadable", "", errors.New("no such file"), pidNSUnreadable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkPIDNamespace(func() (string, error) { return tt.link, tt.err })
			if got.Status != tt.want || got.tgidUsable() != (tt.want == pidNSInit) {
				t.Fatalf("check = %+v, want %s", got, tt.want)
			}
			if tt.err != nil && !strings.Contains(got.Error, "no such file") {
				t.Fatalf("error = %q", got.Error)
			}
		})
	}
}

func TestSubscriberDropsNotice(t *testing.T) {
	drops := func(n int64) *groundTruthResult { return &groundTruthResult{SubscriberDrops: &n} }
	msg := subscriberDropsNotice(drops(7), "lower --workers")
	if !strings.Contains(msg, "dropped 7 live events") || !strings.Contains(msg, "lower --workers") {
		t.Fatalf("notice = %q", msg)
	}
	for name, gt := range map[string]*groundTruthResult{
		"no drops": drops(0), "unreadable": {}, "no result": nil,
	} {
		if msg := subscriberDropsNotice(gt, "lower --workers"); msg != "" {
			t.Errorf("%s: notice = %q", name, msg)
		}
	}
}

// The subcommand passes only with a settle of at least the required length
// measured from a drained load, as the claim path's mapper requires.
func TestGroundTruthReportSettled(t *testing.T) {
	ms := func(v int64) *int64 { return &v }
	for _, c := range []struct {
		name    string
		settle  *int64
		drained bool
		want    bool
	}{
		{"none recorded", nil, true, false},
		{"short", ms(minCensusSettleMS - 1), true, false},
		{"undrained", ms(minCensusSettleMS + 500), false, false},
		{"exactly the settle", ms(minCensusSettleMS), true, true},
	} {
		var r groundTruthReport
		r.CensusSettleMS, r.LoadDrained = c.settle, c.drained
		if got := r.settled(); got != c.want {
			t.Errorf("%s: settled = %v, want %v", c.name, got, c.want)
		}
	}
}
