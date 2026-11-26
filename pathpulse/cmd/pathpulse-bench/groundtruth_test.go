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
	gtOther  = gtEndpoint{Addr: gtLoop, Port: 9001}
)

// gtFix builds a synthetic dial list and event stream.
type gtFix struct {
	dials  []dialRecord
	events []gtEvent
	strs   *gtStrings
}

func newGTFix() *gtFix { return &gtFix{strs: newGTStrings()} }

// dial adds a successful dial from 127.0.0.1:port over [start, end] and returns its index.
func (f *gtFix) dial(port uint16, start, end uint64) int {
	f.dials = append(f.dials, dialRecord{StartNS: start, EndNS: end, Addr: gtLoop, Port: port})
	return len(f.dials) - 1
}

// ev adds an event from 127.0.0.1:port to dst.
func (f *gtFix) ev(kind uint8, comm, outcome string, tgid, tid uint32, port uint16, dst gtEndpoint, start uint64, old uint8) {
	f.events = append(f.events, gtEvent{
		StartNS: start, TGID: tgid, TID: tid, Src: gtEndpoint{Addr: gtLoop, Port: port}, Dst: dst,
		Comm: f.strs.id(comm), Outcome: f.strs.id(outcome), Kind: kind, OldState: old,
	})
}

// pair adds a started and an established outcome for a dial of the generator.
func (f *gtFix) pair(port uint16, at uint64) {
	f.ev(gtKindStarted, gtTestComm, "", gtTestTGID, 7, port, gtTarget, at, 0)
	f.ev(gtKindOutcome, gtTestComm, gtOutcomeEstablished, gtTestTGID, 7, port, gtTarget, at, tcpSynSentState)
}

func (f *gtFix) input(checkable bool) gtJoinInput {
	return gtJoinInput{
		Dials: f.dials, Events: f.events, Strings: f.strs, Targets: []gtEndpoint{gtTarget},
		GenComm: gtTestComm, GenTGID: gtTestTGID, TGIDCheckable: checkable,
	}
}

func okLossMetrics() (pre, post map[string]uint64) {
	pre, post = map[string]uint64{}, map[string]uint64{}
	for _, k := range gtLossKeys {
		pre[k], post[k] = 10, 10
	}
	pre["go_live_subscriber_drops"], post["go_live_subscriber_drops"] = 0, 0
	return pre, post
}

func (f *gtFix) run(initNS bool) gtRun {
	pre, post := okLossMetrics()
	ns := pidNSCheck{Status: pidNSInit, Namespace: initPIDNamespace}
	if !initNS {
		ns = pidNSCheck{Status: pidNSNotInit, Namespace: "pid:[4026532221]"}
	}
	zero := int64(0)
	u := int64(0)
	return gtRun{
		Dials: f.dials, DialCap: 100, Successes: uint64(len(f.dials)), Events: f.events, Strings: f.strs,
		EventsTotal: uint64(len(f.events)), QuietReached: true, GenComm: gtTestComm, GenTGID: gtTestTGID,
		PIDNS: ns, Targets: []gtEndpoint{gtTarget}, Drops: &zero, MetricsPre: pre, MetricsPost: post, DeltaU: &u, Drained: true,
	}
}

func TestJoinCleanRun(t *testing.T) {
	f := newGTFix()
	for i := uint16(0); i < 50; i++ {
		at := 1000 + uint64(i)*100
		f.dial(40000+i, at-5, at+20)
		f.pair(40000+i, at)
	}
	j := joinGroundTruth(f.input(true))
	if j.Matched != 100 || j.StartedMatched != 50 || j.OutcomesMatched != 50 || j.EstablishedMatchedDial != 50 {
		t.Fatalf("join = %+v", j)
	}
	if j.Misattributed != 0 || j.Misclassified != 0 || j.OneToOneViolations != 0 || j.EventsIgnored != 0 {
		t.Fatalf("clean run flagged: %+v", j)
	}
	if j.DialsWithoutStarted != 0 || j.DialsWithoutOutcome != 0 || j.EstablishedNotFromSynSent != 0 {
		t.Fatalf("clean run has gaps: %+v", j)
	}
	res := evaluateGroundTruth(f.run(true))
	if res.Status != gtPass || len(res.Failures) != 0 || len(res.InputsMissing) != 0 {
		t.Fatalf("status %s failures %v missing %v", res.Status, res.Failures, res.InputsMissing)
	}
}

func TestJoinSourcePortReuse(t *testing.T) {
	f := newGTFix()
	// The same port, twice, in distinct windows: each event joins its own dial.
	f.dial(41000, 100, 200)
	f.dial(41000, 500, 600)
	f.pair(41000, 150)
	f.pair(41000, 550)
	j := joinGroundTruth(f.input(true))
	if j.Matched != 4 || j.EstablishedMatchedDial != 2 || j.OneToOneViolations != 0 || j.Misattributed != 0 {
		t.Fatalf("port reuse join = %+v", j)
	}
	if j.DialsWithoutStarted != 0 || j.DialsWithoutOutcome != 0 {
		t.Fatalf("a reused port's dial lost its events: %+v", j)
	}

	// An event between the windows has no containing dial. It looks like the
	// generator's, so it is misattributed.
	f.pair(41000, 350)
	j = joinGroundTruth(f.input(true))
	if j.Misattributed != 2 || j.MisattributedByReason["no_containing_dial"] != 2 {
		t.Fatalf("an event between the windows: %+v", j)
	}
	if len(j.MisattributedExamples) != 2 || j.MisattributedExamples[0].StartNS != 350 {
		t.Fatalf("examples = %+v", j.MisattributedExamples)
	}
}

func TestJoinIgnoresUnrelatedTraffic(t *testing.T) {
	f := newGTFix()
	f.dial(42000, 100, 200)
	f.pair(42000, 150)
	// Another process, another port, another destination: not the generator's.
	f.ev(gtKindStarted, "curl", "", 11, 11, 55555, gtEndpoint{Addr: [4]byte{10, 1, 1, 1}, Port: 443}, 160, 0)
	j := joinGroundTruth(f.input(true))
	if j.EventsIgnored != 1 || j.Misattributed != 0 {
		t.Fatalf("unrelated event: %+v", j)
	}
}

func TestJoinForeignIdentityOnGeneratorPort(t *testing.T) {
	cases := []struct {
		name   string
		comm   string
		tgid   uint32
		dst    gtEndpoint
		reason string
	}{
		{"another comm", "nginx", gtTestTGID, gtTarget, "comm"},
		{"another tgid", gtTestComm, 999, gtTarget, "tgid"},
		{"another destination", gtTestComm, gtTestTGID, gtOther, "destination"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newGTFix()
			f.dial(43000, 100, 200)
			f.ev(gtKindStarted, tc.comm, "", tc.tgid, 7, 43000, tc.dst, 150, 0)
			f.ev(gtKindOutcome, tc.comm, gtOutcomeEstablished, tc.tgid, 7, 43000, tc.dst, 150, tcpSynSentState)
			j := joinGroundTruth(f.input(true))
			if j.Misattributed != 2 || j.MisattributedByReason[tc.reason] != 2 {
				t.Fatalf("join = %+v", j)
			}
			res := evaluateGroundTruth(f.run(true))
			if res.Status != gtFail || !slices.Contains(res.Failures, gtFailMisattribution) {
				t.Fatalf("status %s failures %v", res.Status, res.Failures)
			}
		})
	}
}

// Without a usable tgid the tgid is not compared, the result says why, and
// the event-against-event cross-check still sees the odd one out.
func TestJoinPIDNamespaceNotInit(t *testing.T) {
	f := newGTFix()
	for i := uint16(0); i < 4; i++ {
		at := 1000 + uint64(i)*100
		f.dial(44000+i, at-5, at+20)
		// The bench's pid (4242) is not the kernel's tgid here: every event says 777.
		f.ev(gtKindStarted, gtTestComm, "", 777, 7, 44000+i, gtTarget, at, 0)
		f.ev(gtKindOutcome, gtTestComm, gtOutcomeEstablished, 777, 7, 44000+i, gtTarget, at, tcpSynSentState)
	}
	// One event on a generator port under a third tgid.
	f.dial(44100, 5000, 5100)
	f.ev(gtKindStarted, gtTestComm, "", 888, 9, 44100, gtTarget, 5050, 0)
	f.ev(gtKindOutcome, gtTestComm, gtOutcomeEstablished, 888, 9, 44100, gtTarget, 5050, tcpSynSentState)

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
		f := newGTFix()
		f.dial(45000, 100, 200)
		f.pair(45000, 150)
		f.ev(gtKindOutcome, gtTestComm, gtOutcomeEstablished, gtTestTGID, 7, 45000, gtTarget, 150, tcpSynSentState)
		j := joinGroundTruth(f.input(true))
		if j.OneToOneByReason["dial_has_several_outcomes"] != 1 {
			t.Fatalf("join = %+v", j)
		}
		if res := evaluateGroundTruth(f.run(true)); res.Status != gtFail || !slices.Contains(res.Failures, gtFailOneToOne) {
			t.Fatalf("status %s failures %v", res.Status, res.Failures)
		}
	})
	t.Run("several started on one dial", func(t *testing.T) {
		f := newGTFix()
		f.dial(45001, 100, 200)
		f.pair(45001, 150)
		f.ev(gtKindStarted, gtTestComm, "", gtTestTGID, 7, 45001, gtTarget, 150, 0)
		j := joinGroundTruth(f.input(true))
		if j.OneToOneByReason["dial_has_several_started"] != 1 {
			t.Fatalf("join = %+v", j)
		}
	})
	t.Run("one event in two dials", func(t *testing.T) {
		f := newGTFix()
		f.dial(45002, 100, 300)
		f.dial(45002, 200, 400) // overlapping windows on one port
		f.pair(45002, 250)
		j := joinGroundTruth(f.input(true))
		if j.OneToOneByReason["event_matches_several_dials"] != 2 || j.Matched != 0 {
			t.Fatalf("join = %+v", j)
		}
	})
	t.Run("started and outcome disagree", func(t *testing.T) {
		f := newGTFix()
		f.dial(45003, 100, 200)
		f.ev(gtKindStarted, gtTestComm, "", gtTestTGID, 7, 45003, gtTarget, 150, 0)
		f.ev(gtKindOutcome, gtTestComm, gtOutcomeEstablished, gtTestTGID, 8, 45003, gtTarget, 150, tcpSynSentState)
		j := joinGroundTruth(f.input(true))
		if j.OneToOneByReason["started_and_outcome_disagree"] != 1 {
			t.Fatalf("join = %+v", j)
		}
	})
}

func TestJoinMisclassified(t *testing.T) {
	f := newGTFix()
	f.dial(46000, 100, 200)
	f.dial(46001, 100, 200)
	f.pair(46000, 150)
	f.ev(gtKindStarted, gtTestComm, "", gtTestTGID, 7, 46001, gtTarget, 150, 0)
	f.ev(gtKindOutcome, gtTestComm, "setup_error", gtTestTGID, 7, 46001, gtTarget, 150, 0)
	j := joinGroundTruth(f.input(true))
	if j.Misclassified != 1 || j.MisclassifiedByOutcome["setup_error"] != 1 || j.EstablishedMatchedDial != 1 {
		t.Fatalf("join = %+v", j)
	}
	res := evaluateGroundTruth(f.run(true))
	if res.Status != gtFail || !slices.Contains(res.Failures, gtFailMisclass) {
		t.Fatalf("status %s failures %v", res.Status, res.Failures)
	}
	if len(res.MisclassifiedExamples) != 1 || res.MisclassifiedExamples[0].Outcome != "setup_error" {
		t.Fatalf("examples = %+v", res.MisclassifiedExamples)
	}
}

func TestExamplesAreCapped(t *testing.T) {
	f := newGTFix()
	for i := uint16(0); i < 40; i++ {
		f.dial(47000+i, 100, 200)
		f.ev(gtKindOutcome, "nginx", gtOutcomeEstablished, gtTestTGID, 7, 47000+i, gtTarget, 150, tcpSynSentState)
	}
	j := joinGroundTruth(f.input(true))
	if j.Misattributed != 40 || len(j.MisattributedExamples) != gtExampleCap {
		t.Fatalf("misattributed %d with %d examples, want 40 with %d", j.Misattributed, len(j.MisattributedExamples), gtExampleCap)
	}
}

func TestCompleteness(t *testing.T) {
	build := func(dials, lost int) *gtFix {
		f := newGTFix()
		for i := 0; i < dials; i++ {
			port := uint16(30000 + i)
			f.dial(port, 100, 200)
			f.ev(gtKindStarted, gtTestComm, "", gtTestTGID, 7, port, gtTarget, 150, 0)
			if i >= lost {
				f.ev(gtKindOutcome, gtTestComm, gtOutcomeEstablished, gtTestTGID, 7, port, gtTarget, 150, tcpSynSentState)
			}
		}
		return f
	}
	t.Run("every outcome present", func(t *testing.T) {
		res := evaluateGroundTruth(build(20, 0).run(true))
		if res.Status != gtPass || res.Completeness.Shortfall != 0 {
			t.Fatalf("status %s shortfall %d", res.Status, res.Completeness.Shortfall)
		}
	})
	t.Run("loss with no counted loss fails", func(t *testing.T) {
		res := evaluateGroundTruth(build(20, 3).run(true))
		if res.Status != gtFail || !slices.Contains(res.Failures, gtFailCompleteness) {
			t.Fatalf("status %s failures %v", res.Status, res.Failures)
		}
		if c := res.Completeness; c.Shortfall != 3 || c.CountedLosses != 0 || c.Pass {
			t.Fatalf("completeness = %+v", c)
		}
	})
	t.Run("counted losses cover the shortfall", func(t *testing.T) {
		r := build(20, 3).run(true)
		r.MetricsPost["bpf_outcome_dropped"] += 2
		r.MetricsPost["bpf_stale_outcome_lost"] += 1
		res := evaluateGroundTruth(r)
		if res.Status != gtPass || res.Completeness.CountedLosses != 3 {
			t.Fatalf("status %s completeness %+v", res.Status, res.Completeness)
		}
	})
	t.Run("counted losses one short fail", func(t *testing.T) {
		r := build(20, 3).run(true)
		r.MetricsPost["bpf_outcome_dropped"] += 2
		if res := evaluateGroundTruth(r); res.Status != gtFail {
			t.Fatalf("status %s", res.Status)
		}
	})
	t.Run("census U counts as a loss", func(t *testing.T) {
		r := build(20, 3).run(true)
		u := int64(3)
		r.DeltaU = &u
		if res := evaluateGroundTruth(r); res.Status != gtPass {
			t.Fatalf("status %s", res.Status)
		}
	})
}

// The pre-fix agent lost 680 and 548 outcomes at closed load and counted none
// of them, and its metrics lack the stale_outcome_lost and insert_fail_e2big
// terms. This is the synthetic stream of such a run: the checker must fail it
// on completeness, in the diagnostic mode that tolerates the absent terms and
// in the strict one.
func TestPreFixLikeStreamFailsCompleteness(t *testing.T) {
	for _, lost := range []int{680, 548} {
		f := newGTFix()
		const dials = 5000
		for i := 0; i < dials; i++ {
			port := uint16(20000 + i%30000)
			at := 1000 + uint64(i)*1000
			f.dial(port, at-100, at+400)
			f.ev(gtKindStarted, gtTestComm, "", gtTestTGID, 7, port, gtTarget, at, 0)
			if i >= lost {
				f.ev(gtKindOutcome, gtTestComm, gtOutcomeEstablished, gtTestTGID, 7, port, gtTarget, at, tcpSynSentState)
			}
		}
		for _, allow := range []bool{true, false} {
			r := f.run(true)
			r.DeltaU = nil // the pre-fix agent has no census
			r.AllowMissingLoss = allow
			r.Diagnostic = allow
			delete(r.MetricsPre, "bpf_stale_outcome_lost")
			delete(r.MetricsPost, "bpf_stale_outcome_lost")
			delete(r.MetricsPre, "bpf_insert_fail_e2big")
			delete(r.MetricsPost, "bpf_insert_fail_e2big")
			res := evaluateGroundTruth(r)
			if res.Status != gtFail || !slices.Contains(res.Failures, gtFailCompleteness) {
				t.Fatalf("lost %d allow %v: status %s failures %v", lost, allow, res.Status, res.Failures)
			}
			c := res.Completeness
			if c.Shortfall != int64(lost) || c.CountedLosses != 0 || c.Pass {
				t.Fatalf("lost %d: completeness = %+v", lost, c)
			}
			if got := c.Losses.Missing; !slices.Contains(got, "bpf_stale_outcome_lost") || !slices.Contains(got, termU) {
				t.Fatalf("missing terms = %v", got)
			}
			if res.Diagnostic != allow {
				t.Fatalf("diagnostic = %v", res.Diagnostic)
			}
		}
	}
}

func TestMissingLossTermsAreInputsMissingOutsideDiagnostic(t *testing.T) {
	f := newGTFix()
	f.dial(31000, 100, 200)
	f.pair(31000, 150)
	r := f.run(true)
	delete(r.MetricsPost, "bpf_stale_outcome_lost")
	res := evaluateGroundTruth(r)
	if res.Status != gtInputsMissing || !slices.Contains(res.InputsMissing, gtMissLossTerms) {
		t.Fatalf("strict: status %s missing %v", res.Status, res.InputsMissing)
	}
	r.AllowMissingLoss = true
	if res := evaluateGroundTruth(r); res.Status != gtPass {
		t.Fatalf("diagnostic: status %s missing %v", res.Status, res.InputsMissing)
	}
}

func TestSubscriberDrops(t *testing.T) {
	f := newGTFix()
	f.dial(32000, 100, 200)
	f.pair(32000, 150)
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
}

// Missing events caused by a broken stream must not read as a completeness
// failure, but identity evidence in the events that did arrive still fails.
func TestBrokenStreamDoesNotFailCompleteness(t *testing.T) {
	f := newGTFix()
	for i := 0; i < 10; i++ {
		f.dial(uint16(33000+i), 100, 200)
	}
	f.pair(33000, 150)
	r := f.run(true)
	drops := int64(5)
	r.Drops = &drops
	res := evaluateGroundTruth(r)
	if res.Completeness.Pass || res.Status != gtInputsMissing || len(res.Failures) != 0 {
		t.Fatalf("status %s failures %v completeness %+v", res.Status, res.Failures, res.Completeness)
	}
	f.ev(gtKindOutcome, "nginx", gtOutcomeEstablished, 1, 1, 33001, gtTarget, 150, tcpSynSentState)
	r = f.run(true)
	r.Drops = &drops
	if res := evaluateGroundTruth(r); res.Status != gtFail || !slices.Contains(res.Failures, gtFailMisattribution) {
		t.Fatalf("status %s failures %v", res.Status, res.Failures)
	}
}

func TestTruncationIsInputsMissing(t *testing.T) {
	f := newGTFix()
	f.dial(34000, 100, 200)
	f.pair(34000, 150)
	r := f.run(true)
	r.Unrecorded = 4
	r.Successes += 4
	res := evaluateGroundTruth(r)
	if !res.Truncated || !res.DialsTruncated || res.Status != gtInputsMissing || !slices.Contains(res.InputsMissing, gtMissDialTruncated) {
		t.Fatalf("dial truncation: %+v", res.InputsMissing)
	}
	if slices.Contains(res.Failures, gtFailCompleteness) {
		t.Fatal("truncated dial records were read as a completeness failure")
	}
	r = f.run(true)
	r.EventsTruncated = true
	res = evaluateGroundTruth(r)
	if !res.Truncated || !res.EventsTruncated || !slices.Contains(res.InputsMissing, gtMissEventTrunc) {
		t.Fatalf("event truncation: %+v", res.InputsMissing)
	}
}

func TestDialErrorsDoNotMakeOrphanEventsMisattribution(t *testing.T) {
	f := newGTFix()
	f.dial(35000, 100, 200)
	f.pair(35000, 150)
	// An event of a dial that failed after connect(2) began has no record.
	f.ev(gtKindOutcome, gtTestComm, "setup_error", gtTestTGID, 7, 35001, gtTarget, 500, 0)
	in := f.input(true)
	in.DialErrors = 1
	j := joinGroundTruth(in)
	if j.Misattributed != 0 || j.UnmatchedGenerator != 1 {
		t.Fatalf("join = %+v", j)
	}
	r := f.run(true)
	r.DialErrors = 1
	if res := evaluateGroundTruth(r); res.Status != gtInputsMissing || !slices.Contains(res.InputsMissing, gtMissDialErrors) {
		t.Fatalf("status %s missing %v", res.Status, res.InputsMissing)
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

func TestCountedLosses(t *testing.T) {
	pre, post := okLossMetrics()
	post["bpf_outcome_dropped"] += 4
	post["go_queue_overflow"] += 1
	neg := int64(-6)
	l := countedLosses(pre, post, &neg)
	if l.Total != 5 || l.Error != "" || len(l.Missing) != 0 || l.Terms[termU] != -6 {
		t.Fatalf("losses = %+v", l)
	}
	pos := int64(2)
	if l := countedLosses(pre, post, &pos); l.Total != 7 {
		t.Fatalf("total with U = %d, want 7", l.Total)
	}
	delete(post, "go_decode_errors")
	if l := countedLosses(pre, post, nil); !slices.Equal(l.Missing, []string{"go_decode_errors", termU}) {
		t.Fatalf("missing = %v", l.Missing)
	}
	pre, post = okLossMetrics()
	post["bpf_outcome_dropped"] = 1
	if l := countedLosses(pre, post, nil); !strings.Contains(l.Error, "went down") {
		t.Fatalf("error = %q", l.Error)
	}
}
