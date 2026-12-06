//go:build linux

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pathpulse/internal/bpf"
)

func TestDialStampedBracketsConnect(t *testing.T) {
	target, stop, err := startSelfTarget()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stop() }()
	l := newDialLog(4)
	var calls atomic.Uint64
	before := monoNowNS()
	conn, start, err := dialStamped(target, time.Second, &calls, l)
	end := monoNowNS()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if before == 0 || start == 0 || !(before <= start && start <= end) {
		t.Fatalf("clock readings out of order: before %d start %d end %d", before, start, end)
	}
	l.addSuccess(conn, start, end, 3)
	d := l.snapshot()
	if len(d.Recs) != 1 || d.Successes != 1 || d.Unrecorded != 0 || d.ConnectCalls != 1 || calls.Load() != 1 {
		t.Fatalf("snapshot = %+v, calls %d", d, calls.Load())
	}
	r := d.Recs[0]
	if want := uint16(conn.LocalAddr().(*net.TCPAddr).Port); r.Port != want || r.Addr != [4]byte{127, 0, 0, 1} || r.Dest != 3 || r.StartNS != start || r.EndNS != end {
		t.Fatalf("record = %+v, want port %d", r, want)
	}
}

func TestDialLogTruncatesAndCounts(t *testing.T) {
	l := newDialLog(2)
	for i := 0; i < 5; i++ {
		l.addSuccess(scratchConn{}, 10, 20, 0)
	}
	l.addSuccess(scratchConn{}, 0, 20, 0) // no start reading: unusable
	l.noteError(100, 200, 1)
	d := l.snapshot()
	if len(d.Recs) != 2 || d.Cap != 2 || d.Successes != 6 || d.Unrecorded != 4 || d.Errors != 1 {
		t.Fatalf("snapshot = %+v", d)
	}
	var nilLog *dialLog
	nilLog.noteError(100, 200, 0) // must not panic
}

func TestDialLogConcurrentClaims(t *testing.T) {
	const workers, per = 8, 500
	l := newDialLog(workers*per - 100)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < per; i++ {
				l.addSuccess(scratchConn{}, 10, 20, 0)
			}
		}()
	}
	wg.Wait()
	d := l.snapshot()
	if d.Successes != workers*per || len(d.Recs) != workers*per-100 || d.Unrecorded != 100 {
		t.Fatalf("snapshot = %d successes, %d records, %d unrecorded", d.Successes, len(d.Recs), d.Unrecorded)
	}
}

func TestMeasureRecordCost(t *testing.T) {
	if ns := measureRecordCost(2000); !(ns > 0) || ns > 1e6 {
		t.Fatalf("ns per record = %v", ns)
	}
	if measureRecordCost(0) != 0 {
		t.Fatal("zero repetitions should cost 0")
	}
}

func TestRateGeneratorRecordsDials(t *testing.T) {
	target, stop, err := startSelfTarget()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stop() }()
	g := newRateGenerator(target)
	g.log = newDialLog(8)
	for i := 0; i < 3; i++ {
		g.wg.Add(1)
		g.dialOnce()
	}
	d := g.log.snapshot()
	if len(d.Recs) != 3 || d.Successes != 3 || d.Errors != 0 || d.ConnectCalls != 3 || g.ConnectCalls() != 3 {
		t.Fatalf("snapshot = %+v, generator connect calls %d", d, g.ConnectCalls())
	}
	for _, r := range d.Recs {
		if r.Port == 0 || r.StartNS == 0 || r.EndNS < r.StartNS {
			t.Fatalf("record = %+v", r)
		}
	}
	closed, err := reserveClosedAddr()
	if err != nil {
		t.Fatal(err)
	}
	g2 := newRateGenerator(closed)
	g2.log = newDialLog(8)
	g2.wg.Add(1)
	g2.dialOnce()
	// A refused dial still reached connect(2): the call is counted.
	if d := g2.log.snapshot(); len(d.Recs) != 0 || d.Errors != 1 || d.Successes != 0 || g2.errors.Load() != 1 || d.ConnectCalls != 1 || g2.ConnectCalls() != 1 {
		t.Fatalf("refused dial: snapshot = %+v", d)
	}
	// Without a log the generator counts all the same.
	g3 := newRateGenerator(closed)
	g3.wg.Add(1)
	g3.dialOnce()
	if g3.ConnectCalls() != 1 {
		t.Fatalf("unlogged generator connect calls = %d", g3.ConnectCalls())
	}
}

func TestClosedLoopDialerRecordsDials(t *testing.T) {
	target, stop, err := startSelfTarget()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stop() }()
	c := newClosedLoopDialer([]string{target}, 3)
	c.log = newDialLog(1 << 16)
	stopLoad := c.Start(context.Background())
	time.Sleep(150 * time.Millisecond)
	stopLoad()
	d := c.log.snapshot()
	counts := c.Snapshot()
	if counts.Attempts == 0 || d.Successes != counts.Attempts-counts.Errors || uint64(len(d.Recs)) != d.Successes || d.Unrecorded != 0 {
		t.Fatalf("counts %+v, snapshot %d successes %d records %d unrecorded", counts, d.Successes, len(d.Recs), d.Unrecorded)
	}
	if counts.ConnectCalls != counts.Attempts || d.ConnectCalls != counts.ConnectCalls {
		t.Fatalf("connect calls: load %d, log %d, attempts %d", counts.ConnectCalls, d.ConnectCalls, counts.Attempts)
	}
}

// The load counts a connect call in both of its branches, with a log and
// without one.
func TestClosedLoopDialerCountsWithoutALog(t *testing.T) {
	target, stop, err := startSelfTarget()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stop() }()
	c := newClosedLoopDialer([]string{target}, 2)
	stopLoad := c.Start(context.Background())
	time.Sleep(100 * time.Millisecond)
	stopLoad()
	counts := c.Snapshot()
	if counts.Attempts == 0 || counts.ConnectCalls != counts.Attempts {
		t.Fatalf("counts %+v", counts)
	}
}

// The bench's HTTP client counts at the dialer's Control hook, so a connect
// that fails is still one connect the agent's hook sees.
func TestCountingClientCountsAtControl(t *testing.T) {
	client, counter, closeIdle := newCountingClient(time.Second)
	defer closeIdle()
	closed, err := reserveClosedAddr()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Get("http://" + closed + "/"); err == nil {
		t.Fatal("a closed port answered")
	}
	if counter.Count() != 1 {
		t.Fatalf("a refused connect counted %d, want 1", counter.Count())
	}
	d := newFakeDaemon(t, func(int) fakeReply { return okReply(map[string]uint64{}) }, nil)
	for i := 0; i < 3; i++ {
		resp, err := client.Get(d.URL() + "/metrics?sync=1")
		if err != nil {
			t.Fatal(err)
		}
		drainAndClose(resp.Body)
	}
	if counter.Count() != 2 {
		t.Fatalf("three requests on a kept-alive connection added %d connects, want 1", counter.Count()-1)
	}
}

// The stream's JSON is the contract with the daemon: a bpf.Event as the daemon
// encodes it must decode into what the join reads.
func TestLiveWireMatchesBPFEvent(t *testing.T) {
	ev := bpf.Event{
		SchemaVersion: 2, Kind: "connect_outcome", Outcome: "established", OldState: 2, NewState: 1, TGID: 11, TID: 12, UID: 1000,
		Command:        "pathpulse-bench",
		Source:         netip.MustParseAddrPort("127.0.0.1:40001"),
		Destination:    netip.MustParseAddrPort("127.0.0.1:9000"),
		ObservedAtNS:   2000,
		ConnectStartNS: 1500,
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	var w liveWire
	if err := json.Unmarshal(raw, &w); err != nil {
		t.Fatal(err)
	}
	if w.Kind != ev.Kind || w.Outcome != ev.Outcome || w.OldState != 2 || w.TGID != 11 || w.TID != 12 || w.Command != ev.Command ||
		w.Source != ev.Source || w.Destination != ev.Destination || w.ObservedAtNS != 2000 || w.ConnectStartNS != 1500 {
		t.Fatalf("wire = %+v", w)
	}
}

// fakeLiveDaemon serves the live request on a Unix socket.
type fakeLiveDaemon struct {
	path string
	ln   net.Listener
	subs atomic.Uint64

	mu       sync.Mutex
	conn     net.Conn
	register bool // when false it accepts but never counts the subscriber
	closeNow bool // when true it closes the stream right after the request
}

func newFakeLiveDaemon(t *testing.T) *fakeLiveDaemon {
	t.Helper()
	dir, err := os.MkdirTemp("", "ppgt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	d := &fakeLiveDaemon{path: filepath.Join(dir, "s"), register: true}
	d.ln, err = net.Listen("unix", d.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.ln.Close() })
	go func() {
		for {
			conn, err := d.ln.Accept()
			if err != nil {
				return
			}
			line, err := bufio.NewReader(conn).ReadString('\n')
			if err != nil || !strings.Contains(line, `"live"`) {
				_ = conn.Close()
				continue
			}
			d.mu.Lock()
			d.conn = conn
			closeNow, register := d.closeNow, d.register
			d.mu.Unlock()
			if closeNow {
				_ = conn.Close()
			}
			if register {
				d.subs.Add(1)
			}
		}
	}()
	t.Cleanup(func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.conn != nil {
			_ = d.conn.Close()
		}
	})
	return d
}

func (d *fakeLiveDaemon) configure(register, closeNow bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.register, d.closeNow = register, closeNow
}

func (d *fakeLiveDaemon) send(t *testing.T, events ...bpf.Event) {
	t.Helper()
	d.mu.Lock()
	conn := d.conn
	d.mu.Unlock()
	if conn == nil {
		t.Fatal("no subscriber connected")
	}
	enc := json.NewEncoder(conn)
	for _, e := range events {
		if err := enc.Encode(e); err != nil {
			t.Fatal(err)
		}
	}
}

func (d *fakeLiveDaemon) fetch() (map[string]uint64, error) {
	return map[string]uint64{"live_subscribers": d.subs.Load(), "go_live_subscriber_drops": 0}, nil
}

func shortLiveWaits(t *testing.T) {
	t.Helper()
	oldLimit, oldPoll, oldQuiet, oldQLimit := liveSubscribeLimit, liveSubscribePoll, liveQuiet, liveQuietLimit
	liveSubscribeLimit, liveSubscribePoll, liveQuiet, liveQuietLimit = 300*time.Millisecond, 5*time.Millisecond, 80*time.Millisecond, 3*time.Second
	t.Cleanup(func() {
		liveSubscribeLimit, liveSubscribePoll, liveQuiet, liveQuietLimit = oldLimit, oldPoll, oldQuiet, oldQLimit
	})
}

// noSource is the source of a started event: the connect has no local address
// yet when the agent's hook sees it.
var noSource = netip.AddrPortFrom(netip.AddrFrom4([4]byte{}), 0)

// eventsFor returns a started and an outcome event for every recorded dial,
// as the daemon sends them, from the generator's own comm: the started event
// has no source address and an observed_at of its own, a thread out of a small
// pool, and the outcome carries the dial's real port with the started event's
// observed_at as its connect_start_ns.
func eventsFor(t *testing.T, recs []dialRecord, comm string, dst netip.AddrPort, outcome string) []bpf.Event {
	t.Helper()
	type key struct {
		tid uint32
		ts  uint64
	}
	used := map[key]bool{}
	var out []bpf.Event
	for i, r := range recs {
		src := netip.AddrPortFrom(netip.AddrFrom4(r.Addr), r.Port)
		tid := uint32(5 + i%4)
		at := (r.StartNS + r.EndNS) / 2
		for used[key{tid, at}] && at < r.EndNS {
			at++
		}
		if used[key{tid, at}] {
			t.Fatalf("no free observed_at for thread %d in dial window [%d, %d]", tid, r.StartNS, r.EndNS)
		}
		used[key{tid, at}] = true
		out = append(out,
			bpf.Event{SchemaVersion: 2, Kind: "connect_started", TGID: uint32(os.Getpid()), TID: tid, Command: comm, Source: noSource, Destination: dst, ObservedAtNS: at},
			bpf.Event{SchemaVersion: 2, Kind: "connect_outcome", Outcome: outcome, OldState: 2, TGID: uint32(os.Getpid()), TID: tid, Command: comm, Source: src, Destination: dst, ObservedAtNS: r.EndNS, ConnectStartNS: at},
		)
	}
	assertStreamShape(t, out)
	return out
}

// assertStreamShape fails the test when a fake stream is not the shape the
// agent emits, so a fake cannot encode the wrong assumption: a started event
// has no source and an outcome has the real port and the connect start of the
// started event before it.
func assertStreamShape(t *testing.T, evs []bpf.Event) {
	t.Helper()
	var lastStarted *bpf.Event
	for i := range evs {
		e := &evs[i]
		switch e.Kind {
		case "connect_started":
			if e.Source != noSource {
				t.Fatalf("started event %d has source %v, want %v", i, e.Source, noSource)
			}
			lastStarted = e
		case "connect_outcome", "retransmit":
			if e.Source.Port() == 0 {
				t.Fatalf("%s event %d has no source port", e.Kind, i)
			}
			if lastStarted == nil || e.ConnectStartNS != lastStarted.ObservedAtNS || e.TID != lastStarted.TID {
				t.Fatalf("%s event %d does not carry the connect start of its started event", e.Kind, i)
			}
		}
	}
}

func runSessionLoad(t *testing.T, d *fakeLiveDaemon, target string, maxEvents int) (*gtSession, gtDials) {
	t.Helper()
	sess := startGTSession(context.Background(), gtOptions{
		Socket: d.path, Comm: "gt-test", Targets: []string{target}, DialCap: 1 << 14, MaxEvents: maxEvents,
	}, d.fetch)
	if err := sess.Err(); err != nil {
		t.Fatalf("session: %v", err)
	}
	load := newClosedLoopDialer([]string{target}, 2)
	load.log = sess.Log()
	stop := load.Start(context.Background())
	time.Sleep(100 * time.Millisecond)
	stop()
	if !load.Wait(time.Second) {
		t.Fatal("load did not drain")
	}
	return sess, sess.log.snapshot()
}

func finishSession(sess *gtSession) *groundTruthResult {
	sess.quiesce(context.Background())
	pre, post := map[string]uint64{"go_live_subscriber_drops": 0}, map[string]uint64{"go_live_subscriber_drops": 0}
	return sess.finish(gtFinish{MetricsPre: pre, MetricsPost: post, Drained: true, RunSeconds: 0.1})
}

func TestSessionJoinsTheLiveStream(t *testing.T) {
	shortLiveWaits(t)
	target, stopTarget, err := startSelfTarget()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stopTarget() }()
	d := newFakeLiveDaemon(t)
	sess, snap := runSessionLoad(t, d, target, 1<<20)
	defer sess.abort()
	if len(snap.Recs) == 0 {
		t.Fatal("no dials recorded")
	}
	d.send(t, eventsFor(t, snap.Recs, "gt-test", netip.MustParseAddrPort(target), "established")...)
	res := finishSession(sess)

	n := uint64(len(snap.Recs))
	if res.EstablishedMatchedDial != n || res.StartedLinked != n || res.EventsTotal != 2*n || res.DialSuccesses != n || res.ConnectCalls != n {
		t.Fatalf("established %d linked %d events %d successes %d connects %d, want %d dials", res.EstablishedMatchedDial, res.StartedLinked, res.EventsTotal, res.DialSuccesses, res.ConnectCalls, n)
	}
	if res.StartedUnlinked != 0 || res.OutcomesUnlinked != 0 || res.NeitherEvent != 0 {
		t.Fatalf("lost events in a complete stream: %+v", res.gtJoin)
	}
	if len(res.Failures) != 0 || res.Misattributed != 0 || res.Misclassified != 0 || res.OneToOneViolations != 0 {
		t.Fatalf("failures %v: %+v", res.Failures, res.gtJoin)
	}
	if !res.QuietReached || res.StreamError != "" || res.SubscriberDrops == nil || *res.SubscriberDrops != 0 {
		t.Fatalf("stream: quiet %v err %q drops %v", res.QuietReached, res.StreamError, res.SubscriberDrops)
	}
	if res.Recording.Records != len(snap.Recs) || res.Recording.NsPerRecord <= 0 || res.Recording.RecordBytes != gtRecordBytes {
		t.Fatalf("recording = %+v", res.Recording)
	}
	// Status follows the pid namespace: pass in the init namespace, otherwise
	// inputs missing for that one reason.
	if res.PIDNamespace.tgidUsable() {
		if res.Status != gtPass {
			t.Fatalf("status %s missing %v", res.Status, res.InputsMissing)
		}
	} else if res.Status != gtInputsMissing || !slices.Equal(res.InputsMissing, []string{gtMissPIDNamespace}) {
		t.Fatalf("status %s missing %v", res.Status, res.InputsMissing)
	}
}

func TestSessionLostOutcomesAreCounted(t *testing.T) {
	shortLiveWaits(t)
	target, stopTarget, err := startSelfTarget()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stopTarget() }()
	d := newFakeLiveDaemon(t)
	sess, snap := runSessionLoad(t, d, target, 1<<20)
	defer sess.abort()
	if len(snap.Recs) < 4 {
		t.Fatalf("only %d dials", len(snap.Recs))
	}
	// The daemon sends every started event but only half the outcomes.
	var evs []bpf.Event
	for i, e := range eventsFor(t, snap.Recs, "gt-test", netip.MustParseAddrPort(target), "established") {
		if e.Kind == "connect_outcome" && (i/2)%2 == 0 {
			continue
		}
		evs = append(evs, e)
	}
	d.send(t, evs...)
	res := finishSession(sess)
	if res.StartedUnlinked == 0 || res.StartedUnlinked != uint64(len(snap.Recs))-res.StartedLinked || res.EstablishedMatchedDial != res.StartedLinked {
		t.Fatalf("started without outcome %d, linked %d of %d dials", res.StartedUnlinked, res.StartedLinked, len(snap.Recs))
	}
	// The result only counts the lost outcomes; the mapper judges them against
	// the bracket's counted losses, of which there are none here.
	if len(res.Failures) != 0 {
		t.Fatalf("failures %v", res.Failures)
	}
	if pass, _ := gtCompleteness(kindLossRun, res.counts(), gtTerms{}); pass {
		t.Fatal("lost outcomes with no counted loss passed")
	}
}

func TestSessionEventCapTruncates(t *testing.T) {
	shortLiveWaits(t)
	target, stopTarget, err := startSelfTarget()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stopTarget() }()
	d := newFakeLiveDaemon(t)
	sess, snap := runSessionLoad(t, d, target, 3)
	defer sess.abort()
	d.send(t, eventsFor(t, snap.Recs, "gt-test", netip.MustParseAddrPort(target), "established")...)
	res := finishSession(sess)
	if !res.EventsTruncated || !res.Truncated || res.EventsStored != 3 || res.EventsTotal != 2*uint64(len(snap.Recs)) {
		t.Fatalf("truncated %v stored %d total %d", res.EventsTruncated, res.EventsStored, res.EventsTotal)
	}
	if !slices.Contains(res.InputsMissing, gtMissEventTrunc) || len(res.Failures) != 0 {
		t.Fatalf("missing %v failures %v", res.InputsMissing, res.Failures)
	}
}

func TestSessionStreamClosedEarly(t *testing.T) {
	shortLiveWaits(t)
	target, stopTarget, err := startSelfTarget()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stopTarget() }()
	d := newFakeLiveDaemon(t)
	d.configure(true, true)
	sess := startGTSession(context.Background(), gtOptions{Socket: d.path, Comm: "gt-test", Targets: []string{target}, DialCap: 16, MaxEvents: 16}, d.fetch)
	defer sess.abort()
	// The subscriber registered and the stream ended: the run goes on and the
	// result says the stream failed.
	time.Sleep(50 * time.Millisecond)
	res := finishSession(sess)
	if !slices.Contains(res.InputsMissing, gtMissStream) || res.StreamError == "" {
		t.Fatalf("missing %v, stream error %q", res.InputsMissing, res.StreamError)
	}
}

func TestSessionSubscriberNeverRegisters(t *testing.T) {
	shortLiveWaits(t)
	d := newFakeLiveDaemon(t)
	d.configure(false, false)
	sess := startGTSession(context.Background(), gtOptions{Socket: d.path, Comm: "gt-test", Targets: []string{"127.0.0.1:9"}, DialCap: 16, MaxEvents: 16}, d.fetch)
	defer sess.abort()
	if err := sess.Err(); err == nil || !strings.Contains(err.Error(), "did not register") {
		t.Fatalf("err = %v", err)
	}
	if sess.Log() != nil {
		t.Fatal("a failed session still hands out a dial log")
	}
	res := finishSession(sess)
	if res.Status == gtPass || !slices.Contains(res.InputsMissing, gtMissStream) {
		t.Fatalf("status %s missing %v", res.Status, res.InputsMissing)
	}
}

func TestSessionWithoutSocket(t *testing.T) {
	sess := startGTSession(context.Background(), gtOptions{Comm: "gt-test", Targets: []string{"127.0.0.1:9000"}}, nil)
	if sess.Log() != nil || sess.Err() != nil {
		t.Fatalf("log %v err %v", sess.Log(), sess.Err())
	}
	res := finishSession(sess)
	if res.Status != gtInputsMissing || !slices.Contains(res.InputsMissing, gtMissNoSocket) {
		t.Fatalf("status %s missing %v", res.Status, res.InputsMissing)
	}
	var nilSess *gtSession
	nilSess.abort()
	nilSess.quiesce(context.Background())
	if nilSess.Log() != nil || nilSess.Err() != nil {
		t.Fatal("a nil session must be inert")
	}
}

// A loss run subscribes to the live stream, records its dials and carries the
// ground_truth section; a run without a loss tolerance carries none. The
// stream here delivers no events at all, so every connect has neither a started
// event nor an outcome, and the result counts that for the mapper.
func TestLossRunCarriesGroundTruth(t *testing.T) {
	skipIfShort(t)
	fastSequence(t)
	shortLiveWaits(t)
	fakePATH(t, map[string]string{})
	target := selfTarget(t)
	live := newFakeLiveDaemon(t)
	metrics := func(call int) fakeReply {
		m := allCounters(map[string]uint64{"bpf_connect_started_emitted": 10 * uint64(call), "go_live_subscriber_drops": 0})
		m["live_subscribers"] = live.subs.Load()
		return okReply(m)
	}
	d := newFakeDaemon(t, metrics, func(int) fakeReply { return okReply(topBody(1_000)) })

	cfg := quickRateConfig(d, target)
	cfg.DaemonSocket = live.path
	res, err := runRatePoint(context.Background(), cfg, 200, 0, target)
	if err != nil {
		t.Fatal(err)
	}
	if res.GroundTruth != nil {
		t.Fatalf("a run with no loss tolerance has a ground_truth section: %+v", res.GroundTruth)
	}

	cfg.LossTolerance, cfg.HasLossTolerance = 3, true
	res, err = runRatePoint(context.Background(), cfg, 200, 1, target)
	if err != nil {
		t.Fatal(err)
	}
	gt := res.GroundTruth
	if gt == nil {
		t.Fatal("a loss run has no ground_truth section")
	}
	if gt.DialSuccesses == 0 || gt.DialsRecorded == 0 || uint64(gt.DialsRecorded) != gt.DialSuccesses || gt.DialsTruncated {
		t.Fatalf("dials: successes %d recorded %d truncated %v", gt.DialSuccesses, gt.DialsRecorded, gt.DialsTruncated)
	}
	if gt.ConnectCalls < gt.DialSuccesses || gt.DaemonEndpoint == "" {
		t.Fatalf("connects %d for %d successes, daemon endpoint %q", gt.ConnectCalls, gt.DialSuccesses, gt.DaemonEndpoint)
	}
	// No event reached the stream, so no connect has a started event or an
	// outcome. The result only counts that; the mapper judges it.
	if len(gt.Failures) != 0 || gt.NeitherEvent != int64(gt.ConnectCalls) {
		t.Fatalf("status %s failures %v neither %d connects %d", gt.Status, gt.Failures, gt.NeitherEvent, gt.ConnectCalls)
	}
	if pass, _ := gtCompleteness(kindLossRun, gt.counts(), gtTerms{}); pass {
		t.Fatal("a run that saw no events passed completeness with no counted losses")
	}
	if gt.SubscriberDrops == nil || *gt.SubscriberDrops != 0 || gt.Recording.NsPerRecord <= 0 {
		t.Fatalf("drops %v recording %+v", gt.SubscriberDrops, gt.Recording)
	}

	// With no daemon socket the section says its inputs are missing.
	cfg.DaemonSocket = ""
	res, err = runRatePoint(context.Background(), cfg, 200, 2, target)
	if err != nil {
		t.Fatal(err)
	}
	if res.GroundTruth == nil || res.GroundTruth.Status != gtInputsMissing || !slices.Contains(res.GroundTruth.InputsMissing, gtMissNoSocket) {
		t.Fatalf("no socket: %+v", res.GroundTruth)
	}
}

// The diagnostic against an agent whose metrics lack the newer loss counters
// and which delivers no outcomes: the report is written and the status is
// fail on completeness, which is what the pre-fix baseline must show.
func TestGroundTruthDiagnosticFailsOnLostOutcomes(t *testing.T) {
	fastSequence(t)
	shortLiveWaits(t)
	target := selfTarget(t)
	live := newFakeLiveDaemon(t)
	metrics := func(call int) fakeReply {
		m := allCounters(map[string]uint64{"go_live_subscriber_drops": 0, "bpf_connect_started_emitted": 5})
		m["live_subscribers"] = live.subs.Load()
		return okReply(m)
	}
	d := newFakeDaemon(t, metrics, nil)
	out := filepath.Join(t.TempDir(), "gt.json")
	cfg := groundTruthConfig{
		AgentPID: os.Getpid(), MetricsAddr: d.URL(), DaemonSocket: live.path, Workers: 2, NumIPs: 1,
		Duration: 150 * time.Millisecond, DialCap: 1 << 14, MaxEvents: 1 << 14, Comm: "gt-test", ClkTck: 100, Out: out,
		censusFor: func(string) censusSource { return censusSource{} },
	}
	rep, err := runGroundTruth(context.Background(), cfg, target)
	if err != nil {
		t.Fatal(err)
	}
	gt := rep.GroundTruth
	if rep.Pass || rep.Completeness.Pass || len(rep.Completeness.Detail) == 0 || !gt.Diagnostic || !rep.Diagnostic {
		t.Fatalf("pass %v completeness %+v status %s failures %v missing %v", rep.Pass, rep.Completeness, gt.Status, gt.Failures, gt.InputsMissing)
	}
	if gt.DialSuccesses == 0 || rep.Completeness.Terms != (gtTerms{}) {
		t.Fatalf("successes %d terms %+v", gt.DialSuccesses, rep.Completeness.Terms)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var back struct {
		Mode        string `json:"mode"`
		Complete    bool   `json:"complete"`
		GroundTruth struct {
			Status string `json:"status"`
		} `json:"ground_truth"`
		Completeness struct {
			Pass bool `json:"pass"`
		} `json:"completeness"`
		Pass bool `json:"pass"`
	}
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.Mode != "ground-truth-diagnostic" || !back.Complete || back.GroundTruth.Status != gt.Status || back.Completeness.Pass || back.Pass {
		t.Fatalf("report on disk = %+v", back)
	}
}

// Every HTTP client the bench uses inside a ground-truth session is the counted
// one: with a daemon that ends each connection, so that every request is one
// connect, the connects the daemon accepted after the closing /metrics read
// before the session are the ones the counter saw, and K is those less the
// session's own first read.
func TestRatePointCountsEveryHTTPConnect(t *testing.T) {
	skipIfShort(t)
	fastSequence(t)
	shortLiveWaits(t)
	fakePATH(t, map[string]string{})
	target := selfTarget(t)
	live := newFakeLiveDaemon(t)
	var d *fakeDaemon
	var atOuterPre atomic.Uint64
	metrics := func(call int) fakeReply {
		m := allCounters(map[string]uint64{"bpf_connect_started_emitted": 10 * uint64(call), "go_live_subscriber_drops": 0})
		m["live_subscribers"] = live.subs.Load()
		if call == 1 { // the outer pre read: the second /metrics read of a run
			atOuterPre.Store(d.newConns.Load())
		}
		return okReply(m)
	}
	d = newFakeDaemon(t, metrics, func(int) fakeReply { return okReply(topBody(1_000)) })
	d.closeConns.Store(true)

	cfg := quickRateConfig(d, target)
	cfg.DaemonSocket = live.path
	cfg.LossTolerance, cfg.HasLossTolerance = 3, true
	res, err := runRatePoint(context.Background(), cfg, 200, 0, target)
	if err != nil {
		t.Fatal(err)
	}
	after := d.newConns.Load() - atOuterPre.Load()
	if res.ObserverConnects <= 1 || uint64(res.ObserverConnects) != after {
		t.Fatalf("the daemon accepted %d connections after the outer pre read, the counter saw %d", after, res.ObserverConnects)
	}
	gt := res.GroundTruth
	if gt == nil || gt.BenchConnects != uint64(res.ObserverConnects)-1 {
		t.Fatalf("K = %+v, want the counter's %d less the session's first read", gt, res.ObserverConnects)
	}
}

func TestGroundTruthCmdCountsEveryHTTPConnect(t *testing.T) {
	fastSequence(t)
	shortLiveWaits(t)
	target := selfTarget(t)
	live := newFakeLiveDaemon(t)
	var d *fakeDaemon
	var atBefore atomic.Uint64
	metrics := func(call int) fakeReply {
		m := allCounters(map[string]uint64{"go_live_subscriber_drops": 0, "bpf_connect_started_emitted": 5})
		m["live_subscribers"] = live.subs.Load()
		if call == 1 { // the session's own first read, taken just before K starts
			atBefore.Store(d.newConns.Load())
		}
		return okReply(m)
	}
	d = newFakeDaemon(t, metrics, nil)
	d.closeConns.Store(true)
	cfg := groundTruthConfig{
		AgentPID: os.Getpid(), MetricsAddr: d.URL(), DaemonSocket: live.path, Workers: 2, NumIPs: 1,
		Duration: 150 * time.Millisecond, DialCap: 1 << 14, MaxEvents: 1 << 14, Comm: "gt-test", ClkTck: 100,
		Out:       filepath.Join(t.TempDir(), "gt.json"),
		censusFor: func(string) censusSource { return censusSource{} },
	}
	rep, err := runGroundTruth(context.Background(), cfg, target)
	if err != nil {
		t.Fatal(err)
	}
	want := d.newConns.Load() - atBefore.Load()
	if want < 2 || rep.GroundTruth.BenchConnects != want {
		t.Fatalf("K = %d, the daemon accepted %d connections after the session's first read", rep.GroundTruth.BenchConnects, want)
	}
}

func TestDialLogKeepsFailedWindows(t *testing.T) {
	l := newDialLog(2)
	l.noteError(100, 2100, 1)
	l.noteError(0, 50, 0)    // the Control hook never ran: counted, no window
	l.noteError(300, 200, 0) // end before start: counted, no window
	d := l.snapshot()
	if d.Errors != 3 || d.FailedTruncated || !slices.Equal(d.Failed, []failedDial{{StartNS: 100, EndNS: 2100, Dest: 1}}) {
		t.Fatalf("snapshot = %+v", d)
	}
	for i := 0; i < gtFailedDialCap+5; i++ {
		l.noteError(100, 200, 0)
	}
	d = l.snapshot()
	if len(d.Failed) != gtFailedDialCap || !d.FailedTruncated || d.Errors != uint64(3+gtFailedDialCap+5) {
		t.Fatalf("failed %d truncated %v errors %d", len(d.Failed), d.FailedTruncated, d.Errors)
	}
}
