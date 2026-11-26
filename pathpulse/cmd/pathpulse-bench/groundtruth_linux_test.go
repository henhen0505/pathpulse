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
	before := monoNowNS()
	conn, start, err := dialStamped(target, time.Second)
	end := monoNowNS()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if before == 0 || start == 0 || !(before <= start && start <= end) {
		t.Fatalf("clock readings out of order: before %d start %d end %d", before, start, end)
	}
	l := newDialLog(4)
	l.addSuccess(conn, start, end, 3)
	d := l.snapshot()
	if len(d.Recs) != 1 || d.Successes != 1 || d.Unrecorded != 0 {
		t.Fatalf("snapshot = %+v", d)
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
	l.noteError()
	d := l.snapshot()
	if len(d.Recs) != 2 || d.Cap != 2 || d.Successes != 6 || d.Unrecorded != 4 || d.Errors != 1 {
		t.Fatalf("snapshot = %+v", d)
	}
	var nilLog *dialLog
	nilLog.noteError() // must not panic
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
	if len(d.Recs) != 3 || d.Successes != 3 || d.Errors != 0 {
		t.Fatalf("snapshot = %+v", d)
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
	if d := g2.log.snapshot(); len(d.Recs) != 0 || d.Errors != 1 || d.Successes != 0 || g2.errors.Load() != 1 {
		t.Fatalf("refused dial: snapshot = %+v", d)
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
	m := map[string]uint64{"live_subscribers": d.subs.Load(), "go_live_subscriber_drops": 0}
	for _, k := range gtLossKeys {
		m[k] = 0
	}
	return m, nil
}

func shortLiveWaits(t *testing.T) {
	t.Helper()
	oldLimit, oldPoll, oldQuiet, oldQLimit := liveSubscribeLimit, liveSubscribePoll, liveQuiet, liveQuietLimit
	liveSubscribeLimit, liveSubscribePoll, liveQuiet, liveQuietLimit = 300*time.Millisecond, 5*time.Millisecond, 80*time.Millisecond, 3*time.Second
	t.Cleanup(func() {
		liveSubscribeLimit, liveSubscribePoll, liveQuiet, liveQuietLimit = oldLimit, oldPoll, oldQuiet, oldQLimit
	})
}

// eventsFor returns a started and an outcome event for every recorded dial,
// as the daemon would send them, from the generator's own comm.
func eventsFor(recs []dialRecord, comm string, dst netip.AddrPort, outcome string) []bpf.Event {
	var out []bpf.Event
	for _, r := range recs {
		src := netip.AddrPortFrom(netip.AddrFrom4(r.Addr), r.Port)
		mid := (r.StartNS + r.EndNS) / 2
		out = append(out,
			bpf.Event{SchemaVersion: 2, Kind: "connect_started", TGID: uint32(os.Getpid()), TID: 5, Command: comm, Source: src, Destination: dst, ObservedAtNS: mid},
			bpf.Event{SchemaVersion: 2, Kind: "connect_outcome", Outcome: outcome, OldState: 2, TGID: uint32(os.Getpid()), TID: 5, Command: comm, Source: src, Destination: dst, ObservedAtNS: r.EndNS, ConnectStartNS: mid},
		)
	}
	return out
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
	pre, post := okLossMetrics()
	return sess.finish(gtFinish{MetricsPre: pre, MetricsPost: post, Drained: true, RunSeconds: 0.1, AllowMissingLoss: false, Accounting: &exactAccounting{Terms: statDeltas{termU: 0}}})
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
	d.send(t, eventsFor(snap.Recs, "gt-test", netip.MustParseAddrPort(target), "established")...)
	res := finishSession(sess)

	n := uint64(len(snap.Recs))
	if res.Matched != 2*n || res.EstablishedMatchedDial != n || res.EventsTotal != 2*n || res.Completeness.Successes != n {
		t.Fatalf("matched %d established %d events %d successes %d, want %d dials", res.Matched, res.EstablishedMatchedDial, res.EventsTotal, res.Completeness.Successes, n)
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

func TestSessionLostOutcomesFailCompleteness(t *testing.T) {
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
	for i, e := range eventsFor(snap.Recs, "gt-test", netip.MustParseAddrPort(target), "established") {
		if e.Kind == "connect_outcome" && (i/2)%2 == 0 {
			continue
		}
		evs = append(evs, e)
	}
	d.send(t, evs...)
	res := finishSession(sess)
	if res.Status != gtFail || !slices.Contains(res.Failures, gtFailCompleteness) || res.Completeness.Shortfall <= 0 || res.Completeness.CountedLosses != 0 {
		t.Fatalf("status %s failures %v completeness %+v", res.Status, res.Failures, res.Completeness)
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
	d.send(t, eventsFor(snap.Recs, "gt-test", netip.MustParseAddrPort(target), "established")...)
	res := finishSession(sess)
	if !res.EventsTruncated || !res.Truncated || res.EventsStored != 3 || res.EventsTotal != 2*uint64(len(snap.Recs)) {
		t.Fatalf("truncated %v stored %d total %d", res.EventsTruncated, res.EventsStored, res.EventsTotal)
	}
	if !slices.Contains(res.InputsMissing, gtMissEventTrunc) || slices.Contains(res.Failures, gtFailCompleteness) {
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
// stream here delivers no events at all, so every success is missing an
// outcome with nothing counted: completeness must fail.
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
	if gt.Completeness.Successes == 0 || gt.DialsRecorded == 0 || uint64(gt.DialsRecorded) != gt.DialSuccesses || gt.DialsTruncated {
		t.Fatalf("dials: successes %d recorded %d truncated %v", gt.DialSuccesses, gt.DialsRecorded, gt.DialsTruncated)
	}
	if gt.Status != gtFail || !slices.Contains(gt.Failures, gtFailCompleteness) {
		t.Fatalf("status %s failures %v missing %v", gt.Status, gt.Failures, gt.InputsMissing)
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
	if rep.Pass || gt.Status != gtFail || !slices.Contains(gt.Failures, gtFailCompleteness) || !gt.Diagnostic || !rep.Diagnostic {
		t.Fatalf("pass %v status %s failures %v missing %v", rep.Pass, gt.Status, gt.Failures, gt.InputsMissing)
	}
	if gt.Completeness.Successes == 0 || gt.Completeness.CountedLosses != 0 || len(gt.Completeness.Losses.Missing) == 0 {
		t.Fatalf("completeness = %+v", gt.Completeness)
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
	}
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.Mode != "ground-truth-diagnostic" || !back.Complete || back.GroundTruth.Status != gtFail {
		t.Fatalf("report on disk = %+v", back)
	}
}
