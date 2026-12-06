package main

// The bench's subscription to the agent's live stream (one request line on the
// daemon's Unix socket, then NDJSON events; ADR 0005). It is a loss-run and
// ground-truth-diagnostic tool only: the daemon encodes every event to this
// client, which costs agent CPU, so a run with a subscriber is never a CPU
// measurement. CPU blocks read no live stream.
//
// Events are buffered (bounded) and joined after the run, because a dial's
// record is written when the dial returns, which can be after its events
// arrive.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Package vars so tests can shorten the waits.
var (
	// liveSubscribeLimit bounds the wait for the daemon to register the
	// subscriber; registration is fire-and-forget on the daemon's side.
	liveSubscribeLimit = 5 * time.Second
	liveSubscribePoll  = 50 * time.Millisecond
	// liveQuiet is how long the stream must be silent, after the pipeline has
	// drained, before it is closed; liveQuietLimit bounds the wait.
	liveQuiet      = 500 * time.Millisecond
	liveQuietLimit = 10 * time.Second
)

// liveWire is the part of an event line the join reads. The daemon's error
// reply on a failed subscription is {"error": "..."}.
type liveWire struct {
	Error          string         `json:"error"`
	Kind           string         `json:"kind"`
	Outcome        string         `json:"outcome"`
	OldState       uint8          `json:"old_state"`
	TGID           uint32         `json:"tgid"`
	TID            uint32         `json:"tid"`
	Command        string         `json:"command"`
	Source         netip.AddrPort `json:"source"`
	Destination    netip.AddrPort `json:"destination"`
	ObservedAtNS   uint64         `json:"observed_at_ns"`
	ConnectStartNS uint64         `json:"connect_start_ns"`
}

// liveCollector reads one live stream into a bounded buffer.
type liveCollector struct {
	conn      net.Conn
	maxEvents int
	strs      *gtStrings

	// Written by the reader goroutine only, read after done is closed.
	events       []gtEvent
	truncated    bool
	decodeErrors uint64
	err          error

	total   atomic.Uint64
	lastNS  atomic.Int64 // wall time of the last event, unix ns
	closing atomic.Bool
	done    chan struct{}
	once    sync.Once
}

// startLiveCollector subscribes on socketPath and starts reading. It returns
// once the request is sent; the daemon registers the subscriber later (see
// waitSubscribed).
func startLiveCollector(ctx context.Context, socketPath string, maxEvents int) (*liveCollector, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", socketPath, err)
	}
	if _, err := conn.Write([]byte("{\"type\":\"live\"}\n")); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("send live request: %w", err)
	}
	c := &liveCollector{conn: conn, maxEvents: maxEvents, strs: newGTStrings(), done: make(chan struct{})}
	c.lastNS.Store(time.Now().UnixNano())
	go c.run()
	return c, nil
}

func (c *liveCollector) run() {
	defer close(c.done)
	dec := json.NewDecoder(bufio.NewReaderSize(c.conn, 1<<20))
	for {
		var w liveWire
		if err := dec.Decode(&w); err != nil {
			switch {
			case c.closing.Load():
			case errors.Is(err, io.EOF):
				c.err = errors.New("the daemon closed the live stream")
			default:
				c.decodeErrors++
				c.err = fmt.Errorf("read live stream: %w", err)
			}
			return
		}
		if w.Error != "" {
			c.err = fmt.Errorf("daemon refused the live request: %s", w.Error)
			return
		}
		c.total.Add(1)
		c.lastNS.Store(time.Now().UnixNano())
		ev := gtEvent{
			TGID: w.TGID, TID: w.TID, Src: endpointOf(w.Source), Dst: endpointOf(w.Destination),
			Comm: c.strs.id(w.Command), Outcome: c.strs.id(w.Outcome), OldState: w.OldState, StartNS: w.ConnectStartNS,
		}
		switch w.Kind {
		case "connect_started":
			ev.Kind, ev.StartNS = gtKindStarted, w.ObservedAtNS
		case "connect_outcome":
			ev.Kind = gtKindOutcome
		case "retransmit":
			ev.Kind = gtKindRetransmit
		}
		if len(c.events) >= c.maxEvents {
			c.truncated = true
			continue
		}
		c.events = append(c.events, ev)
	}
}

// waitQuiet blocks until the stream has been silent for quiet, or limit passes.
// It reports whether the silence was reached.
func (c *liveCollector) waitQuiet(ctx context.Context, quiet, limit time.Duration) bool {
	deadline := time.Now().Add(limit)
	for {
		since := time.Since(time.Unix(0, c.lastNS.Load()))
		if since >= quiet {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		select {
		case <-time.After(quiet - since):
		case <-c.done:
			return true
		case <-ctx.Done():
			return false
		}
	}
}

// close ends the subscription and waits for the reader. It is idempotent.
func (c *liveCollector) close() {
	c.once.Do(func() {
		c.closing.Store(true)
		_ = c.conn.Close()
		<-c.done
	})
}

// gtSession is one run's ground-truth collection: the dial log, the live
// subscription and the facts the result needs. A session with no daemon socket
// has neither and reports that its inputs are missing.
type gtSession struct {
	log       *dialLog
	col       *liveCollector
	startErr  error
	noSocket  bool
	comm      string
	pid       int
	pidNS     pidNSCheck
	targets   []gtEndpoint
	nsPerRec  float64
	diag      bool
	quietDone bool
	quiet     bool
	startedAt time.Time

	// daemon is the daemon's HTTP endpoint, which the bench polls. benchConnects
	// reads the count of connects the bench's HTTP client has made and k0 is its
	// value when the subscription started.
	daemon        *gtEndpoint
	benchConnects func() uint64
	k0            uint64
}

// gtOptions configure a session.
type gtOptions struct {
	Socket     string
	Comm       string
	Targets    []string // "ip:port"
	DialCap    int
	MaxEvents  int
	Diagnostic bool
	// BenchConnects reads the connects the bench's own HTTP client has made
	// (connCounter.Count). Every HTTP client the run uses inside the session must
	// be the counted one.
	BenchConnects func() uint64
	// DaemonEndpoint is the daemon's HTTP address as an IPv4-literal "ip:port".
	// The generator's events to it are the bench's polling and are excluded.
	DaemonEndpoint string
}

// startGTSession subscribes and waits until the daemon reports the subscriber
// registered, so no event of the load that follows is missed. fetch reads
// /metrics. A failure is kept in the session, not returned: the run goes on
// and its ground truth reports a stream error.
func startGTSession(ctx context.Context, opts gtOptions, fetch func() (map[string]uint64, error)) *gtSession {
	s := &gtSession{comm: opts.Comm, pid: os.Getpid(), pidNS: checkPIDNamespace(readPIDNamespaceLink), diag: opts.Diagnostic, benchConnects: opts.BenchConnects}
	for _, t := range opts.Targets {
		ap, err := netip.ParseAddrPort(t)
		if err != nil {
			s.startErr = fmt.Errorf("target %q: %w", t, err)
			return s
		}
		s.targets = append(s.targets, endpointOf(ap))
	}
	if opts.DaemonEndpoint != "" {
		ap, err := netip.ParseAddrPort(opts.DaemonEndpoint)
		if err != nil || !ap.Addr().Is4() {
			s.startErr = fmt.Errorf("daemon endpoint %q is not an IPv4 ip:port", opts.DaemonEndpoint)
			return s
		}
		ep := endpointOf(ap)
		s.daemon = &ep
	}
	if opts.Socket == "" {
		s.noSocket = true
		return s
	}
	before, err := fetch()
	if err != nil {
		s.startErr = fmt.Errorf("read live_subscribers: %w", err)
		return s
	}
	s.nsPerRec = measureRecordCost(100_000)
	s.log = newDialLog(opts.DialCap)
	if s.benchConnects != nil {
		s.k0 = s.benchConnects()
	}
	col, err := startLiveCollector(ctx, opts.Socket, opts.MaxEvents)
	if err != nil {
		s.startErr = err
		return s
	}
	s.col = col
	deadline := time.Now().Add(liveSubscribeLimit)
	for {
		m, err := fetch()
		if err != nil {
			s.startErr = fmt.Errorf("read live_subscribers: %w", err)
			return s
		}
		if m["live_subscribers"] > before["live_subscribers"] {
			s.startedAt = time.Now()
			return s
		}
		select {
		case <-col.done:
			s.startErr = col.err
			if s.startErr == nil {
				s.startErr = errors.New("the live stream ended before the subscriber registered")
			}
			return s
		default:
		}
		if !time.Now().Before(deadline) {
			s.startErr = fmt.Errorf("the daemon did not register the live subscriber within %v", liveSubscribeLimit)
			return s
		}
		select {
		case <-time.After(liveSubscribePoll):
		case <-ctx.Done():
			s.startErr = ctx.Err()
			return s
		}
	}
}

// Log is the dial log the load must record into; nil when there is none (no
// socket, or the subscription failed), in which case the load runs unrecorded.
func (s *gtSession) Log() *dialLog {
	if s == nil || s.startErr != nil {
		return nil
	}
	return s.log
}

// Err is why the session could not start, if it could not.
func (s *gtSession) Err() error {
	if s == nil {
		return nil
	}
	return s.startErr
}

// quiesce waits for the stream to go silent. Call it after the generator has
// stopped and the daemon's pipeline has drained, before the closing /metrics
// read.
func (s *gtSession) quiesce(ctx context.Context) {
	if s == nil || s.col == nil || s.quietDone {
		return
	}
	s.quietDone = true
	s.quiet = s.col.waitQuiet(ctx, liveQuiet, liveQuietLimit)
}

// abort closes the subscription without a result. Safe on nil and repeatedly.
func (s *gtSession) abort() {
	if s != nil && s.col != nil {
		s.col.close()
	}
}

// gtFinish is what a run supplies when it ends.
type gtFinish struct {
	MetricsPre, MetricsPost map[string]uint64
	Drained                 bool
	RunSeconds              float64
}

// finish closes the subscription and evaluates the run. The bench's connects
// are read after the subscription is closed, so every event the stream could
// carry for them has been counted by then.
func (s *gtSession) finish(f gtFinish) *groundTruthResult {
	run := gtRun{
		GenComm: s.comm, GenTGID: uint32(s.pid), PIDNS: s.pidNS, Targets: s.targets, Daemon: s.daemon,
		MetricsPre: f.MetricsPre, MetricsPost: f.MetricsPost,
		Drained: f.Drained, Diagnostic: s.diag, Strings: newGTStrings(), QuietReached: true,
	}
	if f.MetricsPre != nil && f.MetricsPost != nil {
		if d, err := counterDelta(f.MetricsPre, f.MetricsPost, "go_live_subscriber_drops"); err == nil {
			run.Drops = &d
		}
	}
	switch {
	case s.noSocket:
		run.StreamErr = gtMissNoSocket
	case s.startErr != nil:
		run.StreamErr = s.startErr.Error()
	}
	if s.col != nil {
		s.col.close()
		run.Events, run.Strings = s.col.events, s.col.strs
		run.EventsTotal, run.EventsTruncated = s.col.total.Load(), s.col.truncated
		run.DecodeErrors, run.QuietReached = s.col.decodeErrors, s.quiet
		if s.col.err != nil && run.StreamErr == "" {
			run.StreamErr = s.col.err.Error()
		}
	}
	if s.benchConnects != nil && s.col != nil {
		run.BenchConnects = s.benchConnects() - s.k0
	}
	if s.log != nil {
		d := s.log.snapshot()
		run.Dials, run.DialCap, run.ConnectCalls, run.Successes, run.DialErrors, run.Unrecorded = d.Recs, d.Cap, d.ConnectCalls, d.Successes, d.Errors, d.Unrecorded
		run.FailedDials, run.FailedTruncated = d.Failed, d.FailedTruncated
		run.Recording = recordingInfo(d, s.nsPerRec, f.RunSeconds)
	}
	res := evaluateGroundTruth(run)
	return &res
}

// subscriberDropsNotice tells the operator that the daemon dropped events for
// the subscriber, which leaves the run's ground truth with inputs missing, and
// what to lower to avoid it. It returns "" when nothing was dropped or the count
// could not be read.
func subscriberDropsNotice(gt *groundTruthResult, remedy string) string {
	if gt == nil || gt.SubscriberDrops == nil || *gt.SubscriberDrops <= 0 {
		return ""
	}
	return fmt.Sprintf("the daemon dropped %d live events for this subscriber, so the ground truth has inputs missing; %s", *gt.SubscriberDrops, remedy)
}
