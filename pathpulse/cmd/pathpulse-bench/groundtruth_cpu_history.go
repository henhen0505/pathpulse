package main

// Wiring of the CPU-block ground truth (groundtruth_cpu.go) into an overhead
// on arm. The daemon keeps the last 24 completed aggregation windows and serves
// them on its Unix socket ("windows" request). After the arm's load has
// drained, the bench:
//
//  1. waits until the daemon's in-progress window started after the drain end,
//     so every window that holds an arm event has completed. The aggregator
//     closes a window only when the next event arrives, so each poll is an
//     HTTP request to the daemon: its connect is such an event. This happens
//     after the measurement window and the daemon-side counters were read;
//  2. reads the windows once (since_ns = load start);
//  3. keeps the windows that overlap [load start, drain end], sums the
//     generator's edges and runs checkCPUBlock with the arm's own counts.
//
// The off arm has no daemon, so it has no ground truth ("not_applicable").
//
// The arm's ground truth lacks inputs when the daemon errors, the history
// dropped a window of the span, the wait for the last window ran out, a used
// window also overlaps another arm's load interval, a used window dropped edges
// to the aggregator's cardinality bound, or the load did not drain.
// Missing inputs are recorded, never checked around. This only records; the
// gates read it elsewhere.
//
// Clock: every instant here is CLOCK_MONOTONIC in ns, the base of the agent's
// window bounds (monoNowNS).

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

// Arm-level ground-truth statuses beyond checkCPUBlock's own (gtPass, gtFail,
// gtInputsMissing).
const gtNotApplicable = "not_applicable"

// Reasons an arm's window inputs are missing.
const (
	gtMissWindowSource      = "window_source_unavailable"
	gtMissLoadNotDrained    = "load_not_drained"
	gtMissLoadInterval      = "load_interval_unavailable"
	gtMissWindowLength      = "window_length_unknown"
	gtMissSelfComm          = "generator_comm_unreadable"
	gtMissDaemonError       = "daemon_error"
	gtMissWindowNotComplete = "last_window_not_completed"
	gtMissWindowDropped     = "window_dropped"
	gtMissArmOverlap        = "window_overlaps_other_arm"
	gtMissTargets           = "targets_unknown"
)

const (
	// defaultAgentWindow is the daemon's --window default (cmd/pathpulse).
	defaultAgentWindow = 5 * time.Second
	// windowWaitMargin is added to one window length when waiting for the last
	// window to complete.
	windowWaitMargin = 5 * time.Second
	windowWaitPoll   = 250 * time.Millisecond
	windowsTimeout   = 30 * time.Second
)

// windowEdgeWire, windowWire and windowsWire mirror internal/agent's
// WindowsResponse (only the fields the bench reads; the JSON names are the
// agent's). TestWindowsWireMatchesAgent checks the mirror against the agent.
type windowEdgeWire struct {
	TGID            uint32 `json:"tgid"`
	Command         string `json:"command"`
	DestinationAddr string `json:"destination_addr"`
	DestinationPort uint16 `json:"destination_port"`
	Attempts        uint64 `json:"attempts"`
	Established     uint64 `json:"established"`
	Failed          uint64 `json:"failed"`
}

type windowWire struct {
	StartNS                 uint64           `json:"start_ns"`
	EndNS                   uint64           `json:"end_ns"`
	EdgeCardinalityOverflow uint64           `json:"edge_cardinality_overflow"`
	Edges                   []windowEdgeWire `json:"edges"`
}

type windowsWire struct {
	Windows      []windowWire `json:"windows"`
	Dropped      bool         `json:"dropped"`
	DroppedTotal uint64       `json:"dropped_total"`
}

// windowsQueryFn reads the daemon's retained windows that ended after sinceNS.
type windowsQueryFn func(ctx context.Context, socketPath string, sinceNS uint64) (windowsWire, error)

// windowTruthSource is how an arm reads the daemon's windows. A zero value (no
// Query) leaves the arm's ground truth as inputs missing.
type windowTruthSource struct {
	Query windowsQueryFn
	// CurrentStart returns the start of the daemon's in-progress window (0 when
	// it has none). The request is itself a connection to the daemon.
	CurrentStart func(client *http.Client, base string) (uint64, error)
}

// liveWindowTruthSource reads the real daemon: the Unix socket for windows and
// /api/v1/top for the in-progress window.
func liveWindowTruthSource() windowTruthSource {
	return windowTruthSource{
		Query: queryWindowsSocket,
		CurrentStart: func(client *http.Client, base string) (uint64, error) {
			top, err := fetchTop(client, base, defaultAgentWindow)
			if err != nil {
				return 0, err
			}
			return top.Window.StartNS, nil
		},
	}
}

// queryWindowsSocket sends one "windows" request on the daemon's Unix socket.
// It registers no live subscriber.
func queryWindowsSocket(ctx context.Context, socketPath string, sinceNS uint64) (windowsWire, error) {
	cctx, cancel := context.WithTimeout(ctx, windowsTimeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(cctx, "unix", socketPath)
	if err != nil {
		return windowsWire{}, fmt.Errorf("dial %s: %w", socketPath, err)
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := cctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	req := struct {
		Type    string `json:"type"`
		SinceNS uint64 `json:"since_ns,omitempty"`
	}{Type: "windows", SinceNS: sinceNS}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return windowsWire{}, fmt.Errorf("send windows request: %w", err)
	}
	var raw struct {
		windowsWire
		Error string `json:"error"`
	}
	if err := json.NewDecoder(conn).Decode(&raw); err != nil {
		return windowsWire{}, fmt.Errorf("read windows response: %w", err)
	}
	if raw.Error != "" {
		return windowsWire{}, fmt.Errorf("windows: %s", raw.Error)
	}
	return raw.windowsWire, nil
}

// loadInterval is one arm's load span, monotonic ns.
type loadInterval struct {
	Label    string
	Block    int
	Position int
	StartNS  uint64
	EndNS    uint64
}

// intervalLog is every arm's load interval in the run, so a window of one
// arm's daemon can be checked against the other arms' loads.
type intervalLog struct {
	mu   sync.Mutex
	list []loadInterval
}

// add records an interval and returns its id.
func (l *intervalLog) add(iv loadInterval) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.list = append(l.list, iv)
	return len(l.list) - 1
}

// setEnd closes interval id.
func (l *intervalLog) setEnd(id int, endNS uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.list[id].EndNS = endNS
}

// overlapping returns the intervals other than id that window w overlaps. An
// interval still open (EndNS 0) extends to the end of time.
func (l *intervalLog) overlapping(id int, w windowWire) []loadInterval {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []loadInterval
	for i, iv := range l.list {
		if i == id {
			continue
		}
		if windowOverlaps(w, iv.StartNS, iv.EndNS) {
			out = append(out, iv)
		}
	}
	return out
}

// windowOverlaps is whether window w holds any instant of [startNS, endNS]. A
// window covers [StartNS, EndNS). endNS 0 means the interval has no end yet.
func windowOverlaps(w windowWire, startNS, endNS uint64) bool {
	if w.EndNS <= startNS {
		return false
	}
	return endNS == 0 || w.StartNS <= endNS
}

// selectWindows returns the windows that overlap [loadStartNS, loadEndNS].
func selectWindows(ws []windowWire, loadStartNS, loadEndNS uint64) []windowWire {
	var out []windowWire
	for _, w := range ws {
		if windowOverlaps(w, loadStartNS, loadEndNS) {
			out = append(out, w)
		}
	}
	return out
}

// windowEdges is a window's edges as checkCPUBlock takes them.
func windowEdges(w windowWire) []gtEdge {
	out := make([]gtEdge, 0, len(w.Edges))
	for _, e := range w.Edges {
		out = append(out, gtEdge{
			TGID: e.TGID, Command: e.Command, DestAddr: e.DestinationAddr, DestPort: e.DestinationPort,
			Attempts: e.Attempts, Established: e.Established, Failed: e.Failed,
		})
	}
	return out
}

// cpuArmGroundTruth is the ground_truth_cpu section of an arm.
type cpuArmGroundTruth struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	// InputsMissing lists why the arm's windows could not be used; with any, the
	// check is not run.
	InputsMissing []string `json:"inputs_missing"`
	Detail        []string `json:"detail,omitempty"`

	LoadStartNS uint64 `json:"load_start_ns,omitempty"`
	LoadEndNS   uint64 `json:"load_end_ns,omitempty"`
	SinceNS     uint64 `json:"since_ns,omitempty"`
	// WaitedMS is how long the arm waited for the last window to complete, and
	// Nudges the connects its polls made to the daemon to get there.
	WaitedMS         int64  `json:"waited_ms"`
	Nudges           uint64 `json:"nudges"`
	WindowsRead      int    `json:"windows_read"`
	WindowsUsed      int    `json:"windows_used"`
	HistoryDropped   bool   `json:"history_dropped"`
	HistoryDroppedN  uint64 `json:"history_dropped_total"`
	UsedEdgeOverflow uint64 `json:"used_edge_cardinality_overflow"`

	Check *cpuBlockGroundTruth `json:"check,omitempty"`
}

func (g *cpuArmGroundTruth) missing(code string, detail string) {
	g.InputsMissing = append(g.InputsMissing, code)
	if detail != "" {
		g.Detail = append(g.Detail, code+": "+detail)
	}
}

// cpuTruthInput is what an on arm hands its ground truth.
type cpuTruthInput struct {
	Target string
	NumIPs int
	// Window is the daemon's --window ("" for its default).
	Window string
	Socket string
	Base   string
	// IntervalID is the arm's entry in the interval log.
	IntervalID  int
	LoadStartNS uint64
	LoadEndNS   uint64
	Drained     bool
	Final       loadCounts
}

// notApplicableCPUTruth is the off arm's record.
func notApplicableCPUTruth() *cpuArmGroundTruth {
	return &cpuArmGroundTruth{Status: gtNotApplicable, Reason: "no agent in this arm, so no windows to check against", InputsMissing: []string{}}
}

// cpuArmTruth waits for the arm's last window, reads the windows and runs the
// check. A non-nil error is the run's context ending.
func (e *overheadEnv) cpuArmTruth(ctx context.Context, in cpuTruthInput) (*cpuArmGroundTruth, error) {
	g := &cpuArmGroundTruth{InputsMissing: []string{}, LoadStartNS: in.LoadStartNS, LoadEndNS: in.LoadEndNS}
	finish := func() (*cpuArmGroundTruth, error) {
		if len(g.InputsMissing) > 0 {
			g.Status = gtInputsMissing
		}
		return g, nil
	}

	if !in.Drained {
		g.missing(gtMissLoadNotDrained, "the generator's counts were not final")
	}
	if e.windowTruth.Query == nil || e.windowTruth.CurrentStart == nil || e.monoNow == nil || e.intervals == nil {
		g.missing(gtMissWindowSource, "")
	}
	if in.LoadStartNS == 0 || in.LoadEndNS == 0 || in.LoadEndNS < in.LoadStartNS {
		g.missing(gtMissLoadInterval, fmt.Sprintf("start %d end %d", in.LoadStartNS, in.LoadEndNS))
	}
	windowLen := defaultAgentWindow
	if in.Window != "" {
		d, err := time.ParseDuration(in.Window)
		if err != nil || d <= 0 {
			g.missing(gtMissWindowLength, fmt.Sprintf("--window %q", in.Window))
		} else {
			windowLen = d
		}
	}
	targets, err := closedTargets(in.Target, in.NumIPs)
	if err != nil {
		g.missing(gtMissTargets, err.Error())
	}
	comm, err := selfComm()
	if err != nil {
		g.missing(gtMissSelfComm, err.Error())
	}
	if len(g.InputsMissing) > 0 {
		return finish()
	}

	nudge, nudges := newNudgeClient()
	waited, err := e.waitLastWindow(ctx, in, windowLen, nudge, g)
	g.WaitedMS, g.Nudges = waited.Milliseconds(), nudges.Count()
	if err != nil {
		return nil, err
	}
	if len(g.InputsMissing) > 0 {
		return finish()
	}

	g.SinceNS = in.LoadStartNS
	resp, err := e.windowTruth.Query(ctx, in.Socket, g.SinceNS)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		g.missing(gtMissDaemonError, err.Error())
		return finish()
	}
	g.WindowsRead = len(resp.Windows)
	g.HistoryDropped, g.HistoryDroppedN = resp.Dropped, resp.DroppedTotal
	if resp.Dropped {
		g.missing(gtMissWindowDropped, "the daemon evicted a window that ended after the load started")
	}
	used := selectWindows(resp.Windows, in.LoadStartNS, in.LoadEndNS)
	g.WindowsUsed = len(used)
	var windows [][]gtEdge
	for _, w := range used {
		g.UsedEdgeOverflow += w.EdgeCardinalityOverflow
		for _, iv := range e.intervals.overlapping(in.IntervalID, w) {
			g.missing(gtMissArmOverlap, fmt.Sprintf("window [%d,%d) overlaps arm %s (block %d, position %d) load [%d,%d]",
				w.StartNS, w.EndNS, iv.Label, iv.Block, iv.Position, iv.StartNS, iv.EndNS))
		}
		windows = append(windows, windowEdges(w))
	}
	if g.UsedEdgeOverflow > 0 {
		g.missing(gtMissEdgeOverflow, fmt.Sprintf("%d edges did not fit the aggregator's bound in the windows used", g.UsedEdgeOverflow))
	}
	if len(g.InputsMissing) > 0 {
		return finish()
	}

	tgts := make(map[string]bool, len(targets))
	for _, t := range targets {
		tgts[t] = true
	}
	check := checkCPUBlock(cpuBlockInput{
		Windows: windows, Comm: comm, TGID: uint32(os.Getpid()), PIDNS: checkPIDNamespace(readPIDNamespaceLink),
		Targets:      tgts,
		ConnectCalls: in.Final.ConnectCalls, Successes: in.Final.Attempts - in.Final.Errors,
	})
	g.Check = &check
	g.Status = check.Status
	return g, nil
}

// newNudgeClient returns the arm's client for polling the daemon's in-progress
// window. The aggregator closes a window only when the next event arrives, and
// a connect is the event, so every poll has to open a new connection: no
// keep-alive. The counter reads how many connects the polls made.
func newNudgeClient() (*http.Client, *connCounter) {
	c := &connCounter{}
	tr := countingTransport(c)
	tr.DisableKeepAlives = true
	return &http.Client{Timeout: 10 * time.Second, Transport: tr}, c
}

// waitLastWindow polls with client until the daemon's in-progress window
// started after the load's end, for at most one window length plus
// windowWaitMargin. It records a missing input on a daemon error or a timeout
// and returns the time spent. A non-nil error is the context ending.
func (e *overheadEnv) waitLastWindow(ctx context.Context, in cpuTruthInput, windowLen time.Duration, client *http.Client, g *cpuArmGroundTruth) (time.Duration, error) {
	t0 := e.now()
	deadline := t0.Add(windowLen + windowWaitMargin)
	for {
		start, err := e.windowTruth.CurrentStart(client, in.Base)
		if err != nil {
			if ctx.Err() != nil {
				return e.now().Sub(t0), ctx.Err()
			}
			g.missing(gtMissDaemonError, err.Error())
			return e.now().Sub(t0), nil
		}
		if start > in.LoadEndNS {
			return e.now().Sub(t0), nil
		}
		if !e.now().Before(deadline) {
			g.missing(gtMissWindowNotComplete, fmt.Sprintf("the in-progress window still started at %d, not after the drain end %d, after %v", start, in.LoadEndNS, windowLen+windowWaitMargin))
			return e.now().Sub(t0), nil
		}
		if err := e.sleep(ctx, windowWaitPoll); err != nil {
			return e.now().Sub(t0), err
		}
	}
}
