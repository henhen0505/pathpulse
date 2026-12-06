package main

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"sync/atomic"
	"syscall"
	"time"

	"pathpulse/internal/aggregate"
)

// topResponse mirrors internal/agent.TopResponse's wire shape without
// importing that package: internal/agent pulls in internal/bpf (BPF object
// loading) transitively, which this unprivileged, standalone client has no
// reason to link against. aggregate.RankedEdge/EdgeKey/EdgeStats have no
// such dependency and decode the /api/v1/top JSON body unmodified.
type topResponse struct {
	Window struct {
		StartNS uint64 `json:"start_ns"`
		EndNS   uint64 `json:"end_ns"`
	} `json:"window"`
	Ranked []aggregate.RankedEdge `json:"ranked"`
}

// syncedHeader is set by the daemon on a /metrics?sync=1 or /api/v1/top
// response that was answered after draining the reader and pipeline. An older
// daemon ignores ?sync=1 and answers without it.
const syncedHeader = "X-PathPulse-Synced"

// requireSynced fails unless resp carries syncedHeader: 1.
func requireSynced(resp *http.Response, what string) error {
	if resp.Header.Get(syncedHeader) != "1" {
		return fmt.Errorf("%s: response has no %s: 1 header; the daemon predates synced queries", what, syncedHeader)
	}
	return nil
}

// fetchMetrics reads /metrics?sync=1, so the go_* counters are current with
// the bpf_* ones. Every read, identity check included, is synced: a daemon
// that cannot sync is rejected before any measurement starts.
func fetchMetrics(client *http.Client, baseURL string) (map[string]uint64, error) {
	resp, err := client.Get(baseURL + "/metrics?sync=1")
	if err != nil {
		return nil, fmt.Errorf("GET /metrics: %w", err)
	}
	defer drainAndClose(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET /metrics: status %s", resp.Status)
	}
	if err := requireSynced(resp, "GET /metrics"); err != nil {
		return nil, err
	}
	var m map[string]uint64
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		return nil, fmt.Errorf("decode /metrics: %w", err)
	}
	return m, nil
}

func fetchTop(client *http.Client, baseURL string, window time.Duration) (topResponse, error) {
	url := fmt.Sprintf("%s/api/v1/top?window=%s&limit=0", baseURL, window.String())
	resp, err := client.Get(url)
	if err != nil {
		return topResponse{}, fmt.Errorf("GET /api/v1/top: %w", err)
	}
	defer drainAndClose(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return topResponse{}, fmt.Errorf("GET /api/v1/top: status %s", resp.Status)
	}
	if err := requireSynced(resp, "GET /api/v1/top"); err != nil {
		return topResponse{}, err
	}
	var out topResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return topResponse{}, fmt.Errorf("decode /api/v1/top: %w", err)
	}
	return out, nil
}

// counterDelta returns post-pre for a monotonic counter. A missing key or a
// counter that went down is an error: a missing go_edge_cardinality_overflow
// would otherwise publish "no overflow", and a decrease means the daemon
// restarted.
func counterDelta(pre, post map[string]uint64, key string) (int64, error) {
	p, ok := pre[key]
	if !ok {
		return 0, fmt.Errorf("counter %q missing from pre-window /metrics", key)
	}
	q, ok := post[key]
	if !ok {
		return 0, fmt.Errorf("counter %q missing from post-window /metrics", key)
	}
	if q < p {
		return 0, fmt.Errorf("counter %q went down (%d -> %d); the daemon restarted", key, p, q)
	}
	if q-p > math.MaxInt64 {
		return 0, fmt.Errorf("counter %q delta %d overflows int64", key, q-p)
	}
	return int64(q - p), nil
}

// topSampler accumulates observed connection attempts for a fixed set of
// destinations ("ip:port" strings this bench tool itself dialed) across
// however many aggregator window rotations occur during a measurement
// period.
//
// Engine.Query's windowNS parameter is documentation only:
// internal/agent/engine_linux.go's Query doc comment states plainly that
// aggregate.Aggregator.Current() "always reflects the live, in-progress
// window regardless" of what window duration a caller requests -- the
// Aggregator's own window (5s by default) is fixed at NewEngine time. A
// single before/after snapshot spanning a 30s steady-state period would
// therefore only ever see whatever's left in the last ~5s window, silently
// undercounting the other ~25s. Polling every second (well under the ~5s
// window) and folding in each window generation's last-seen sum as it
// rotates is this tool's client-side workaround for that -- it does not
// change any daemon behavior.
type topSampler struct {
	client       *http.Client
	baseURL      string
	window       time.Duration
	destinations map[string]bool
	comm         string // only edges from this command count

	inBaselineWindow bool // true until the window open at Prime() rotates
	baselineSum      uint64
	lastWindowStart  uint64
	lastEdgeSum      uint64
	total            uint64

	// own and foreign are the clean-interval folds for this tool's own
	// edges and for other commands' edges to the same destinations.
	own     foldState
	foreign foldState

	// Polls counts successful Poll calls, so a stalled poller shows up.
	Polls int
}

// foldState is the clean-interval accumulator for one set of edges. Only poll
// intervals that begin and end in the same aggregator window contribute; an
// interval that straddles a rotation is left out of both totals, so dials
// that landed in the old window after the last poll cannot show up as loss.
type foldState struct {
	primed      bool
	lastGen     uint64
	lastWindow  uint64
	lastSum     uint64
	SumClean    uint64 // sum of per-interval attempt deltas
	GenClean    uint64 // sum of per-interval generator deltas
	Rotations   int64
	Regressions int64 // same-window intervals where the sum or generator count went down
}

// foldTopSample folds one poll (generator count captured just before the
// fetch, the window's start, the edge-attempt sum) into state. The first call
// only records the baseline.
func foldTopSample(st foldState, gen, windowStart, sum uint64) foldState {
	if !st.primed {
		st.primed = true
		st.lastGen, st.lastWindow, st.lastSum = gen, windowStart, sum
		return st
	}
	switch {
	case windowStart != st.lastWindow:
		st.Rotations++
	case sum < st.lastSum || gen < st.lastGen:
		st.Regressions++
	default:
		st.SumClean += sum - st.lastSum
		st.GenClean += gen - st.lastGen
	}
	st.lastGen, st.lastWindow, st.lastSum = gen, windowStart, sum
	return st
}

func newTopSampler(client *http.Client, baseURL string, window time.Duration, destinations map[string]bool, comm string) *topSampler {
	return &topSampler{client: client, baseURL: baseURL, window: window, destinations: destinations, comm: comm}
}

// matchesDestination reports whether edge is toward one of the dialed
// destinations, regardless of which command made the connection.
func (s *topSampler) matchesDestination(edge aggregate.RankedEdge) bool {
	return s.destinations[fmt.Sprintf("%s:%d", edge.Key.DestinationAddr, edge.Key.DestinationPort)]
}

// isOwnEdge reports whether edge is a destination match made by this tool's
// own comm. Comm, not PID: a process launched through wsl.exe sees a PID
// that differs from the kernel's.
func (s *topSampler) isOwnEdge(edge aggregate.RankedEdge) bool {
	return s.matchesDestination(edge) && edge.Key.Command == s.comm
}

// Prime takes a baseline /api/v1/top snapshot. Call it once, immediately at
// the instant the measurement period begins (mirroring cpuSampler.Prime), not
// lazily on the first Poll: gen is the generator's attempt count captured just
// before this fetch.
func (s *topSampler) Prime(gen uint64) error {
	own, foreign, windowStart, err := s.fetchSums()
	if err != nil {
		return err
	}
	if windowStart == 0 {
		return fmt.Errorf("no aggregator window is open (start_ns=0): the daemon saw no events during warmup")
	}
	s.inBaselineWindow = true
	s.baselineSum = own
	s.lastWindowStart = windowStart
	s.lastEdgeSum = own
	s.own = foldTopSample(foldState{}, gen, windowStart, own)
	s.foreign = foldTopSample(foldState{}, gen, windowStart, foreign)
	return nil
}

// fetchSums returns the attempts summed over this tool's own edges and over
// other commands' edges to the same destinations.
func (s *topSampler) fetchSums() (own, foreign uint64, windowStart uint64, err error) {
	resp, err := fetchTop(s.client, s.baseURL, s.window)
	if err != nil {
		return 0, 0, 0, err
	}
	for _, edge := range resp.Ranked {
		switch {
		case s.isOwnEdge(edge):
			own += edge.Stats.Attempts
		case s.matchesDestination(edge):
			foreign += edge.Stats.Attempts
		}
	}
	return own, foreign, resp.Window.StartNS, nil
}

// Poll fetches one /api/v1/top snapshot and folds it into the running
// totals. gen is the generator's attempt count captured just before this
// fetch. Callers must call Prime before the first Poll.
func (s *topSampler) Poll(gen uint64) error {
	sum, foreign, windowStart, err := s.fetchSums()
	if err != nil {
		return err
	}
	s.Polls++
	s.own = foldTopSample(s.own, gen, windowStart, sum)
	s.foreign = foldTopSample(s.foreign, gen, windowStart, foreign)

	if windowStart != s.lastWindowStart {
		// The window rotated since the last poll: bank the last value we
		// saw for the window that just ended (net of its baseline, if it
		// was the still-open window from Prime), then start tracking the
		// new one in full.
		if s.inBaselineWindow {
			s.total += subtractFloor(s.lastEdgeSum, s.baselineSum)
			s.inBaselineWindow = false
		} else {
			s.total += s.lastEdgeSum
		}
		s.lastWindowStart = windowStart
		s.lastEdgeSum = sum
		return nil
	}

	s.lastEdgeSum = sum
	return nil
}

// Finish folds in whatever the still-open final window accumulated (net of
// its baseline, if it's the same window that was already open at Prime) and
// returns the cumulative observed-attempt count across the whole sampled
// period. It is a diagnostic: it loses the dials that land in a window after
// its last poll before a rotation.
func (s *topSampler) Finish() uint64 {
	if s.inBaselineWindow {
		return s.total + subtractFloor(s.lastEdgeSum, s.baselineSum)
	}
	return s.total + s.lastEdgeSum
}

// subtractFloor returns a-b, floored at 0 -- Attempts is monotonic
// non-decreasing within a window, so a<b should not happen, but this
// guards against it rather than wrapping to a huge uint64.
func subtractFloor(a, b uint64) uint64 {
	if a < b {
		return 0
	}
	return a - b
}

// drainAndClose reads what is left of body (bounded) before closing, so the
// HTTP client can reuse the connection instead of opening a new one per
// request.
func drainAndClose(body io.ReadCloser) {
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 1<<20))
	_ = body.Close()
}

// connCounter counts the TCP connects the bench's own HTTP client makes to
// the daemon. The kernel hook counts every connect on the host, so these show
// up in the daemon's insert counters and have to be told apart from the
// generator's.
type connCounter struct {
	n atomic.Uint64
}

// countingTransport returns a transport that counts in c each connect(2) it is
// about to make. The count is taken in the dialer's Control hook, which runs
// once per kernel connect attempt and before connect(2), so a dial that fails
// or is redialed is counted as often as the kernel hook sees it.
func countingTransport(c *connCounter) *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	dialer := &net.Dialer{Control: func(string, string, syscall.RawConn) error {
		c.n.Add(1)
		return nil
	}}
	tr.DialContext = dialer.DialContext
	// A proxy from the environment would send the polls to a host that is not
	// the daemon, and the generator-identity connect to it would be flagged.
	tr.Proxy = nil
	return tr
}

// newCountingClient returns an HTTP client whose transport counts each connect.
// Callers should close idle connections when done.
func newCountingClient(timeout time.Duration) (*http.Client, *connCounter, func()) {
	c := &connCounter{}
	tr := countingTransport(c)
	return &http.Client{Timeout: timeout, Transport: tr}, c, tr.CloseIdleConnections
}

func (c *connCounter) Count() uint64 { return c.n.Load() }
