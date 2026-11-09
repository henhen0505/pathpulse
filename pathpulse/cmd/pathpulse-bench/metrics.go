package main

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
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

func fetchMetrics(client *http.Client, baseURL string) (map[string]uint64, error) {
	resp, err := client.Get(baseURL + "/metrics")
	if err != nil {
		return nil, fmt.Errorf("GET /metrics: %w", err)
	}
	defer drainAndClose(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET /metrics: status %s", resp.Status)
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
// the instant the measurement period begins (mirroring cpuSampler.Prime) --
// NOT lazily on the first Poll call, which would only happen a full sample
// interval (~1s) later and would misattribute that first second's worth of
// genuine in-period attempts to the baseline instead, silently
// undercounting observed_attempts by roughly one sample interval's traffic
// (this is exactly the bug an earlier version of this sampler had: it
// inferred the baseline from Poll's first call rather than from an explicit
// Prime at t=0, discarding real steady-state attempts along with the
// pre-period ones).
func (s *topSampler) Prime() error {
	sum, windowStart, err := s.fetchMatchingSum()
	if err != nil {
		return err
	}
	if windowStart == 0 {
		return fmt.Errorf("no aggregator window is open (start_ns=0): the daemon saw no events during warmup")
	}
	s.inBaselineWindow = true
	s.baselineSum = sum
	s.lastWindowStart = windowStart
	s.lastEdgeSum = sum
	return nil
}

func (s *topSampler) fetchMatchingSum() (sum uint64, windowStart uint64, err error) {
	resp, err := fetchTop(s.client, s.baseURL, s.window)
	if err != nil {
		return 0, 0, err
	}
	for _, edge := range resp.Ranked {
		if s.isOwnEdge(edge) {
			sum += edge.Stats.Attempts
		}
	}
	return sum, resp.Window.StartNS, nil
}

// Poll fetches one /api/v1/top snapshot and folds it into the running
// total. Callers must call Prime before the first Poll.
func (s *topSampler) Poll() error {
	sum, windowStart, err := s.fetchMatchingSum()
	if err != nil {
		return err
	}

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
// its baseline, if it's the same window that was already open at the first
// Poll call) and returns the cumulative observed-attempt count across the
// whole sampled period.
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
