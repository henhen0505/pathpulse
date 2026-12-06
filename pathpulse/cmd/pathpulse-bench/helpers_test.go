package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pathpulse/internal/aggregate"
)

const testWindowNS = uint64(5 * time.Second)

// topBody builds a /api/v1/top response. startNS == 0 mimics a daemon whose
// aggregator has not opened a window yet (Aggregator.Current() returns a
// zero Window until the first event).
func topBody(startNS uint64, edges ...aggregate.RankedEdge) topResponse {
	var r topResponse
	if startNS != 0 {
		r.Window.StartNS = startNS
		r.Window.EndNS = startNS + testWindowNS
	}
	r.Ranked = edges
	return r
}

// topBounds builds an edge-less /api/v1/top response with explicit bounds.
func topBounds(startNS, endNS uint64) topResponse {
	var r topResponse
	r.Window.StartNS, r.Window.EndNS = startNS, endNS
	return r
}

func rankedEdge(addr string, port uint16, tgid uint32, attempts uint64) aggregate.RankedEdge {
	return aggregate.RankedEdge{
		Key: aggregate.EdgeKey{
			TGID:            tgid,
			Command:         "pathpulse-bench",
			DestinationAddr: addr,
			DestinationPort: port,
		},
		Stats: aggregate.EdgeStats{Attempts: attempts},
	}
}

func splitTarget(t *testing.T, target string) (string, uint16) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatalf("split %q: %v", target, err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		t.Fatalf("parse port %q: %v", portStr, err)
	}
	return host, uint16(port)
}

// fakeReply is one scripted HTTP response. status 0 means 200 with body
// JSON-encoded; any other status is sent as a plain-text error.
type fakeReply struct {
	status int
	body   any
}

func okReply(body any) fakeReply { return fakeReply{body: body} }

func errReply(status int) fakeReply { return fakeReply{status: status} }

// script returns a reply function that serves replies in order and fails
// the test if called more times than scripted.
func script(t *testing.T, name string, replies ...fakeReply) func(int) fakeReply {
	return func(call int) fakeReply {
		if call >= len(replies) {
			t.Errorf("%s: unexpected call #%d (script has %d)", name, call+1, len(replies))
			return errReply(http.StatusInternalServerError)
		}
		return replies[call]
	}
}

// fakeDaemon stands in for `pathpulse run`'s loopback HTTP API. Each
// endpoint's reply function receives the 0-based call index for that
// endpoint; a nil function makes the endpoint 404.
type fakeDaemon struct {
	t       *testing.T
	srv     *httptest.Server
	metrics func(call int) fakeReply
	top     func(call int) fakeReply
	// unsynced makes successful replies omit the X-PathPulse-Synced header,
	// like a daemon that ignores ?sync=1.
	unsynced bool
	// topUnsynced does the same for /api/v1/top only.
	topUnsynced bool
	// newConns counts the connections the server accepted. With closeConns set
	// every reply ends its connection, so each request is one connect.
	newConns   atomic.Uint64
	closeConns atomic.Bool

	mu           sync.Mutex
	metricsCalls int
	topCalls     int
	order        []byte // 'M' per /metrics read, 'T' per /api/v1/top read, in arrival order
}

func newFakeDaemon(t *testing.T, metrics, top func(call int) fakeReply) *fakeDaemon {
	t.Helper()
	d := &fakeDaemon{t: t, metrics: metrics, top: top}
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", d.serveMetrics)
	mux.HandleFunc("/api/v1/top", d.serveTop)
	d.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if d.closeConns.Load() {
			w.Header().Set("Connection", "close")
		}
		mux.ServeHTTP(w, r)
	}))
	d.srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			d.newConns.Add(1)
		}
	}
	d.srv.Start()
	t.Cleanup(d.srv.Close)
	return d
}

func (d *fakeDaemon) URL() string { return d.srv.URL }

func (d *fakeDaemon) calls() (metrics, top int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.metricsCalls, d.topCalls
}

// readOrder returns the endpoints read so far as a string of 'M' (/metrics)
// and 'T' (/api/v1/top), in arrival order.
func (d *fakeDaemon) readOrder() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return string(d.order)
}

func (d *fakeDaemon) serveMetrics(w http.ResponseWriter, r *http.Request) {
	if d.metrics == nil {
		http.NotFound(w, r)
		return
	}
	if got := r.URL.Query().Get("sync"); got != "1" {
		d.t.Errorf("/metrics sync = %q, want \"1\"", got)
	}
	d.mu.Lock()
	call := d.metricsCalls
	d.metricsCalls++
	d.order = append(d.order, 'M')
	d.mu.Unlock()
	writeReply(d.t, w, d.metrics(call), !d.unsynced)
}

func (d *fakeDaemon) serveTop(w http.ResponseWriter, r *http.Request) {
	if d.top == nil {
		http.NotFound(w, r)
		return
	}
	// The daemon treats limit<=0 as "no limit" (aggregate.Rank); anything
	// else would truncate the ranked list the sampler sums over.
	if got := r.URL.Query().Get("limit"); got != "0" {
		d.t.Errorf("/api/v1/top limit = %q, want \"0\"", got)
	}
	if _, err := time.ParseDuration(r.URL.Query().Get("window")); err != nil {
		d.t.Errorf("/api/v1/top window %q does not parse: %v", r.URL.Query().Get("window"), err)
	}
	d.mu.Lock()
	call := d.topCalls
	d.topCalls++
	d.order = append(d.order, 'T')
	d.mu.Unlock()
	writeReply(d.t, w, d.top(call), !d.unsynced && !d.topUnsynced)
}

func writeReply(t *testing.T, w http.ResponseWriter, reply fakeReply, synced bool) {
	if reply.status != 0 && reply.status != http.StatusOK {
		http.Error(w, "scripted failure", reply.status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if synced {
		w.Header().Set(syncedHeader, "1")
	}
	if err := json.NewEncoder(w).Encode(reply.body); err != nil {
		t.Errorf("encode scripted reply: %v", err)
	}
}

// rawServer serves one fixed status/body at path, with the synced header, for
// decode-error cases the typed fakeDaemon can't produce.
func rawServer(t *testing.T, path string, status int, body string) *httptest.Server {
	t.Helper()
	return rawServerHeaders(t, path, status, body, func(h http.Header) { h.Set(syncedHeader, "1") })
}

// rawServerHeaders is rawServer with the response headers set by setHeaders.
func rawServerHeaders(t *testing.T, path string, status int, body string, setHeaders func(http.Header)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path {
			t.Errorf("request path = %q, want %q", r.URL.Path, path)
		}
		setHeaders(w.Header())
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// closedAddr returns a loopback address with no listener behind it, so a
// dial gets an immediate connection refused.
func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return addr
}

// countingListener accepts and closes connections, signalling one value on
// the returned channel per accepted connection.
func countingListener(t *testing.T) (string, <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	accepted := make(chan struct{}, 4096)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
			accepted <- struct{}{}
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String(), accepted
}

// waitAccepts blocks until n accepts arrive on ch, failing after a generous
// safety timeout so a broken dialer fails the test instead of hanging it.
func waitAccepts(t *testing.T, ch <-chan struct{}, n int, what string) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for i := 0; i < n; i++ {
		select {
		case <-ch:
		case <-deadline:
			t.Fatalf("%s: got %d accepted connections, want %d", what, i, n)
		}
	}
}

// fastSequence shortens runRatePoint's idle and drain waits for the duration
// of the test.
func fastSequence(t *testing.T) {
	t.Helper()
	oldIdle, oldInterval, oldLimit, oldObserver := idleDuration, drainInterval, drainLimit, observerDuration
	idleDuration, drainInterval, drainLimit, observerDuration = 20*time.Millisecond, 10*time.Millisecond, 200*time.Millisecond, 0
	t.Cleanup(func() {
		idleDuration, drainInterval, drainLimit, observerDuration = oldIdle, oldInterval, oldLimit, oldObserver
	})
}

// constMetrics serves the same all-zero counters on every read.
func constMetrics(int) fakeReply { return okReply(allCounters(nil)) }

// shortPhases lowers the steady/warmup floors for the duration of the test,
// so command-level tests can run sub-second phases.
func shortPhases(t *testing.T) {
	t.Helper()
	oldSteady, oldWarmup := minSteady, minWarmup
	minSteady, minWarmup = time.Millisecond, time.Millisecond
	t.Cleanup(func() { minSteady, minWarmup = oldSteady, oldWarmup })
}

const (
	stubDaemonUptime = 50
	stubComm         = "pathpulse-bench"
)

// stubIdentity makes command-level tests, which pass the test process's own
// PID as the agent, pass the daemon identity check and report stubComm as the
// bench's own comm. Metrics served to such tests must carry
// uptime_seconds=stubDaemonUptime.
func stubIdentity(t *testing.T) {
	t.Helper()
	oldProc, oldComm := agentProc, selfComm
	agentProc = procSource{
		comm:       func(int) (string, error) { return agentComm, nil },
		startTicks: func(int) (int64, error) { return 0, nil },
		uptime:     func() (float64, error) { return stubDaemonUptime, nil },
	}
	selfComm = func() (string, error) { return stubComm, nil }
	t.Cleanup(func() { agentProc, selfComm = oldProc, oldComm })
}

// allCounters returns a /metrics body holding every key the accounting
// reads, all zero except overrides, plus uptime_seconds.
func allCounters(overrides map[string]uint64) map[string]uint64 {
	m := map[string]uint64{
		"bpf_connect_started_emitted":         0,
		"bpf_outcome_emitted":                 0,
		"bpf_retransmit_emitted":              0,
		"bpf_ring_reserve_failed":             0,
		"bpf_started_reserve_failed":          0,
		"bpf_metadata_insert_ok":              0,
		"bpf_metadata_insert_fail":            0,
		"bpf_metadata_miss":                   0,
		"bpf_outcome_dropped":                 0,
		"go_events_processed":                 0,
		"go_queue_overflow":                   0,
		"go_decode_errors":                    0,
		"go_ring_read_errors":                 0,
		"go_ring_polls":                       0,
		"ring_poll_interval_ms":               1,
		"go_edge_cardinality_overflow":        0,
		"go_aggregator_windows_completed":     0,
		"go_recursion_read_errors":            0,
		"bpf_recursion_misses_connect_entry":  0,
		"bpf_recursion_misses_connect_exit":   0,
		"bpf_recursion_misses_state_change":   0,
		"bpf_recursion_misses_state_change_b": 0,
		"bpf_recursion_misses_retransmit":     0,
		"uptime_seconds":                      stubDaemonUptime,
	}
	for k, v := range overrides {
		m[k] = v
	}
	return m
}

// useTempCommandLedger points the overhead and rate-sweep commands at a fresh
// ledger for the rest of the test and returns its path.
func useTempCommandLedger(t *testing.T) string {
	t.Helper()
	old := commandLedgerPath
	commandLedgerPath = filepath.Join(t.TempDir(), "ledger.jsonl")
	t.Cleanup(func() { commandLedgerPath = old })
	return commandLedgerPath
}
