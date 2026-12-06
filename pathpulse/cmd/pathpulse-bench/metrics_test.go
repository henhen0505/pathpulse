package main

import (
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"pathpulse/internal/aggregate"
)

func TestCounterDelta(t *testing.T) {
	tests := []struct {
		name      string
		pre, post map[string]uint64
		key       string
		want      int64
		wantErr   string
	}{
		{name: "increase", pre: map[string]uint64{"k": 10}, post: map[string]uint64{"k": 25}, key: "k", want: 15},
		{name: "unchanged", pre: map[string]uint64{"k": 7}, post: map[string]uint64{"k": 7}, key: "k", want: 0},
		{name: "large counters", pre: map[string]uint64{"k": 1 << 40}, post: map[string]uint64{"k": 1<<40 + 7}, key: "k", want: 7},
		{name: "zero to zero", pre: map[string]uint64{"k": 0}, post: map[string]uint64{"k": 0}, key: "k", want: 0},
		{name: "decrease", pre: map[string]uint64{"k": 1000}, post: map[string]uint64{"k": 3}, key: "k", wantErr: "went down"},
		{name: "decrease by one", pre: map[string]uint64{"k": 5}, post: map[string]uint64{"k": 4}, key: "k", wantErr: "went down"},
		{name: "missing from both", pre: map[string]uint64{"other": 1}, post: map[string]uint64{"other": 9}, key: "k", wantErr: "missing from pre-window"},
		{name: "nil maps", key: "k", wantErr: "missing from pre-window"},
		{name: "missing from pre", pre: map[string]uint64{}, post: map[string]uint64{"k": 4}, key: "k", wantErr: "missing from pre-window"},
		{name: "missing from post", pre: map[string]uint64{"k": 4}, post: map[string]uint64{}, key: "k", wantErr: "missing from post-window"},
		{name: "delta beyond int64", pre: map[string]uint64{"k": 0}, post: map[string]uint64{"k": math.MaxUint64}, key: "k", wantErr: "overflows int64"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := counterDelta(tt.pre, tt.post, tt.key)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("counterDelta error = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("counterDelta: %v", err)
			}
			if got != tt.want {
				t.Errorf("counterDelta = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestSubtractFloor(t *testing.T) {
	tests := []struct {
		a, b, want uint64
	}{
		{5, 3, 2},
		{3, 3, 0},
		{3, 5, 0},
		{0, 0, 0},
		{0, 1, 0},
		{math.MaxUint64, 0, math.MaxUint64},
		{0, math.MaxUint64, 0},
		{math.MaxUint64, math.MaxUint64 - 1, 1},
	}
	for _, tt := range tests {
		if got := subtractFloor(tt.a, tt.b); got != tt.want {
			t.Errorf("subtractFloor(%d, %d) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestFetchMetrics(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		body    string
		want    map[string]uint64
		wantErr string
	}{
		{
			name:   "ok",
			status: http.StatusOK,
			body:   `{"bpf_ring_reserve_failed": 3, "go_queue_overflow": 0, "uptime_seconds": 12}`,
			want:   map[string]uint64{"bpf_ring_reserve_failed": 3, "go_queue_overflow": 0, "uptime_seconds": 12},
		},
		{
			name:   "max uint64 survives",
			status: http.StatusOK,
			body:   `{"k": 18446744073709551615}`,
			want:   map[string]uint64{"k": math.MaxUint64},
		},
		{name: "empty object", status: http.StatusOK, body: `{}`, want: map[string]uint64{}},
		{name: "non-200", status: http.StatusServiceUnavailable, body: "engine stopped", wantErr: "status 503"},
		{name: "truncated json", status: http.StatusOK, body: `{"k": `, wantErr: "decode /metrics"},
		{name: "not an object", status: http.StatusOK, body: `[1, 2]`, wantErr: "decode /metrics"},
		{name: "negative value", status: http.StatusOK, body: `{"k": -1}`, wantErr: "decode /metrics"},
		{name: "fractional value", status: http.StatusOK, body: `{"k": 1.5}`, wantErr: "decode /metrics"},
		{name: "string value", status: http.StatusOK, body: `{"k": "1"}`, wantErr: "decode /metrics"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := rawServer(t, "/metrics", tt.status, tt.body)
			got, err := fetchMetrics(srv.Client(), srv.URL)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("fetchMetrics error = %v, want containing %q", err, tt.wantErr)
				}
				if got != nil {
					t.Errorf("fetchMetrics returned %v alongside an error, want nil", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("fetchMetrics: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("fetchMetrics = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFetchDaemonDown(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	client := &http.Client{Timeout: 5 * time.Second}

	if _, err := fetchMetrics(client, url); err == nil || !strings.Contains(err.Error(), "GET /metrics") {
		t.Errorf("fetchMetrics against a closed server: err = %v, want a GET /metrics error", err)
	}
	if _, err := fetchTop(client, url, 5*time.Second); err == nil || !strings.Contains(err.Error(), "GET /api/v1/top") {
		t.Errorf("fetchTop against a closed server: err = %v, want a GET /api/v1/top error", err)
	}
}

func TestFetchMetricsTimeout(t *testing.T) {
	// The handler blocks until the client gives up and the server cancels
	// the request context, so srv.Close in cleanup does not hang.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)

	_, err := fetchMetrics(&http.Client{Timeout: 50 * time.Millisecond}, srv.URL)
	if err == nil || !strings.Contains(err.Error(), "GET /metrics") {
		t.Fatalf("fetchMetrics against a hung server: err = %v, want a GET /metrics timeout error", err)
	}
}

func TestFetchTop(t *testing.T) {
	want := topBody(1_000,
		rankedEdge("127.0.0.1", 9000, 42, 12),
		rankedEdge("10.0.0.7", 443, 43, 3),
	)
	want.Ranked[0].Stats.Failed = 2
	want.Ranked[0].Score = 2
	d := newFakeDaemon(t, nil, script(t, "top", okReply(want)))

	got, err := fetchTop(d.srv.Client(), d.URL(), 30*time.Second)
	if err != nil {
		t.Fatalf("fetchTop: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("fetchTop = %+v, want %+v", got, want)
	}
}

func TestFetchTopWindowParam(t *testing.T) {
	windows := []time.Duration{
		5 * time.Second,
		30 * time.Second,
		1500 * time.Millisecond,
		90 * time.Second,
		2 * time.Hour,
	}
	for _, window := range windows {
		t.Run(window.String(), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v1/top" {
					t.Errorf("path = %q, want /api/v1/top", r.URL.Path)
				}
				got, err := time.ParseDuration(r.URL.Query().Get("window"))
				if err != nil {
					t.Errorf("window param %q does not parse: %v", r.URL.Query().Get("window"), err)
				} else if got != window {
					t.Errorf("window param = %v, want %v", got, window)
				}
				if l := r.URL.Query().Get("limit"); l != "0" {
					t.Errorf("limit param = %q, want \"0\" (unlimited)", l)
				}
				w.Header().Set(syncedHeader, "1")
				_, _ = w.Write([]byte(`{"window":{"start_ns":1,"end_ns":2},"ranked":[]}`))
			}))
			t.Cleanup(srv.Close)

			if _, err := fetchTop(srv.Client(), srv.URL, window); err != nil {
				t.Fatalf("fetchTop: %v", err)
			}
		})
	}
}

func TestFetchTopErrors(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		body    string
		wantErr string
	}{
		{"bad request", http.StatusBadRequest, "invalid window", "status 400"},
		{"engine stopped", http.StatusServiceUnavailable, "engine stopped", "status 503"},
		{"truncated json", http.StatusOK, `{"window": {"start_ns": 1`, "decode /api/v1/top"},
		{"ranked wrong type", http.StatusOK, `{"window": {}, "ranked": {"a": 1}}`, "decode /api/v1/top"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := rawServer(t, "/api/v1/top", tt.status, tt.body)
			_, err := fetchTop(srv.Client(), srv.URL, 5*time.Second)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("fetchTop error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestFetchTopNullRanked(t *testing.T) {
	srv := rawServer(t, "/api/v1/top", http.StatusOK, `{"window": {"start_ns": 0, "end_ns": 0}, "ranked": null}`)
	got, err := fetchTop(srv.Client(), srv.URL, 5*time.Second)
	if err != nil {
		t.Fatalf("fetchTop: %v", err)
	}
	if len(got.Ranked) != 0 || got.Window.StartNS != 0 || got.Window.EndNS != 0 {
		t.Errorf("fetchTop = %+v, want empty window and no edges", got)
	}
}

const samplerDest = "127.0.0.1:9000"

// dst is a ranked edge for samplerDest with the given Attempts.
func dst(attempts uint64) aggregate.RankedEdge {
	return rankedEdge("127.0.0.1", 9000, 4242, attempts)
}

// TestTopSampler checks the window-rollover accounting: attempts already in
// the window open at Prime are netted out, each rotated-away window
// contributes the last sum a poll saw for it, and Finish adds the still-open
// window.
func TestTopSampler(t *testing.T) {
	tests := []struct {
		name  string
		prime topResponse
		polls []topResponse
		want  uint64
	}{
		{
			name:  "no polls",
			prime: topBody(100, dst(40)),
			want:  0,
		},
		{
			name:  "single window nets out baseline",
			prime: topBody(100, dst(40)),
			polls: []topResponse{topBody(100, dst(45)), topBody(100, dst(52))},
			want:  12,
		},
		{
			name:  "one rotation",
			prime: topBody(100, dst(40)),
			polls: []topResponse{topBody(100, dst(55)), topBody(200, dst(3)), topBody(200, dst(9))},
			want:  (55 - 40) + 9,
		},
		{
			name:  "two rotations",
			prime: topBody(100, dst(40)),
			polls: []topResponse{
				topBody(100, dst(50)),
				topBody(200, dst(30)),
				topBody(200, dst(70)),
				topBody(300, dst(4)),
			},
			want: (50 - 40) + 70 + 4,
		},
		{
			// Attempts that landed in the baseline window after Prime but
			// before its rotation, with no poll in between, are not seen.
			// This is the per-rotation undercount runRatePoint bounds by
			// polling every topSamplerPollInterval.
			name:  "rotation before first poll",
			prime: topBody(100, dst(40)),
			polls: []topResponse{topBody(200, dst(6)), topBody(200, dst(8))},
			want:  8,
		},
		{
			name:  "new window has no matching edges yet",
			prime: topBody(100, dst(40)),
			polls: []topResponse{topBody(100, dst(45)), topBody(200)},
			want:  5,
		},
		{
			name:  "sum below baseline floors at zero instead of wrapping",
			prime: topBody(100, dst(40)),
			polls: []topResponse{topBody(100, dst(30))},
			want:  0,
		},
		{
			name:  "sum below baseline then rotation",
			prime: topBody(100, dst(40)),
			polls: []topResponse{topBody(100, dst(30)), topBody(200, dst(7))},
			want:  7,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			replies := []fakeReply{okReply(tt.prime)}
			for _, p := range tt.polls {
				replies = append(replies, okReply(p))
			}
			d := newFakeDaemon(t, nil, script(t, "top", replies...))
			s := newTopSampler(d.srv.Client(), d.URL(), 30*time.Second, map[string]bool{samplerDest: true}, "pathpulse-bench")

			if err := s.Prime(0); err != nil {
				t.Fatalf("Prime: %v", err)
			}
			for i := range tt.polls {
				if err := s.Poll(0); err != nil {
					t.Fatalf("Poll #%d: %v", i+1, err)
				}
			}
			if got := s.Finish(); got != tt.want {
				t.Errorf("Finish() = %d, want %d", got, tt.want)
			}
			if again := s.Finish(); again != tt.want {
				t.Errorf("second Finish() = %d, want %d (Finish must not mutate state)", again, tt.want)
			}
			if _, topCalls := d.calls(); topCalls != len(replies) {
				t.Errorf("top endpoint called %d times, want %d", topCalls, len(replies))
			}
		})
	}
}

func TestTopSamplerFiltersDestinations(t *testing.T) {
	window := func(start uint64, scale uint64) topResponse {
		return topBody(start,
			rankedEdge("127.0.0.1", 9000, 1, 5*scale),
			rankedEdge("127.0.0.1", 9000, 2, 7*scale), // same destination, another process: summed
			rankedEdge("127.0.0.2", 9000, 1, 3*scale), // second requested destination
			rankedEdge("127.0.0.1", 9001, 1, 1000),    // other port
			rankedEdge("10.0.0.1", 9000, 1, 1000),     // other address
		)
	}
	d := newFakeDaemon(t, nil, script(t, "top",
		okReply(topBody(50)),
		okReply(window(100, 1)),
		okReply(window(100, 2)),
	))
	dests := map[string]bool{"127.0.0.1:9000": true, "127.0.0.2:9000": true}
	s := newTopSampler(d.srv.Client(), d.URL(), 5*time.Second, dests, "pathpulse-bench")

	if err := s.Prime(0); err != nil {
		t.Fatalf("Prime: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := s.Poll(0); err != nil {
			t.Fatalf("Poll: %v", err)
		}
	}
	if got, want := s.Finish(), uint64((5+7+3)*2); got != want {
		t.Errorf("Finish() = %d, want %d", got, want)
	}
}

func TestTopSamplerPrimeNoWindow(t *testing.T) {
	d := newFakeDaemon(t, nil, script(t, "top", okReply(topBody(0))))
	s := newTopSampler(d.srv.Client(), d.URL(), 5*time.Second, map[string]bool{samplerDest: true}, "pathpulse-bench")
	err := s.Prime(0)
	if err == nil || !strings.Contains(err.Error(), "start_ns=0") {
		t.Fatalf("Prime error = %v, want a start_ns=0 error", err)
	}
}

func TestTopSamplerNoDestinations(t *testing.T) {
	d := newFakeDaemon(t, nil, script(t, "top",
		okReply(topBody(100, dst(40))),
		okReply(topBody(100, dst(90))),
	))
	s := newTopSampler(d.srv.Client(), d.URL(), 5*time.Second, nil, "pathpulse-bench")
	if err := s.Prime(0); err != nil {
		t.Fatalf("Prime: %v", err)
	}
	if err := s.Poll(0); err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if got := s.Finish(); got != 0 {
		t.Errorf("Finish() with no destinations = %d, want 0", got)
	}
}

func TestTopSamplerPrimeError(t *testing.T) {
	d := newFakeDaemon(t, nil, script(t, "top", errReply(http.StatusServiceUnavailable)))
	s := newTopSampler(d.srv.Client(), d.URL(), 5*time.Second, map[string]bool{samplerDest: true}, "pathpulse-bench")
	if err := s.Prime(0); err == nil || !strings.Contains(err.Error(), "status 503") {
		t.Fatalf("Prime error = %v, want a status 503 error", err)
	}
}

func TestTopSamplerPollErrorLeavesStateIntact(t *testing.T) {
	d := newFakeDaemon(t, nil, script(t, "top",
		okReply(topBody(100, dst(40))),
		okReply(topBody(100, dst(50))),
		errReply(http.StatusInternalServerError),
		okReply(topBody(200, dst(6))),
	))
	s := newTopSampler(d.srv.Client(), d.URL(), 5*time.Second, map[string]bool{samplerDest: true}, "pathpulse-bench")
	if err := s.Prime(0); err != nil {
		t.Fatalf("Prime: %v", err)
	}
	if err := s.Poll(0); err != nil {
		t.Fatalf("Poll #1: %v", err)
	}
	if err := s.Poll(0); err == nil {
		t.Fatal("Poll #2: expected error from 500 response")
	}
	if err := s.Poll(0); err != nil {
		t.Fatalf("Poll #3: %v", err)
	}
	if got, want := s.Finish(), uint64((50-40)+6); got != want {
		t.Errorf("Finish() = %d, want %d", got, want)
	}
}

// Responses with trailing bytes past the JSON value must still leave the
// connection reusable: the client drains the body before closing it.
func TestFetchReusesConnection(t *testing.T) {
	padding := strings.Repeat(" ", 64<<10)
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(syncedHeader, "1")
		_, _ = w.Write([]byte(`{"a":1}` + padding))
	})
	mux.HandleFunc("/api/v1/top", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(syncedHeader, "1")
		_, _ = w.Write([]byte(`{"window":{"start_ns":1,"end_ns":2},"ranked":[]}` + padding))
	})
	srv := httptest.NewUnstartedServer(mux)
	var mu sync.Mutex
	newConns := 0
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			mu.Lock()
			newConns++
			mu.Unlock()
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	client := &http.Client{Transport: &http.Transport{}, Timeout: 5 * time.Second}

	for i := 0; i < 3; i++ {
		if _, err := fetchMetrics(client, srv.URL); err != nil {
			t.Fatalf("fetchMetrics: %v", err)
		}
		if _, err := fetchTop(client, srv.URL, 5*time.Second); err != nil {
			t.Fatalf("fetchTop: %v", err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if newConns != 1 {
		t.Errorf("%d connections opened for 6 requests, want 1 (bodies not drained?)", newConns)
	}
}

func TestTopSamplerFiltersByComm(t *testing.T) {
	foreign := func(addr string, port uint16, attempts uint64) aggregate.RankedEdge {
		e := rankedEdge(addr, port, 1, attempts)
		e.Key.Command = "curl"
		return e
	}
	window := func(own uint64) topResponse {
		return topBody(100,
			rankedEdge("127.0.0.1", 9000, 1, own),
			foreign("127.0.0.1", 9000, 777), // same destination, another command
		)
	}
	d := newFakeDaemon(t, nil, script(t, "top", okReply(window(4)), okReply(window(10))))
	dests := map[string]bool{"127.0.0.1:9000": true}
	s := newTopSampler(d.srv.Client(), d.URL(), 5*time.Second, dests, "pathpulse-bench")
	if err := s.Prime(0); err != nil {
		t.Fatalf("Prime: %v", err)
	}
	if err := s.Poll(0); err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if got, want := s.Finish(), uint64(10-4); got != want {
		t.Errorf("Finish() = %d, want %d (curl's 777 attempts must not be counted)", got, want)
	}

	own, other := rankedEdge("127.0.0.1", 9000, 1, 1), foreign("127.0.0.1", 9000, 1)
	elsewhere := rankedEdge("127.0.0.1", 9001, 1, 1)
	if !s.isOwnEdge(own) || s.isOwnEdge(other) || s.isOwnEdge(elsewhere) {
		t.Errorf("isOwnEdge(own, foreign comm, other port) = %v, %v, %v; want true, false, false", s.isOwnEdge(own), s.isOwnEdge(other), s.isOwnEdge(elsewhere))
	}
	if !s.matchesDestination(other) || s.matchesDestination(elsewhere) {
		t.Error("matchesDestination must ignore comm and respect the destination")
	}
}

func TestFetchSyncedHeader(t *testing.T) {
	const topBodyJSON = `{"window":{"start_ns":1,"end_ns":2},"ranked":[]}`
	endpoints := []struct {
		name  string
		path  string
		body  string
		fetch func(srv *httptest.Server) error
	}{
		{"metrics", "/metrics", `{"k": 1}`, func(srv *httptest.Server) error {
			_, err := fetchMetrics(srv.Client(), srv.URL)
			return err
		}},
		{"top", "/api/v1/top", topBodyJSON, func(srv *httptest.Server) error {
			_, err := fetchTop(srv.Client(), srv.URL, 5*time.Second)
			return err
		}},
	}
	headers := []struct {
		name    string
		status  int
		set     func(http.Header)
		wantErr string
	}{
		{"canonical header", http.StatusOK, func(h http.Header) { h.Set(syncedHeader, "1") }, ""},
		{"lower-case header on the wire", http.StatusOK, func(h http.Header) { h["x-pathpulse-synced"] = []string{"1"} }, ""},
		{"missing header", http.StatusOK, func(http.Header) {}, syncedHeader},
		{"header not 1", http.StatusOK, func(h http.Header) { h.Set(syncedHeader, "0") }, syncedHeader},
		{"empty header", http.StatusOK, func(h http.Header) { h.Set(syncedHeader, "") }, syncedHeader},
		{"503 without header", http.StatusServiceUnavailable, func(http.Header) {}, "status 503"},
		{"503 with header", http.StatusServiceUnavailable, func(h http.Header) { h.Set(syncedHeader, "1") }, "status 503"},
	}
	for _, ep := range endpoints {
		for _, h := range headers {
			t.Run(ep.name+"/"+h.name, func(t *testing.T) {
				srv := rawServerHeaders(t, ep.path, h.status, ep.body, h.set)
				err := ep.fetch(srv)
				if h.wantErr == "" {
					if err != nil {
						t.Fatalf("fetch: %v", err)
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), h.wantErr) {
					t.Fatalf("error = %v, want containing %q", err, h.wantErr)
				}
			})
		}
	}
}

func TestFetchMetricsRequestsSync(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.Header().Set(syncedHeader, "1")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	if _, err := fetchMetrics(srv.Client(), srv.URL); err != nil {
		t.Fatalf("fetchMetrics: %v", err)
	}
	if gotQuery != "sync=1" {
		t.Errorf("query = %q, want sync=1", gotQuery)
	}
}

// The bench's HTTP client never goes through a proxy from the environment: the
// polls must connect to the daemon itself, since a connect to anything else
// under the generator's identity is flagged as foreign traffic.
func TestCountingTransportIgnoresProxyEnvironment(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:3128")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:3128")
	tr := countingTransport(&connCounter{})
	if tr.Proxy != nil {
		t.Fatal("the counting transport has a proxy function")
	}
	req, err := http.NewRequest(http.MethodGet, "http://daemon.example:7780/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	if tr.Proxy != nil {
		if u, _ := tr.Proxy(req); u != nil {
			t.Fatalf("proxy %v chosen", u)
		}
	}
}
