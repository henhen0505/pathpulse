package sender

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"pathpulse/internal/batch"
)

const testToken = "s3cr3t-token-abcdef123456"

// syncBuf is a goroutine-safe log sink.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// fakeTimers replaces backoff sleeps. gate==nil fires immediately; otherwise
// every timer returns gate (never closed = never fires; closed = fires).
type fakeTimers struct {
	mu      sync.Mutex
	durs    []time.Duration
	entered chan time.Duration
	gate    chan time.Time
}

func newFakeTimers(gate chan time.Time) *fakeTimers {
	return &fakeTimers{entered: make(chan time.Duration, 4096), gate: gate}
}

func (f *fakeTimers) newTimer(d time.Duration) (<-chan time.Time, func() bool) {
	f.mu.Lock()
	f.durs = append(f.durs, d)
	f.mu.Unlock()
	select {
	case f.entered <- d:
	default:
	}
	if f.gate != nil {
		return f.gate, func() bool { return true }
	}
	c := make(chan time.Time, 1)
	c <- time.Time{}
	return c, func() bool { return true }
}

func (f *fakeTimers) durations() []time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]time.Duration(nil), f.durs...)
}

func (f *fakeTimers) waitEntered(t *testing.T) {
	t.Helper()
	select {
	case <-f.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("sender never entered backoff")
	}
}

// recorded is one request seen by the fake collector.
type recorded struct {
	method, path, auth, ctype string
	body                      []byte
	batch                     batch.Batch
}

// collector is a TLS test server whose response is chosen per request number
// (1-based, counting every request including retries).
type collector struct {
	*httptest.Server
	mu      sync.Mutex
	reqs    []recorded
	respond func(n int, r recorded, w http.ResponseWriter, req *http.Request)
}

func newCollector(t *testing.T, respond func(n int, r recorded, w http.ResponseWriter, req *http.Request)) *collector {
	t.Helper()
	c := &collector{respond: respond}
	c.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		rec := recorded{
			method: req.Method,
			path:   req.URL.Path,
			auth:   req.Header.Get("Authorization"),
			ctype:  req.Header.Get("Content-Type"),
			body:   body,
		}
		_ = json.Unmarshal(body, &rec.batch)
		c.mu.Lock()
		c.reqs = append(c.reqs, rec)
		n := len(c.reqs)
		c.mu.Unlock()
		c.respond(n, rec, w, req)
	}))
	t.Cleanup(c.Server.Close)
	return c
}

func (c *collector) requests() []recorded {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]recorded(nil), c.reqs...)
}

func (c *collector) waitRequests(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(c.requests()) >= n {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("collector saw %d requests, want >= %d", len(c.requests()), n)
}

func status(code int) func(int, recorded, http.ResponseWriter, *http.Request) {
	return func(_ int, _ recorded, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
}

func (c *collector) url() string { return c.Server.URL + "/api/v1/ingest" }

func (c *collector) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.Server.Certificate())
	return p
}

func (c *collector) config(logw io.Writer, ft *fakeTimers) Config {
	cfg := Config{
		URL:     c.url(),
		Token:   testToken,
		RootCAs: c.pool(),
		Jitter:  func() float64 { return 0.5 },
	}
	if logw != nil {
		cfg.Logger = slog.New(slog.NewTextHandler(logw, nil))
	}
	if ft != nil {
		cfg.NewTimer = ft.newTimer
	}
	return cfg
}

func mkBatch(seq int64) batch.Batch {
	return batch.Batch{
		SchemaVersion:    batch.SchemaVersion,
		AgentID:          "11111111-2222-4333-8444-555555555555",
		RunID:            "66666666-7777-4888-9999-aaaaaaaaaaaa",
		Sequence:         seq,
		WindowStartUTCNS: 1726700000000000000 + seq*5e9,
		WindowEndUTCNS:   1726700005000000000 + seq*5e9,
		Edges: []batch.BatchEdge{{
			CgroupID: 12345, TGID: 1001, Command: "curl", DestinationAddr: "10.0.0.5",
			DestinationPort: 443, AddressFamily: 2, Attempts: 10, Established: 9, Failed: 1,
			Retransmits: 3, DurationMinNS: 500000, DurationMaxNS: 12000000,
			DurationSumNS: 45000000, DurationCount: 9,
		}},
		AgentCounters: batch.AgentCounters{"go_events_processed": 150},
	}
}

func mustNew(t *testing.T, cfg Config) *Sender {
	t.Helper()
	s, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

// runAsync starts Run and returns a channel with its result.
func runAsync(s *Sender, in <-chan batch.Batch) <-chan error {
	done := make(chan error, 1)
	go func() { done <- s.Run(in) }()
	return done
}

func waitRun(t *testing.T, done <-chan error, limit time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		return time.Since(start)
	case <-time.After(limit):
		t.Fatalf("Run did not return within %v", limit)
		return 0
	}
}

func seqs(reqs []recorded) []int64 {
	out := make([]int64, len(reqs))
	for i, r := range reqs {
		out[i] = r.batch.Sequence
	}
	return out
}

func TestSuccessExactRequest(t *testing.T) {
	c := newCollector(t, status(http.StatusNoContent))
	logs := &syncBuf{}
	s := mustNew(t, c.config(logs, newFakeTimers(nil)))

	in := make(chan batch.Batch, 1)
	want := mkBatch(1)
	in <- want
	close(in)
	s.BeginDrain()
	waitRun(t, runAsync(s, in), 5*time.Second)

	reqs := c.requests()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	r := reqs[0]
	if r.method != http.MethodPost || r.path != "/api/v1/ingest" {
		t.Errorf("got %s %s", r.method, r.path)
	}
	if r.auth != "Bearer "+testToken {
		t.Errorf("Authorization header wrong")
	}
	if r.ctype != "application/json" {
		t.Errorf("Content-Type = %q", r.ctype)
	}
	if !reflect.DeepEqual(r.batch, want) {
		t.Errorf("decoded batch differs:\n got %+v\nwant %+v", r.batch, want)
	}
	if got := s.Counters(); got != (Counters{BatchesSent: 1}) {
		t.Errorf("counters = %+v", got)
	}
}

func TestRetryBackoffGrowthAndCap(t *testing.T) {
	// 503, 429, 500, 502, 503, 503 then 204.
	codes := []int{503, 429, 500, 502, 503, 503, 204}
	c := newCollector(t, func(n int, _ recorded, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(codes[n-1])
	})
	ft := newFakeTimers(nil)
	s := mustNew(t, c.config(nil, ft))

	in := make(chan batch.Batch, 1)
	in <- mkBatch(1)
	close(in)
	waitRun(t, runAsync(s, in), 5*time.Second)

	want := []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 15 * time.Second, 15 * time.Second}
	if got := ft.durations(); !reflect.DeepEqual(got, want) {
		t.Errorf("backoff = %v, want %v", got, want)
	}
	if got := s.Counters(); got != (Counters{BatchesSent: 1, SenderRetries: 6}) {
		t.Errorf("counters = %+v", got)
	}
	if n := len(c.requests()); n != 7 {
		t.Errorf("requests = %d, want 7", n)
	}
	// Every retry re-sends the same batch (same sequence) for idempotency.
	for _, sq := range seqs(c.requests()) {
		if sq != 1 {
			t.Fatalf("retry changed sequence to %d", sq)
		}
	}
}

func TestBackoffBounds(t *testing.T) {
	minD, maxD := time.Second, 15*time.Second
	for _, j := range []float64{0, 0.1, 0.5, 0.9, 0.999999} {
		var prev time.Duration
		for attempt := 0; attempt < 70; attempt++ {
			d := backoffFor(attempt, j, minD, maxD)
			if d < minD || d > maxD {
				t.Fatalf("j=%v attempt=%d: %v outside [%v,%v]", j, attempt, d, minD, maxD)
			}
			if d < prev {
				t.Fatalf("j=%v attempt=%d: backoff shrank %v -> %v", j, attempt, prev, d)
			}
			prev = d
		}
	}
	// Real jitter source stays in bounds and varies.
	s := mustNew(t, Config{URL: "https://example.com/api/v1/ingest", Token: testToken})
	seen := map[time.Duration]bool{}
	for i := 0; i < 200; i++ {
		d := s.backoff(3)
		if d < minD || d > maxD {
			t.Fatalf("real jitter out of bounds: %v", d)
		}
		seen[d] = true
	}
	if len(seen) < 10 {
		t.Errorf("jitter produced only %d distinct delays", len(seen))
	}
	// Hostile jitter values are clamped.
	s2 := mustNew(t, Config{URL: "https://example.com/x", Token: testToken, Jitter: func() float64 { return 7 }})
	if d := s2.backoff(2); d < minD || d > maxD {
		t.Errorf("clamped jitter out of bounds: %v", d)
	}
}

func TestPermanentStatusesNotRetried(t *testing.T) {
	for _, code := range []int{400, 401, 403, 404, 413, 422, 302} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			c := newCollector(t, func(n int, _ recorded, w http.ResponseWriter, _ *http.Request) {
				if n == 1 {
					http.Error(w, "nope from collector", code)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			})
			ft := newFakeTimers(nil)
			logs := &syncBuf{}
			s := mustNew(t, c.config(logs, ft))

			in := make(chan batch.Batch, 2)
			in <- mkBatch(1)
			in <- mkBatch(2)
			close(in)
			waitRun(t, runAsync(s, in), 5*time.Second)

			if got := seqs(c.requests()); !reflect.DeepEqual(got, []int64{1, 2}) {
				t.Errorf("request sequences = %v, want [1 2] (no retry of 1)", got)
			}
			if got := s.Counters(); got != (Counters{BatchesSent: 1, BatchesFailed: 1}) {
				t.Errorf("counters = %+v", got)
			}
			if len(ft.durations()) != 0 {
				t.Errorf("backoff used for permanent status: %v", ft.durations())
			}
			if l := logs.String(); !strings.Contains(l, fmt.Sprintf("status=%d", code)) || !strings.Contains(l, "not retried") {
				t.Errorf("log line missing status/clear message: %s", l)
			}
		})
	}
}

func TestOrderingPreservedAcrossRetries(t *testing.T) {
	failedOnce := map[int64]bool{}
	var mu sync.Mutex
	c := newCollector(t, func(_ int, r recorded, w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if (r.batch.Sequence == 3 || r.batch.Sequence == 7) && !failedOnce[r.batch.Sequence] {
			failedOnce[r.batch.Sequence] = true
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	s := mustNew(t, c.config(nil, newFakeTimers(nil)))
	in := make(chan batch.Batch, 10)
	for i := int64(1); i <= 10; i++ {
		in <- mkBatch(i)
	}
	close(in)
	waitRun(t, runAsync(s, in), 5*time.Second)

	want := []int64{1, 2, 3, 3, 4, 5, 6, 7, 7, 8, 9, 10}
	if got := seqs(c.requests()); !reflect.DeepEqual(got, want) {
		t.Errorf("order = %v, want %v", got, want)
	}
	if got := s.Counters(); got != (Counters{BatchesSent: 10, SenderRetries: 2}) {
		t.Errorf("counters = %+v", got)
	}
}

func TestTokenNeverLeaks(t *testing.T) {
	// A hostile/buggy collector echoes the Authorization header in its body.
	c := newCollector(t, func(n int, r recorded, w http.ResponseWriter, _ *http.Request) {
		if n == 1 {
			http.Error(w, "bad credentials: "+r.auth, http.StatusUnauthorized)
			return
		}
		http.Error(w, "echo "+r.auth, http.StatusServiceUnavailable)
	})
	logs := &syncBuf{}
	cfg := c.config(logs, newFakeTimers(nil))
	cfg.DrainDeadline = 150 * time.Millisecond
	s := mustNew(t, cfg)
	in := make(chan batch.Batch, 2)
	in <- mkBatch(1)
	in <- mkBatch(2)
	close(in)
	s.BeginDrain()
	waitRun(t, runAsync(s, in), 5*time.Second)

	// Network-level error (server gone) as well.
	dead := newCollector(t, status(204))
	deadCfg := dead.config(logs, newFakeTimers(nil))
	deadCfg.DrainDeadline = 100 * time.Millisecond
	dead.Server.Close()
	s2 := mustNew(t, deadCfg)
	in2 := make(chan batch.Batch, 1)
	in2 <- mkBatch(1)
	close(in2)
	s2.BeginDrain()
	waitRun(t, runAsync(s2, in2), 5*time.Second)

	out := logs.String()
	if out == "" {
		t.Fatal("expected log output")
	}
	if strings.Contains(out, testToken) {
		t.Errorf("token leaked into logs:\n%s", out)
	}
	if !strings.Contains(out, "[redacted]") {
		t.Errorf("expected redaction marker in logs:\n%s", out)
	}

	// Config dumps and constructor errors.
	for _, dump := range []string{fmt.Sprintf("%v", cfg), fmt.Sprintf("%+v", cfg), fmt.Sprintf("%#v", cfg)} {
		if strings.Contains(dump, testToken) {
			t.Errorf("Config dump leaks token: %s", dump)
		}
	}
	_, err := New(Config{URL: "http://" + testToken + "@example.com", Token: testToken})
	if err == nil || strings.Contains(err.Error(), testToken) {
		t.Errorf("constructor error must exist and not contain token: %v", err)
	}
	_, err = Config{URL: "https://x.example/ingest", Token: testToken + " bad"}.newErr()
	if err == nil || strings.Contains(err.Error(), testToken) {
		t.Errorf("token validation error leaks token: %v", err)
	}
}

func (c Config) newErr() (*Sender, error) { return New(c) }

func TestBoundedMemoryDuringOutage(t *testing.T) {
	const capacity = 12
	healthy := make(chan struct{})
	c := newCollector(t, func(_ int, _ recorded, w http.ResponseWriter, _ *http.Request) {
		select {
		case <-healthy:
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	gate := make(chan time.Time) // backoff never ends until released
	ft := newFakeTimers(gate)
	s := mustNew(t, c.config(nil, ft))

	in := make(chan batch.Batch, capacity)
	done := runAsync(s, in)

	in <- mkBatch(1)
	ft.waitEntered(t) // sender holds batch 1 and is in backoff: not receiving

	// Producer: non-blocking sends (drop-newest), like onComplete.
	accepted, dropped := 0, 0
	for seq := int64(2); seq <= 200; seq++ {
		select {
		case in <- mkBatch(seq):
			accepted++
		default:
			dropped++
		}
	}
	if accepted != capacity || dropped != 199-capacity {
		t.Fatalf("accepted=%d dropped=%d, want %d/%d", accepted, dropped, capacity, 199-capacity)
	}
	// The sender took exactly one batch out of the channel (the one in hand):
	// channel is full at cap and only one request stream (seq 1) exists.
	if len(in) != capacity {
		t.Fatalf("len(in) = %d, want %d", len(in), capacity)
	}
	for _, sq := range seqs(c.requests()) {
		if sq != 1 {
			t.Fatalf("sender advanced past the in-flight batch during outage: seq %d", sq)
		}
	}

	// Collector recovers: the 13 held batches (1 in hand + 12 queued) drain in order.
	close(healthy)
	close(gate)
	close(in)
	s.BeginDrain()
	waitRun(t, done, 10*time.Second)

	var delivered []int64
	for _, r := range c.requests() {
		if len(delivered) == 0 || delivered[len(delivered)-1] != r.batch.Sequence {
			delivered = append(delivered, r.batch.Sequence)
		}
	}
	want := []int64{1}
	for seq := int64(2); seq < 2+capacity; seq++ {
		want = append(want, seq)
	}
	if !reflect.DeepEqual(delivered, want) {
		t.Errorf("delivered = %v, want %v", delivered, want)
	}
	if got := s.Counters(); got.BatchesSent != capacity+1 || got.BatchesDrainAbandoned != 0 || got.BatchesFailed != 0 {
		t.Errorf("counters = %+v", got)
	}
}

func TestShutdownMidBackoffCollectorDown(t *testing.T) {
	c := newCollector(t, status(http.StatusServiceUnavailable))
	gate := make(chan time.Time) // backoff timer never fires on its own
	ft := newFakeTimers(gate)
	cfg := c.config(nil, ft)
	cfg.DrainDeadline = 300 * time.Millisecond
	s := mustNew(t, cfg)

	in := make(chan batch.Batch, 8)
	done := runAsync(s, in)
	for seq := int64(1); seq <= 4; seq++ {
		in <- mkBatch(seq)
	}
	ft.waitEntered(t) // holds batch 1, mid-backoff; 2..4 queued

	// Daemon shutdown: pipelineG closes the channel, then BeginDrain.
	close(in)
	s.BeginDrain()
	elapsed := waitRun(t, done, 3*time.Second)

	const epsilon = 500 * time.Millisecond
	if elapsed > cfg.DrainDeadline+epsilon {
		t.Errorf("shutdown took %v, want <= %v", elapsed, cfg.DrainDeadline+epsilon)
	}
	// Batch 1 (in hand) + 3 queued are abandoned.
	got := s.Counters()
	if got.BatchesDrainAbandoned != 4 || got.BatchesSent != 0 || got.BatchesFailed != 0 {
		t.Errorf("counters = %+v, want 4 abandoned", got)
	}
	// Nothing after batch 1 was ever attempted.
	for _, sq := range seqs(c.requests()) {
		if sq != 1 {
			t.Errorf("unexpected attempt for seq %d during drain", sq)
		}
	}
}

func TestDrainWakesBackoffForImmediateRetry(t *testing.T) {
	var mu sync.Mutex
	healthy := false
	c := newCollector(t, func(_ int, _ recorded, w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		h := healthy
		mu.Unlock()
		if h {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	ft := newFakeTimers(make(chan time.Time)) // never fires
	cfg := c.config(nil, ft)
	cfg.DrainDeadline = 10 * time.Second
	s := mustNew(t, cfg)

	in := make(chan batch.Batch, 4)
	done := runAsync(s, in)
	in <- mkBatch(1)
	in <- mkBatch(2)
	ft.waitEntered(t)

	mu.Lock()
	healthy = true // collector recovers while the sender sleeps in backoff
	mu.Unlock()
	close(in)
	s.BeginDrain()
	elapsed := waitRun(t, done, 3*time.Second)
	if elapsed > 2*time.Second {
		t.Errorf("drain retry not immediate: %v", elapsed)
	}
	if got := s.Counters(); got.BatchesSent != 2 || got.BatchesDrainAbandoned != 0 {
		t.Errorf("counters = %+v", got)
	}
}

func TestShutdownBlockedHandlerCancelledAtDeadline(t *testing.T) {
	// Handler blocks until the client goes away; RequestTimeout is far longer
	// than the drain deadline, so only the drain context can end the request.
	release := make(chan struct{})
	var once sync.Once
	c := newCollector(t, func(_ int, _ recorded, _ http.ResponseWriter, req *http.Request) {
		select {
		case <-req.Context().Done():
		case <-release:
		}
	})
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	cfg := c.config(nil, newFakeTimers(nil))
	cfg.RequestTimeout = 60 * time.Second
	cfg.DrainDeadline = 300 * time.Millisecond
	s := mustNew(t, cfg)

	in := make(chan batch.Batch, 4)
	done := runAsync(s, in)
	in <- mkBatch(1)
	in <- mkBatch(2)
	in <- mkBatch(3)
	c.waitRequests(t, 1) // request for batch 1 is in flight (steady state)

	close(in)
	s.BeginDrain()
	elapsed := waitRun(t, done, 5*time.Second)
	if elapsed > cfg.DrainDeadline+500*time.Millisecond {
		t.Errorf("blocked request not cancelled at deadline: %v", elapsed)
	}
	got := s.Counters()
	if got.BatchesDrainAbandoned != 3 || got.BatchesSent != 0 {
		t.Errorf("counters = %+v, want 3 abandoned", got)
	}
}

func TestCleanShutdownDeliversEverything(t *testing.T) {
	c := newCollector(t, status(http.StatusNoContent))
	s := mustNew(t, c.config(nil, newFakeTimers(nil)))
	in := make(chan batch.Batch, 12)
	for i := int64(1); i <= 12; i++ {
		in <- mkBatch(i)
	}
	close(in)
	s.BeginDrain()
	waitRun(t, runAsync(s, in), 5*time.Second)

	want := []int64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	if got := seqs(c.requests()); !reflect.DeepEqual(got, want) {
		t.Errorf("delivered %v, want %v", got, want)
	}
	if got := s.Counters(); got != (Counters{BatchesSent: 12}) {
		t.Errorf("counters = %+v", got)
	}
}

func TestRunMisuse(t *testing.T) {
	c := newCollector(t, status(204))
	s := mustNew(t, c.config(nil, nil))
	if err := s.Run(nil); err == nil {
		t.Error("Run(nil) should error")
	}
	in := make(chan batch.Batch)
	close(in)
	if err := s.Run(in); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	if err := s.Run(in); err == nil {
		t.Error("second Run should error")
	}
}

func TestNoGoroutineLeak(t *testing.T) {
	before := runtime.NumGoroutine()

	c := newCollector(t, status(http.StatusServiceUnavailable))
	ft := newFakeTimers(make(chan time.Time))
	cfg := c.config(nil, ft)
	cfg.DrainDeadline = 200 * time.Millisecond
	s := mustNew(t, cfg)
	in := make(chan batch.Batch, 4)
	done := runAsync(s, in)
	in <- mkBatch(1)
	in <- mkBatch(2)
	ft.waitEntered(t)
	close(in)
	s.BeginDrain()
	waitRun(t, done, 3*time.Second)

	// Also a healthy run so idle keep-alive connections exist.
	c2 := newCollector(t, status(http.StatusNoContent))
	s2 := mustNew(t, c2.config(nil, newFakeTimers(nil)))
	in2 := make(chan batch.Batch, 3)
	for i := int64(1); i <= 3; i++ {
		in2 <- mkBatch(i)
	}
	close(in2)
	waitRun(t, runAsync(s2, in2), 3*time.Second)

	c.Server.Close()
	c2.Server.Close()
	http.DefaultTransport.(*http.Transport).CloseIdleConnections()

	deadline := time.Now().Add(3 * time.Second)
	var after int
	for {
		after = runtime.NumGoroutine()
		if after <= before || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if after > before {
		buf := make([]byte, 1<<16)
		n := runtime.Stack(buf, true)
		t.Errorf("goroutines before=%d after=%d\n%s", before, after, buf[:n])
	}
}

func TestConfigValidation(t *testing.T) {
	ok := Config{URL: "https://collector.example.com/api/v1/ingest", Token: testToken}
	if _, err := New(ok); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	cases := []struct {
		name string
		mut  func(*Config)
	}{
		{"http url", func(c *Config) { c.URL = "http://collector.example.com/api/v1/ingest" }},
		{"ftp url", func(c *Config) { c.URL = "ftp://collector.example.com/x" }},
		{"empty url", func(c *Config) { c.URL = "" }},
		{"no scheme", func(c *Config) { c.URL = "collector.example.com/x" }},
		{"no host", func(c *Config) { c.URL = "https:///api" }},
		{"userinfo", func(c *Config) { c.URL = "https://user:pw@collector.example.com/x" }},
		{"fragment", func(c *Config) { c.URL = "https://collector.example.com/x#frag" }},
		{"empty token", func(c *Config) { c.Token = "" }},
		{"short token", func(c *Config) { c.Token = "abc" }},
		{"token with newline", func(c *Config) { c.Token = "abcdefgh\r\nX-Evil: 1" }},
		{"token with space", func(c *Config) { c.Token = "abcd efgh" }},
		{"insecure skip verify", func(c *Config) { c.TLSConfig = &tls.Config{InsecureSkipVerify: true} }},
		{"negative timeout", func(c *Config) { c.RequestTimeout = -1 }},
		{"max < min", func(c *Config) { c.BackoffMin = 10 * time.Second; c.BackoffMax = time.Second }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := ok
			tc.mut(&cfg)
			_, err := New(cfg)
			if err == nil {
				t.Fatal("expected error")
			}
			if strings.Contains(err.Error(), testToken) {
				t.Errorf("error leaks token: %v", err)
			}
		})
	}

	// Explicit insecure option allows http; defaults are applied.
	s, err := New(Config{URL: "http://127.0.0.1:1/x", Token: testToken, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatalf("AllowInsecureHTTP: %v", err)
	}
	if s.cfg.DrainDeadline != DefaultDrainDeadline || s.cfg.BackoffMax != DefaultBackoffMax ||
		s.cfg.BackoffMin != DefaultBackoffMin || s.cfg.RequestTimeout != DefaultRequestTimeout {
		t.Errorf("defaults not applied: %+v", s.cfg)
	}
}
