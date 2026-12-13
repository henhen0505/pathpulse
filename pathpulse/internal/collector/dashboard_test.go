package collector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pathpulse/internal/batch"
	"pathpulse/internal/store"
)

const demoAgent = "44444444-4444-4444-8444-444444444444"

// dashboardFakeStore implements store.Store; only QueryEdgeSummaries matters
// to the dashboard handler, the rest are stubs that satisfy the interface
// (kept separate from fakeStore in handler_test.go to avoid copying its
// sync.Mutex field).
type dashboardFakeStore struct {
	edges       []store.EdgeSummary
	queryErr    error
	lastAgentID string
	lastSince   time.Time
	lastLimit   int
}

func newDashboardFake() *dashboardFakeStore { return &dashboardFakeStore{} }

func (f *dashboardFakeStore) IngestBatch(context.Context, string, batch.Batch) (bool, error) {
	return false, nil
}
func (f *dashboardFakeStore) AgentByTokenHash(context.Context, []byte) (string, bool, error) {
	return "", false, nil
}
func (f *dashboardFakeStore) TouchAgent(context.Context, string) error { return nil }
func (f *dashboardFakeStore) ListAgents(context.Context) ([]store.AgentInfo, error) {
	return nil, nil
}
func (f *dashboardFakeStore) DeleteOlderThan(context.Context, time.Time, int, time.Duration) (int64, error) {
	return 0, nil
}

func (f *dashboardFakeStore) QueryEdgeSummaries(ctx context.Context, agentID string, since time.Time, limit int) ([]store.EdgeSummary, error) {
	f.lastAgentID = agentID
	f.lastSince = since
	f.lastLimit = limit
	if f.queryErr != nil {
		return nil, f.queryErr
	}
	return f.edges, nil
}

func get(t *testing.T, h http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestDashboardIndexRedirectsToDemoAgent(t *testing.T) {
	h := NewDashboardHandler(newDashboardFake(), demoAgent)
	w := get(t, h, "/")
	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/agents/"+demoAgent {
		t.Errorf("Location = %q", loc)
	}
}

func TestDashboardIndexNotConfigured(t *testing.T) {
	h := NewDashboardHandler(newDashboardFake(), "")
	w := get(t, h, "/")
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
}

func TestDashboardAgentWithData(t *testing.T) {
	f := newDashboardFake()
	f.edges = []store.EdgeSummary{
		{Command: "curl", DestinationAddr: "10.0.0.5", DestinationPort: 443,
			Attempts: 10, Established: 8, Failed: 2, Retransmits: 5,
			DurationSumNS: 4000, DurationCount: 2, Score: 7},
		{Command: "wget", DestinationAddr: "10.0.0.6", DestinationPort: 80,
			Attempts: 3, Established: 3, Failed: 0, Retransmits: 0, Score: 0},
	}
	h := NewDashboardHandler(f, demoAgent)
	w := get(t, h, "/agents/"+demoAgent)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", w.Code, w.Body.String())
	}
	if f.lastAgentID != demoAgent {
		t.Errorf("queried agent = %q, want %q", f.lastAgentID, demoAgent)
	}
	body := w.Body.String()
	// Ranking: the store already returns worst-first; the handler must not
	// reorder. curl (score 7) must appear before wget (score 0).
	curlIdx := strings.Index(body, "curl")
	wgetIdx := strings.Index(body, "wget")
	if curlIdx == -1 || wgetIdx == -1 || curlIdx > wgetIdx {
		t.Errorf("ranking not preserved: curl at %d, wget at %d\n%s", curlIdx, wgetIdx, body)
	}
	if !strings.Contains(body, "10.0.0.5:443") {
		t.Errorf("destination missing from body:\n%s", body)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q", ct)
	}
}

func TestDashboardAgentEmptyState(t *testing.T) {
	h := NewDashboardHandler(newDashboardFake(), demoAgent)
	w := get(t, h, "/agents/"+demoAgent)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "No edge data") {
		t.Errorf("expected empty-state message, got:\n%s", w.Body.String())
	}
}

func TestDashboardNonDemoAgentNotFound(t *testing.T) {
	f := newDashboardFake()
	f.edges = []store.EdgeSummary{{Command: "curl", DestinationAddr: "10.0.0.5", DestinationPort: 443}}
	h := NewDashboardHandler(f, demoAgent)
	other := "55555555-5555-4555-8555-555555555555"
	w := get(t, h, "/agents/"+other)
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
	if f.lastAgentID != "" {
		t.Errorf("store was queried for a non-demo agent id: %q", f.lastAgentID)
	}
}

func TestDashboardEscapesCommand(t *testing.T) {
	f := newDashboardFake()
	f.edges = []store.EdgeSummary{{
		Command:         `<script>alert(1)</script>`,
		DestinationAddr: "10.0.0.5",
		DestinationPort: 443,
	}}
	h := NewDashboardHandler(f, demoAgent)
	w := get(t, h, "/agents/"+demoAgent)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	body := w.Body.String()
	if strings.Contains(body, "<script>") {
		t.Errorf("unescaped script tag in body:\n%s", body)
	}
	if !strings.Contains(body, "&lt;script&gt;") {
		t.Errorf("expected escaped command in body:\n%s", body)
	}
}

func TestDashboardQueryError(t *testing.T) {
	f := newDashboardFake()
	f.queryErr = context.DeadlineExceeded
	h := NewDashboardHandler(f, demoAgent)
	w := get(t, h, "/agents/"+demoAgent)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", w.Code)
	}
}

func TestDashboardWindowParam(t *testing.T) {
	f := newDashboardFake()
	h := NewDashboardHandler(f, demoAgent)

	w := get(t, h, "/agents/"+demoAgent+"?window=6h")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	if got := time.Since(f.lastSince); got < 6*time.Hour || got > 6*time.Hour+time.Minute {
		t.Errorf("since = %v ago, want ~6h ago", got)
	}

	w = get(t, h, "/agents/"+demoAgent+"?window=nonsense")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 for a malformed window", w.Code)
	}

	// A window larger than the max is clamped, not rejected.
	w = get(t, h, "/agents/"+demoAgent+"?window=999h")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 for an oversize window (clamped)", w.Code)
	}
	if got := time.Since(f.lastSince); got < MaxDashboardWindow || got > MaxDashboardWindow+time.Minute {
		t.Errorf("since = %v ago, want ~%v ago (clamped)", got, MaxDashboardWindow)
	}
}

func TestDashboardDefaultWindow(t *testing.T) {
	f := newDashboardFake()
	h := NewDashboardHandler(f, demoAgent)
	w := get(t, h, "/agents/"+demoAgent)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	if got := time.Since(f.lastSince); got < DefaultDashboardWindow || got > DefaultDashboardWindow+time.Minute {
		t.Errorf("since = %v ago, want ~%v ago (default)", got, DefaultDashboardWindow)
	}
}

// Every response carries the security headers, including the mux's own 404
// and 405.
func TestDashboardSecurityHeaders(t *testing.T) {
	want := map[string]string{
		"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; " +
			"frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
		"X-Content-Type-Options":    "nosniff",
		"Referrer-Policy":           "no-referrer",
		"Strict-Transport-Security": "max-age=31536000",
	}
	failing := newDashboardFake()
	failing.queryErr = context.DeadlineExceeded
	cases := []struct {
		name   string
		store  *dashboardFakeStore
		method string
		path   string
		status int
	}{
		{"page", newDashboardFake(), http.MethodGet, "/agents/" + demoAgent, http.StatusOK},
		{"redirect", newDashboardFake(), http.MethodGet, "/", http.StatusFound},
		{"other agent", newDashboardFake(), http.MethodGet, "/agents/55555555-5555-4555-8555-555555555555", http.StatusNotFound},
		{"unknown path", newDashboardFake(), http.MethodGet, "/favicon.ico", http.StatusNotFound},
		{"bad window", newDashboardFake(), http.MethodGet, "/agents/" + demoAgent + "?window=x", http.StatusBadRequest},
		{"bad method", newDashboardFake(), http.MethodPost, "/agents/" + demoAgent, http.StatusMethodNotAllowed},
		{"store failure", failing, http.MethodGet, "/agents/" + demoAgent, http.StatusServiceUnavailable},
	}
	for _, tc := range cases {
		w := httptest.NewRecorder()
		NewDashboardHandler(tc.store, demoAgent).ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.status {
			t.Errorf("%s: status = %d, want %d", tc.name, w.Code, tc.status)
		}
		for name, v := range want {
			if got := w.Result().Header.Values(name); len(got) != 1 || got[0] != v {
				t.Errorf("%s: %s = %q, want %q", tc.name, name, got, v)
			}
		}
	}
}
