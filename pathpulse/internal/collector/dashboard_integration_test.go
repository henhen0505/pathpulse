package collector

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestIntegrationDashboardShowsIngestedData: ingest a batch through the real
// ingest handler against a real PostgreSQL, then GET the dashboard page for
// the same agent (as the demo agent) and confirm the rendered HTML contains
// the expected destination/command and correct worst-first ranking.
func TestIntegrationDashboardShowsIngestedData(t *testing.T) {
	env := newIntegrationStore(t)
	ingest := NewIngestHandler(env.store)
	agentID, token := newAgentWithToken(t, env.store)
	dashboard := NewDashboardHandler(env.store, agentID)

	runID := mustRunID(t)
	b := intBatch(agentID, runID, 1, time.Now(),
		intEdge("curl", "10.0.0.5", 443, 10, 1, 3), // score 4
		intEdge("wget", "10.0.0.6", 80, 5, 0, 0))   // score 0
	if w := doIngest(t, ingest, token, b); w.Code != http.StatusNoContent {
		t.Fatalf("ingest: status = %d, body=%q", w.Code, w.Body.String())
	}

	r := httptest.NewRequest(http.MethodGet, "/agents/"+agentID, nil)
	w := httptest.NewRecorder()
	dashboard.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("dashboard: status = %d, body=%q", w.Code, w.Body.String())
	}

	body := w.Body.String()
	if !strings.Contains(body, "10.0.0.5:443") {
		t.Errorf("missing high-score destination in body:\n%s", body)
	}
	if !strings.Contains(body, "10.0.0.6:80") {
		t.Errorf("missing low-score destination in body:\n%s", body)
	}
	curlIdx := strings.Index(body, "curl")
	wgetIdx := strings.Index(body, "wget")
	if curlIdx == -1 || wgetIdx == -1 || curlIdx > wgetIdx {
		t.Errorf("worst-first ranking violated: curl at %d, wget at %d\n%s", curlIdx, wgetIdx, body)
	}

	// A different, never-ingested agent id must 404 even though it too is a
	// well-formed UUID.
	other, _ := newAgentWithToken(t, env.store)
	r2 := httptest.NewRequest(http.MethodGet, "/agents/"+other, nil)
	w2 := httptest.NewRecorder()
	dashboard.ServeHTTP(w2, r2)
	if w2.Code != http.StatusNotFound {
		t.Fatalf("non-demo agent: status = %d, want 404", w2.Code)
	}
}
