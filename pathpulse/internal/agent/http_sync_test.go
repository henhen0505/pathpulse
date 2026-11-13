//go:build linux

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"pathpulse/internal/aggregate"
	"pathpulse/internal/enrich"
)

// gateEnricher blocks every Resolve until release is closed, stalling
// pipelineG on its first event.
type gateEnricher struct {
	entered chan struct{}
	release chan struct{}
}

func (g *gateEnricher) Resolve(uint64, uint32) (enrich.EnrichedInfo, bool) {
	select {
	case g.entered <- struct{}{}:
	default:
	}
	<-g.release
	return enrich.EnrichedInfo{}, false
}

// stalledEngine returns a running engine whose pipelineG is blocked inside
// the enricher while one more event waits behind it.
func stalledEngine(t *testing.T) *Engine {
	t.Helper()
	g := &gateEnricher{entered: make(chan struct{}, 1), release: make(chan struct{})}
	e := NewEngine(newMockSource(nil, true), g, time.Hour, aggregate.DefaultMaxEdges, WithRingPollInterval(time.Millisecond))
	_, _ = runEngine(t, e)
	// Registered after runEngine's cancel, so it runs first and unblocks the drain.
	t.Cleanup(func() { close(g.release) })
	e.eventChan <- mkEvents(1)[0]
	select {
	case <-g.entered:
	case <-time.After(time.Second):
		t.Fatal("pipelineG never reached the enricher")
	}
	return e
}

// failingSyncEngine returns a running engine whose reader never completes a
// clean drain, so every sync ends in ErrSyncTimeout.
func failingSyncEngine(t *testing.T) *Engine {
	t.Helper()
	src := newMockSource(nil, true)
	src.setReadErr(errors.New("ring read failed"))
	e := newPaced(src, time.Millisecond)
	e.syncCap = 20 * time.Millisecond
	_, _ = runEngine(t, e)
	return e
}

func serve(ctx context.Context, h http.Handler, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

type endpoint struct {
	h      http.Handler
	target string
}

func syncedEndpoints(e *Engine) map[string]endpoint {
	return map[string]endpoint{
		"metrics": {handleMetrics(e), "/metrics?sync=1"},
		"top":     {handleTop(e), "/api/v1/top"},
	}
}

func TestPlainMetricsAnswersWhilePipelineStalled(t *testing.T) {
	t.Parallel()

	e := stalledEngine(t)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- serve(context.Background(), handleMetrics(e), "/metrics") }()
	select {
	case rec := <-done:
		if rec.Code != http.StatusOK {
			t.Errorf("status = %d, want 200", rec.Code)
		}
		if got := rec.Header().Get(syncedHeader); got != "" {
			t.Errorf("synced header on plain /metrics = %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("plain /metrics blocked while pipelineG was stalled")
	}
}

func TestSyncedSuccessSetsHeader(t *testing.T) {
	t.Parallel()

	e := newPaced(newMockSource(mkEvents(3), true), 10*time.Second)
	_, _ = runEngine(t, e)

	rec := serve(context.Background(), handleMetrics(e), "/metrics?sync=1")
	if rec.Code != http.StatusOK || rec.Header().Get(syncedHeader) != "1" {
		t.Errorf("/metrics?sync=1: status %d header %q, want 200 and 1", rec.Code, rec.Header().Get(syncedHeader))
	}
	var snap map[string]float64
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if snap["go_events_processed"] != 3 {
		t.Errorf("go_events_processed after synced read = %v, want 3", snap["go_events_processed"])
	}

	rec = serve(context.Background(), handleTop(e), "/api/v1/top")
	if rec.Code != http.StatusOK || rec.Header().Get(syncedHeader) != "1" {
		t.Errorf("/api/v1/top: status %d header %q, want 200 and 1", rec.Code, rec.Header().Get(syncedHeader))
	}
}

func TestNonOneSyncValueIsPlain(t *testing.T) {
	t.Parallel()

	e := failingSyncEngine(t)
	for _, q := range []string{"sync=0", "sync=true", "sync=", "sync=11"} {
		rec := serve(context.Background(), handleMetrics(e), "/metrics?"+q)
		if rec.Code != http.StatusOK || rec.Header().Get(syncedHeader) != "" {
			t.Errorf("/metrics?%s: status %d header %q, want plain 200", q, rec.Code, rec.Header().Get(syncedHeader))
		}
	}
}

func TestSyncedFailureReturns503(t *testing.T) {
	t.Parallel()

	e := failingSyncEngine(t)
	for name, ep := range syncedEndpoints(e) {
		rec := serve(context.Background(), ep.h, ep.target)
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s: status = %d, want 503", name, rec.Code)
		}
		if got := rec.Header().Get(syncedHeader); got != "" {
			t.Errorf("%s: synced header on failure = %q", name, got)
		}
	}
}

func TestSyncedDeadlineReturns503(t *testing.T) {
	t.Parallel()

	e := stalledEngine(t)
	for name, ep := range syncedEndpoints(e) {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		start := time.Now()
		rec := serve(ctx, ep.h, ep.target)
		cancel()
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s: status = %d, want 503", name, rec.Code)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: handler took %v with a stalled pipeline", name, d)
		}
	}
}

func TestUnixTopErrorOnSyncFailure(t *testing.T) {
	t.Parallel()

	e := failingSyncEngine(t)
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		serveTopUnix(context.Background(), server, e, 0, 10)
		server.Close()
	}()

	var reply map[string]string
	if err := json.NewDecoder(client).Decode(&reply); err != nil {
		t.Fatalf("decode reply: %v", err)
	}
	if reply["error"] == "" {
		t.Errorf("reply = %v, want an error object", reply)
	}
}
