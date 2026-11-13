//go:build linux

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"
)

const (
	defaultTopWindow = 30 * time.Second
	defaultTopLimit  = 10

	// syncedRequestTimeout bounds one synced request end to end: the reader
	// sync (itself capped separately) plus pipelineG's barrier, which can have
	// up to a full event queue to work through before it answers.
	syncedRequestTimeout = 5 * time.Second

	syncedHeader = "X-PathPulse-Synced"
)

// ServeHTTP binds addr and serves ADR 0005's four HTTP endpoints until the
// returned *http.Server is shut down (the caller owns that call, per ADR
// 0005's shutdown steps 3-4 -- Engine doesn't own the transports).
func ServeHTTP(ctx context.Context, addr string, engine *Engine) (*http.Server, error) {
	if err := requireLoopback(addr); err != nil {
		return nil, err
	}

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("bind http listener %s: %w", addr, err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", handleHealthz)
	mux.HandleFunc("/readyz", handleReadyz(engine))
	mux.HandleFunc("/metrics", handleMetrics(engine))
	mux.HandleFunc("/api/v1/top", handleTop(engine))

	server := &http.Server{Addr: addr, Handler: mux}

	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = err // caller owns lifecycle via the returned *http.Server and ctx
		}
	}()

	return server, nil
}

// requireLoopback enforces ARCHITECTURE.md's non-negotiable local-only
// default in code, not just via a flag default a caller could override to
// something dangerous.
func requireLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("parse http bind address %q: %w", addr, err)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("http bind address %q is not loopback; refusing per ARCHITECTURE.md's local-only default", addr)
	}
	return nil
}

func handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func handleReadyz(engine *Engine) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if !engine.Ready() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("not ready\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	}
}

func handleMetrics(engine *Engine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		synced := r.URL.Query().Get("sync") == "1"
		if synced {
			ctx, cancel := context.WithTimeout(r.Context(), syncedRequestTimeout)
			defer cancel()
			if err := engine.Sync(ctx); err != nil {
				http.Error(w, fmt.Sprintf("sync failed: %v", err), http.StatusServiceUnavailable)
				return
			}
			w.Header().Set(syncedHeader, "1")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(engine.HealthSnapshot())
	}
}

// handleTop shares Engine.Query and the TopResponse encoding with the Unix
// socket's "top" path (ADR 0005, "Two transports, not one") -- it never
// calls an Aggregator method itself.
func handleTop(engine *Engine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		windowNS := uint64(defaultTopWindow.Nanoseconds())
		if v := r.URL.Query().Get("window"); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil {
				http.Error(w, fmt.Sprintf("invalid window: %v", err), http.StatusBadRequest)
				return
			}
			windowNS = uint64(d.Nanoseconds())
		}

		limit := defaultTopLimit
		if v := r.URL.Query().Get("limit"); v != "" {
			parsed, err := strconv.Atoi(v)
			if err != nil {
				http.Error(w, fmt.Sprintf("invalid limit: %v", err), http.StatusBadRequest)
				return
			}
			limit = parsed
		}

		ctx, cancel := context.WithTimeout(r.Context(), syncedRequestTimeout)
		defer cancel()
		resp, err := engine.Query(ctx, windowNS, limit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set(syncedHeader, "1")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}
}
