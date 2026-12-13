// Dashboard handlers for the collector binary (ADR 0006, "Dashboard"). V1
// data-exposure policy: the public dashboard shows only a single designated
// demo agent_id; every other agent id 404s. Server-rendered with
// html/template (auto-escaping is load-bearing: no template.HTML anywhere a
// database-derived string, such as command, is interpolated).
package collector

import (
	"context"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"pathpulse/internal/store"
)

// Dashboard time-window defaults (ADR 0006: "basic time filtering", 1h/6h/24h
// convention). Window is bounded so the underlying query (ADR 0006 binding
// constraint 9, budgeted at 250ms/1M rows for 24h) cannot be inflated by a
// query string.
const (
	DefaultDashboardWindow = time.Hour
	MaxDashboardWindow     = 24 * time.Hour
	dashboardQueryLimit    = 200
)

// dashboardCSP allows the page's inline <style> and nothing else: no scripts,
// no external resources, no framing.
const dashboardCSP = "default-src 'none'; style-src 'unsafe-inline'; " +
	"frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// DashboardOption configures the dashboard handler.
type DashboardOption func(*dashboardHandler)

// WithDashboardLogger sets the logger for server-side diagnostics (default
// discards). Mirrors ingestHandler's WithLogger.
func WithDashboardLogger(l *slog.Logger) DashboardOption {
	return func(h *dashboardHandler) { h.log = l }
}

// WithDashboardStoreTimeout overrides the per-request database timeout
// (default DefaultStoreTimeout, shared with the ingest handler).
func WithDashboardStoreTimeout(d time.Duration) DashboardOption {
	return func(h *dashboardHandler) { h.storeTimeout = d }
}

type dashboardHandler struct {
	store        store.Store
	demoAgentID  string
	storeTimeout time.Duration
	log          *slog.Logger
	tmpl         *template.Template
}

// NewDashboardHandler returns the read-only dashboard: GET / redirects to the
// single demo agent's detail page (V1 policy exposes exactly one agent_id, so
// a list page would show one row -- a redirect is that page), and
// GET /agents/{id} renders its ranked edges, 404ing any id other than
// demoAgentID. An empty demoAgentID means every id 404s, which is the
// intended "not configured yet" state, not an error.
func NewDashboardHandler(st store.Store, demoAgentID string, opts ...DashboardOption) http.Handler {
	h := &dashboardHandler{
		store:        st,
		demoAgentID:  demoAgentID,
		storeTimeout: DefaultStoreTimeout,
		log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		tmpl:         template.Must(template.New("agent").Parse(agentPageTemplate)),
	}
	for _, o := range opts {
		o(h)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", h.handleIndex)
	mux.HandleFunc("GET /agents/{id}", h.handleAgent)
	return securityHeaders(mux)
}

// securityHeaders sets the headers before next runs, so redirects and errors
// carry them too.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", dashboardCSP)
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Strict-Transport-Security", "max-age=31536000")
		next.ServeHTTP(w, r)
	})
}

func (h *dashboardHandler) handleIndex(w http.ResponseWriter, r *http.Request) {
	if h.demoAgentID == "" {
		reply(w, http.StatusNotFound, "not found")
		return
	}
	http.Redirect(w, r, "/agents/"+h.demoAgentID, http.StatusFound)
}

func (h *dashboardHandler) handleAgent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if h.demoAgentID == "" || !strings.EqualFold(id, h.demoAgentID) {
		reply(w, http.StatusNotFound, "not found")
		return
	}

	window, err := parseWindow(r.URL.Query().Get("window"))
	if err != nil {
		reply(w, http.StatusBadRequest, "invalid window: "+err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), h.storeTimeout)
	defer cancel()
	edges, err := h.store.QueryEdgeSummaries(ctx, h.demoAgentID, time.Now().Add(-window), dashboardQueryLimit)
	if err != nil {
		h.log.Error("dashboard: query failed", "agent", h.demoAgentID, "err", err)
		reply(w, http.StatusServiceUnavailable, "temporarily unavailable")
		return
	}

	data := agentPageData{
		AgentID: h.demoAgentID,
		Window:  window.String(),
		Rows:    make([]dashboardRow, 0, len(edges)),
	}
	for _, e := range edges {
		data.Rows = append(data.Rows, toRow(e))
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := h.tmpl.Execute(w, data); err != nil {
		h.log.Error("dashboard: render failed", "agent", h.demoAgentID, "err", err)
	}
}

// parseWindow parses the "window" query parameter (Go duration syntax, e.g.
// "1h", "30m"). Empty means DefaultDashboardWindow. Values are clamped to
// (0, MaxDashboardWindow] rather than rejected, so a stray large value cannot
// blow the query budget (ADR 0006 binding constraint 9).
func parseWindow(v string) (time.Duration, error) {
	if v == "" {
		return DefaultDashboardWindow, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("not a duration")
	}
	if d <= 0 {
		return 0, fmt.Errorf("must be positive")
	}
	if d > MaxDashboardWindow {
		d = MaxDashboardWindow
	}
	return d, nil
}

// dashboardRow mirrors pathpulse top's column set (cmd/pathpulse/top.go,
// renderTopResponse) for naming consistency, with the workload fallback
// based on cgroup_id rather than tgid: store.EdgeSummary has no tgid because
// the storage-layer aggregation drops it (it changes on every process
// restart and would split one logical edge into many rows).
type dashboardRow struct {
	Workload    string
	Destination string
	Attempts    int64
	Established int64
	Failed      int64
	Retransmits int64
	MeanConnect string
}

func toRow(e store.EdgeSummary) dashboardRow {
	workload := e.Command
	if workload == "" {
		workload = "cgroup:" + strconv.FormatUint(e.CgroupID, 10)
	}
	meanConnect := "-"
	if e.DurationCount > 0 {
		meanConnect = (time.Duration(e.DurationSumNS) / time.Duration(e.DurationCount)).String()
	}
	return dashboardRow{
		Workload:    workload,
		Destination: fmt.Sprintf("%s:%d", e.DestinationAddr, e.DestinationPort),
		Attempts:    e.Attempts,
		Established: e.Established,
		Failed:      e.Failed,
		Retransmits: e.Retransmits,
		MeanConnect: meanConnect,
	}
}

type agentPageData struct {
	AgentID string
	Window  string
	Rows    []dashboardRow
}

// agentPageTemplate is parsed once at handler construction. Every field
// above is either a fixed string or a database-derived value passed through
// html/template's default (contextual, auto-escaping) execution -- no
// template.HTML is used anywhere in this file.
const agentPageTemplate = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>PathPulse dashboard</title>
<style>
body { font-family: sans-serif; margin: 2rem; color: #222; }
table { border-collapse: collapse; width: 100%; margin-top: 1rem; }
th, td { border: 1px solid #ccc; padding: 4px 10px; text-align: left; }
th { background: #eee; }
nav a { margin-right: 0.75rem; }
</style>
</head>
<body>
<h1>PathPulse dashboard</h1>
<p>Agent <code>{{.AgentID}}</code> &mdash; last {{.Window}}</p>
<nav>
<a href="?window=1h">1h</a>
<a href="?window=6h">6h</a>
<a href="?window=24h">24h</a>
</nav>
{{if .Rows}}
<table>
<tr>
<th>Workload</th><th>Destination</th><th>Attempts</th><th>Established</th>
<th>Failed</th><th>Retransmits</th><th>Mean connect</th>
</tr>
{{range .Rows}}
<tr>
<td>{{.Workload}}</td>
<td>{{.Destination}}</td>
<td>{{.Attempts}}</td>
<td>{{.Established}}</td>
<td>{{.Failed}}</td>
<td>{{.Retransmits}}</td>
<td>{{.MeanConnect}}</td>
</tr>
{{end}}
</table>
{{else}}
<p>No edge data in this window.</p>
{{end}}
</body>
</html>
`
