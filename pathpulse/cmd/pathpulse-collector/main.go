// Command pathpulse-collector is the hosted half of PathPulse (ADR 0006): it
// receives batches from agents over HTTPS and stores them in PostgreSQL.
//
//	pathpulse-collector serve --tls-cert C --tls-key K [--listen ADDR]
//	pathpulse-collector create-agent --label NAME
//	pathpulse-collector rotate-token --agent-id ID
//	pathpulse-collector list-agents
//
// The database DSN comes only from the PATHPULSE_COLLECTOR_DSN environment
// variable (it holds a password, so it is never a flag). serve also reads
// PATHPULSE_DASHBOARD_DSN, the dashboard's read-only login.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"pathpulse/internal/batch"
	"pathpulse/internal/collector"
	"pathpulse/internal/store"
	"pathpulse/internal/store/postgres"
)

const (
	dsnEnv          = "PATHPULSE_COLLECTOR_DSN"
	dashboardDSNEnv = "PATHPULSE_DASHBOARD_DSN"
)

// Retention deletes run in bounded chunks (ADR 0006).
const (
	retentionChunk = 1000
	retentionPause = 100 * time.Millisecond
)

// HTTP server limits.
const (
	readHeaderTimeout = 10 * time.Second
	readTimeout       = 30 * time.Second
	writeTimeout      = 30 * time.Second
	idleTimeout       = 120 * time.Second
	maxHeaderBytes    = 16 << 10
	shutdownTimeout   = 15 * time.Second
	startupTimeout    = 60 * time.Second
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	switch args[0] {
	case "serve":
		return cmdServe(args[1:])
	case "create-agent":
		return cmdCreateAgent(args[1:])
	case "rotate-token":
		return cmdRotateToken(args[1:])
	case "list-agents":
		return cmdListAgents(args[1:])
	case "-h", "--help", "help":
		usage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", args[0])
		usage()
		return 2
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: pathpulse-collector <serve|create-agent|rotate-token|list-agents> [flags]")
	fmt.Fprintln(os.Stderr, "  serve         --tls-cert F --tls-key F [--listen ADDR] [--retention D] [--retention-interval D] [--demo-agent-id ID]")
	fmt.Fprintln(os.Stderr, "  create-agent  --label NAME")
	fmt.Fprintln(os.Stderr, "  rotate-token  --agent-id ID   (the old token stops working at once)")
	fmt.Fprintln(os.Stderr, "  list-agents")
	fmt.Fprintln(os.Stderr, "database DSN: environment variable "+dsnEnv)
	fmt.Fprintln(os.Stderr, "dashboard's read-only DSN (serve): environment variable "+dashboardDSNEnv)
}

// buildMux is the single place routes are registered. demoAgentID configures
// the read-only dashboard (ADR 0006): it is always mounted, but every
// GET /agents/{id} 404s until demoAgentID is set to an agent that exists (an
// empty flag value is the "not configured yet" state, not an error). The
// dashboard reads only through dash: its own pool, or ingest itself when
// PATHPULSE_DASHBOARD_DSN is unset. The caller closes it.
func buildMux(ctx context.Context, ingest *postgres.Store, log *slog.Logger, demoAgentID string) (mux *http.ServeMux, dash *postgres.Store, err error) {
	dash, err = openDashboardStore(ctx, ingest, log)
	if err != nil {
		return nil, nil, err
	}
	mux = http.NewServeMux()
	mux.Handle(collector.IngestPath, collector.NewIngestHandler(ingest, collector.WithLogger(log)))
	mux.Handle("/", collector.NewDashboardHandler(dash, demoAgentID, collector.WithDashboardLogger(log)))
	return mux, dash, nil
}

func newServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}
}

func openStore(ctx context.Context) (*postgres.Store, error) {
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		return nil, fmt.Errorf("%s is not set", dsnEnv)
	}
	return postgres.Open(ctx, dsn)
}

// openDashboardStore returns the store the public dashboard reads through: a
// separate pool on the read-only role (deploy/postgres/roles.sql) when
// PATHPULSE_DASHBOARD_DSN is set, otherwise the ingest store. A DSN that is
// set but does not connect is an error, never a fallback to the ingest role.
func openDashboardStore(ctx context.Context, ingest *postgres.Store, log *slog.Logger) (*postgres.Store, error) {
	dsn := os.Getenv(dashboardDSNEnv)
	if dsn == "" {
		log.Warn("the dashboard is using the ingest database role, which can write; set " +
			dashboardDSNEnv + " to the read-only role")
		return ingest, nil
	}
	st, err := postgres.Open(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", dashboardDSNEnv, err)
	}
	return st, nil
}

func cmdServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:8443", "listen address")
	certFile := fs.String("tls-cert", "", "TLS certificate file (PEM, required)")
	keyFile := fs.String("tls-key", "", "TLS private key file (PEM, required)")
	retention := fs.Duration("retention", 168*time.Hour, "delete batches older than this")
	interval := fs.Duration("retention-interval", time.Hour, "how often the retention job runs")
	demoAgentID := fs.String("demo-agent-id", "", "agent id shown on the public dashboard (unset means the dashboard 404s everything)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "serve: unexpected arguments")
		return 2
	}
	if *certFile == "" || *keyFile == "" {
		fmt.Fprintln(os.Stderr, "serve: --tls-cert and --tls-key are required (TLS is not optional)")
		return 2
	}
	if *retention <= 0 || *interval <= 0 {
		fmt.Fprintln(os.Stderr, "serve: --retention and --retention-interval must be positive")
		return 2
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	startCtx, cancelStart := context.WithTimeout(ctx, startupTimeout)
	st, err := openStore(startCtx)
	if err != nil {
		cancelStart()
		log.Error("database connect failed", "err", err)
		return 1
	}
	defer st.Close() // runs after Shutdown and the retention goroutine have stopped
	if err := st.Migrate(startCtx); err != nil {
		cancelStart()
		log.Error("migration failed", "err", err)
		return 1
	}
	mux, dash, err := buildMux(startCtx, st, log, *demoAgentID)
	if err != nil {
		cancelStart()
		log.Error("dashboard database connect failed", "err", err)
		return 1
	}
	defer dash.Close() // may be st itself; closing a pool twice is safe
	cancelStart()

	var wg sync.WaitGroup
	retCtx, cancelRet := context.WithCancel(ctx)
	wg.Add(1)
	go func() {
		defer wg.Done()
		retentionLoop(retCtx, st, *retention, *interval, log)
	}()

	srv := newServer(*listen, mux)
	errCh := make(chan error, 1)
	go func() {
		log.Info("collector listening", "addr", *listen)
		errCh <- srv.ListenAndServeTLS(*certFile, *keyFile)
	}()

	code := 0
	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Error("server failed", "err", err)
			code = 1
		}
	case <-ctx.Done():
		log.Info("shutting down")
		shCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		if err := srv.Shutdown(shCtx); err != nil {
			log.Error("graceful shutdown incomplete", "err", err)
			_ = srv.Close()
			code = 1
		}
		cancel()
	}
	cancelRet()
	wg.Wait()
	return code
}

// retentionLoop deletes expired batches immediately and then every interval
// until ctx is cancelled. A cancelled DeleteOlderThan returns promptly.
func retentionLoop(ctx context.Context, st store.Store, retention, interval time.Duration, log *slog.Logger) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		cutoff := time.Now().Add(-retention)
		n, err := st.DeleteOlderThan(ctx, cutoff, retentionChunk, retentionPause)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			log.Error("retention run failed", "deleted", n, "err", err)
		case n > 0:
			log.Info("retention run", "deleted", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func cmdCreateAgent(args []string) int {
	fs := flag.NewFlagSet("create-agent", flag.ContinueOnError)
	label := fs.String("label", "", "human-readable agent label (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "create-agent: unexpected arguments")
		return 2
	}
	if *label == "" || len(*label) > 200 || strings.ContainsRune(*label, 0) {
		fmt.Fprintln(os.Stderr, "create-agent: --label is required (max 200 characters, no NUL)")
		return 2
	}

	token, err := collector.NewToken()
	if err != nil {
		fmt.Fprintln(os.Stderr, "create-agent:", err)
		return 1
	}
	id, err := batch.NewRunID() // a random v4 UUID; the name is historical
	if err != nil {
		fmt.Fprintln(os.Stderr, "create-agent:", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), startupTimeout)
	defer cancel()
	st, err := openStore(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "create-agent:", err)
		return 1
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "create-agent: migration failed:", err)
		return 1
	}
	if err := st.CreateAgent(ctx, id, collector.HashToken(token), *label); err != nil {
		fmt.Fprintln(os.Stderr, "create-agent:", err)
		return 1
	}

	fmt.Fprintln(os.Stderr, "WARNING: the token below is shown once and cannot be recovered; only its hash is stored.")
	fmt.Printf("agent_id: %s\n", id)
	fmt.Printf("token:    %s\n", token)
	return 0
}

// cmdRotateToken gives an agent a new token; the old one stops working at
// once. Revoking a token is rotating it and never using the new one.
func cmdRotateToken(args []string) int {
	fs := flag.NewFlagSet("rotate-token", flag.ContinueOnError)
	agentID := fs.String("agent-id", "", "id of the agent whose token is replaced (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "rotate-token: unexpected arguments")
		return 2
	}
	if !batch.IsUUID(*agentID) {
		fmt.Fprintln(os.Stderr, "rotate-token: --agent-id must be an agent UUID (see list-agents)")
		return 2
	}

	token, err := collector.NewToken()
	if err != nil {
		fmt.Fprintln(os.Stderr, "rotate-token:", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), startupTimeout)
	defer cancel()
	st, err := openStore(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rotate-token:", err)
		return 1
	}
	defer st.Close()
	err = st.RotateToken(ctx, *agentID, collector.HashToken(token))
	if errors.Is(err, store.ErrUnknownAgent) {
		fmt.Fprintln(os.Stderr, "rotate-token: no agent with that id")
		return 1
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "rotate-token:", err)
		return 1
	}

	fmt.Fprintln(os.Stderr, "WARNING: the old token no longer works. The token below is shown once and cannot be recovered.")
	fmt.Printf("agent_id: %s\n", *agentID)
	fmt.Printf("token:    %s\n", token)
	return 0
}

func cmdListAgents(args []string) int {
	fs := flag.NewFlagSet("list-agents", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "list-agents: unexpected arguments")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), startupTimeout)
	defer cancel()
	st, err := openStore(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "list-agents:", err)
		return 1
	}
	defer st.Close()
	agents, err := st.ListAgents(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "list-agents:", err)
		return 1
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "AGENT_ID\tLAST_SEEN\tLABEL")
	for _, a := range agents {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", a.ID, a.LastSeen.UTC().Format(time.RFC3339), a.Label)
	}
	if err := tw.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, "list-agents:", err)
		return 1
	}
	return 0
}
