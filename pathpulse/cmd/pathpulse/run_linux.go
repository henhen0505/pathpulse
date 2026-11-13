//go:build linux

package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"time"

	"pathpulse/internal/agent"
	"pathpulse/internal/aggregate"
	"pathpulse/internal/batch"
	pathbpf "pathpulse/internal/bpf"
	"pathpulse/internal/enrich"
	"pathpulse/internal/sender"
)

const (
	defaultHTTPAddr     = "127.0.0.1:7780"
	defaultWindow       = 5 * time.Second
	enrichmentCacheTTL  = 60 * time.Second
	enrichmentCacheMax  = 10000
	cgroupScanInterval  = 30 * time.Second
	httpShutdownTimeout = 5 * time.Second
	maxRingPollInterval = 250 * time.Millisecond
	minRingPollInterval = time.Millisecond

	// collectorTokenEnvVar is read first (ADR 0006): the --collector-token
	// flag is only a fallback for when it is unset, since a flag's value is
	// visible to any local user via /proc/PID/cmdline while an env var is
	// not.
	collectorTokenEnvVar = "PATHPULSE_COLLECTOR_TOKEN"
)

// agentIDPattern matches a canonical 8-4-4-4-12 hex UUID, any case.
var agentIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// ringPollFlag registers --ring-poll-interval on fs and returns a getter that
// validates the parsed value (0 disables pacing).
func ringPollFlag(fs *flag.FlagSet) func() (time.Duration, error) {
	v := fs.Duration("ring-poll-interval", agent.DefaultRingPollInterval, "longest pause between ring buffer drains (0 disables pacing, otherwise 1ms to 250ms)")
	return func() (time.Duration, error) {
		if *v < 0 || *v > maxRingPollInterval || (*v > 0 && *v < minRingPollInterval) {
			return 0, fmt.Errorf("--ring-poll-interval must be 0 or between %s and %s, got %s", minRingPollInterval, maxRingPollInterval, *v)
		}
		return *v, nil
	}
}

// run is the pathpulse daemon (ADR 0005): it loads/attaches BPF, wires the
// Engine, and starts both transports, then waits for cancellation to drive
// the shutdown sequence.
func run(ctx context.Context, args []string, stdout io.Writer) (returnErr error) {
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "Unix socket path for live/top clients")
	httpAddr := flags.String("http", defaultHTTPAddr, "loopback address for health/readiness/metrics/top HTTP endpoints")
	window := flags.Duration("window", defaultWindow, "aggregator window duration")
	collectorURL := flags.String("collector-url", "", "collector ingest URL (e.g. https://collector.example.com/api/v1/ingest); empty disables batch output (ADR 0006)")
	collectorCA := flags.String("collector-ca", "", "path to a PEM file added to the collector TLS trust store (dev/private CAs)")
	agentID := flags.String("agent-id", "", "agent UUID; required when --collector-url is set")
	collectorToken := flags.String("collector-token", "", "collector bearer token; prefer the "+collectorTokenEnvVar+" environment variable instead")
	ringPollInterval := ringPollFlag(flags)
	const usage = "usage: pathpulse run [--socket path] [--http addr] [--window 5s] [--ring-poll-interval 50ms] [--collector-url url] [--collector-ca path] [--agent-id uuid] [--collector-token token]"
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%s: %w", usage, err)
	}
	if flags.NArg() != 0 {
		return errors.New(usage)
	}
	if *window <= 0 {
		return errors.New("--window must be positive")
	}
	ringInterval, err := ringPollInterval()
	if err != nil {
		return fmt.Errorf("%s: %w", usage, err)
	}
	if *collectorURL != "" && !agentIDPattern.MatchString(*agentID) {
		return errors.New("--agent-id must be a UUID when --collector-url is set")
	}

	// The env var wins if both are set; the flag is a fallback only used
	// when the env var is unset (see collectorTokenEnvVar's doc comment).
	if *collectorToken != "" {
		fmt.Fprintln(os.Stderr, "pathpulse run: --collector-token is visible to all local users via /proc/PID/cmdline; prefer "+collectorTokenEnvVar+" instead")
	}
	collectorTokenValue := os.Getenv(collectorTokenEnvVar)
	if collectorTokenValue == "" {
		collectorTokenValue = *collectorToken
	}

	var collectorRootCAs *x509.CertPool
	if *collectorCA != "" {
		pemBytes, err := os.ReadFile(*collectorCA)
		if err != nil {
			return fmt.Errorf("reading --collector-ca: %w", err)
		}
		collectorRootCAs = x509.NewCertPool()
		if !collectorRootCAs.AppendCertsFromPEM(pemBytes) {
			return fmt.Errorf("--collector-ca %s: no certificates found", *collectorCA)
		}
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	source, err := pathbpf.Open()
	if err != nil {
		log.Error("startup: bpf source open failed", "err", err)
		return err
	}
	log.Info("startup: bpf source opened")
	defer func() {
		// Safe only once engine.Run has returned (see below): its
		// shutdown-boundary doc guarantees pipelineG has fully drained by
		// then, matching step 10 of ADR 0005's shutdown sequence.
		closeErr := source.Close()
		if closeErr != nil {
			log.Error("shutdown: source.Close failed", "step", 10, "err", closeErr)
		} else {
			log.Info("shutdown: source.Close called", "step", 10)
		}
		returnErr = errors.Join(returnErr, closeErr)
	}()

	// A locally derived, cancelable context -- rather than using ctx
	// directly -- so a startup failure below (e.g. the HTTP listener
	// failing to bind) can force engine.Run's shutdown chain itself,
	// instead of leaving readerG/pipelineG running unattended until an
	// external signal eventually cancels ctx.
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	resolver := enrich.NewProcCgroupResolver("")
	enricher := enrich.NewCachingEnricher(resolver, enrichmentCacheTTL, enrichmentCacheMax)
	go resolver.StartScanning(runCtx, cgroupScanInterval)

	opts := []agent.Option{agent.WithLogger(log), agent.WithRingPollInterval(ringInterval)}
	var sdr *sender.Sender
	if *collectorURL != "" {
		runID, err := batch.NewRunID()
		if err != nil {
			return fmt.Errorf("generating run_id: %w", err)
		}
		fmt.Fprintf(stdout, "pathpulse run: collector output enabled, run_id=%s\n", runID)
		// agent_id and run_id are identifiers, not secrets; the bearer token
		// (collectorTokenValue) is never logged here or anywhere else.
		log.Info("startup: collector output enabled", "collector_url", *collectorURL, "agent_id", *agentID, "run_id", runID)

		sdr, err = sender.New(sender.Config{
			URL:     *collectorURL,
			Token:   collectorTokenValue,
			RootCAs: collectorRootCAs,
		})
		if err != nil {
			return fmt.Errorf("configuring collector sender: %w", err)
		}
		opts = append(opts, agent.WithBatchOutput(*agentID, runID, sdr))
	} else {
		log.Info("startup: collector output disabled")
	}

	engine := agent.NewEngine(source, enricher, *window, aggregate.DefaultMaxEdges, opts...)

	// senderDone is nil when the collector is disabled, so drainSender below
	// is a no-op and this introduces zero new goroutines in that case.
	var senderDone chan error
	if sdr != nil {
		senderDone = make(chan error, 1)
		// Started before engine.Run so it is already reading Batches() by
		// the time pipelineG can produce anything (ADR 0006).
		go func() {
			senderDone <- sdr.Run(engine.Batches())
		}()
	}
	drainSender := func() error {
		if senderDone == nil {
			return nil
		}
		log.Info("shutdown: sender BeginDrain called", "step", 9)
		sdr.BeginDrain()
		err := <-senderDone
		if err != nil {
			log.Error("shutdown: sender.Run returned", "err", err)
		} else {
			log.Info("shutdown: sender.Run returned")
		}
		return err
	}

	engineDone := make(chan error, 1)
	go func() {
		engineDone <- engine.Run(runCtx)
	}()

	httpServer, err := agent.ServeHTTP(runCtx, *httpAddr, engine)
	if err != nil {
		cancelRun()
		engineErr := <-engineDone
		senderErr := drainSender()
		return errors.Join(err, engineErr, senderErr)
	}

	unixDone := make(chan error, 1)
	go func() {
		unixDone <- agent.ServeUnix(runCtx, *socketPath, engine)
	}()

	<-runCtx.Done()
	fmt.Fprintln(stdout, "pathpulse run: shutting down")

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), httpShutdownTimeout)
	defer cancelShutdown()
	httpErr := httpServer.Shutdown(shutdownCtx)

	unixErr := <-unixDone
	engineErr := <-engineDone
	// Only after engine.Run has returned (Batches() closed) is it safe to
	// start the sender's drain deadline (ADR 0005/0006 shutdown ordering).
	// This runs before the deferred source.Close() above executes.
	senderErr := drainSender()

	return errors.Join(httpErr, unixErr, engineErr, senderErr)
}
