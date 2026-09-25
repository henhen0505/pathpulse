package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"time"

	"pathpulse/internal/agent"
)

// top is a thin client (ADR 0005): it sends one request to pathpulse run's
// Unix socket and renders the single TopResponse it gets back, using the
// same table format the standalone M2 top used.
func top(ctx context.Context, args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("top", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	window := flags.Duration("window", 30*time.Second, "window duration to request from the daemon")
	limit := flags.Int("limit", 10, "maximum ranked edges to print (0 means unlimited)")
	socketPath := flags.String("socket", defaultSocketPath, "pathpulse run's Unix socket path")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("usage: pathpulse top [--window 30s] [--limit N] [--socket path]: %w", err)
	}
	if flags.NArg() != 0 {
		return errors.New("usage: pathpulse top [--window 30s] [--limit N] [--socket path]")
	}
	if *window <= 0 {
		return errors.New("--window must be positive")
	}

	conn, err := net.Dial("unix", *socketPath)
	if err != nil {
		return fmt.Errorf("pathpulse run is not running (could not connect to %s)", *socketPath)
	}
	defer conn.Close()

	watcherDone := make(chan struct{})
	defer close(watcherDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-watcherDone:
		}
	}()

	req := agent.Request{Type: agent.RequestTypeTop, WindowNS: uint64(window.Nanoseconds()), Limit: *limit}
	if err := writeRequestLine(conn, req); err != nil {
		return err
	}

	var resp agent.TopResponse
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("read top response: %w", err)
	}

	renderTopResponse(stdout, resp)
	return nil
}

func renderTopResponse(w io.Writer, resp agent.TopResponse) {
	fmt.Fprintf(w, "%-16s %-21s %8s %8s %6s %8s %12s\n",
		"WORKLOAD", "DESTINATION", "ATTEMPTS", "ESTAB", "FAIL", "RETRANS", "MEAN CONNECT")
	for _, edge := range resp.Ranked {
		workload := edge.Key.Command
		if workload == "" {
			workload = fmt.Sprintf("tgid:%d", edge.Key.TGID)
		}
		destination := fmt.Sprintf("%s:%d", edge.Key.DestinationAddr, edge.Key.DestinationPort)
		meanConnect := "-"
		if edge.Stats.DurationCount > 0 {
			meanConnect = (edge.Stats.DurationSum / time.Duration(edge.Stats.DurationCount)).String()
		}
		fmt.Fprintf(w, "%-16s %-21s %8d %8d %6d %8d %12s\n",
			workload, destination,
			edge.Stats.Attempts, edge.Stats.Established, edge.Stats.Failed,
			edge.Stats.Retransmits, meanConnect)
	}
	fmt.Fprintln(w)
}
