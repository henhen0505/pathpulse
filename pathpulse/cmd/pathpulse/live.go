package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"

	"pathpulse/internal/agent"
	pathbpf "pathpulse/internal/bpf"
)

// live is a thin client (ADR 0005): it no longer loads BPF or needs
// root/CAP_BPF, it just streams decoded events from pathpulse run's Unix
// socket to stdout as newline-delimited JSON, same shape as before.
func live(ctx context.Context, args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("live", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	maxEvents := flags.Uint64("max-events", 0, "stop after printing this many events (zero means unlimited)")
	socketPath := flags.String("socket", defaultSocketPath, "pathpulse run's Unix socket path")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("usage: pathpulse live [--max-events N] [--socket path]: %w", err)
	}
	if flags.NArg() != 0 {
		return errors.New("usage: pathpulse live [--max-events N] [--socket path]")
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

	if err := writeRequestLine(conn, agent.Request{Type: agent.RequestTypeLive, MaxEvents: *maxEvents}); err != nil {
		return err
	}

	decoder := json.NewDecoder(conn)
	encoder := json.NewEncoder(stdout)
	for {
		var event pathbpf.Event
		if err := decoder.Decode(&event); err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("read event: %w", err)
		}
		if err := encoder.Encode(event); err != nil {
			return fmt.Errorf("write event: %w", err)
		}
	}
}

func writeRequestLine(conn net.Conn, req agent.Request) error {
	line, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("encode request: %w", err)
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("send request: %w", err)
	}
	return nil
}
