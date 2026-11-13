//go:build linux

package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const staleSocketDialTimeout = 2 * time.Second

// ServeUnix binds socketPath and serves ADR 0005's "Unix socket protocol"
// (one request line, then either an NDJSON live stream or one top response)
// until ctx is canceled, at which point it stops accepting new connections
// and returns once every in-flight connection goroutine has finished.
func ServeUnix(ctx context.Context, socketPath string, engine *Engine) error {
	if err := clearStaleSocket(socketPath); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o755); err != nil {
		return fmt.Errorf("create socket directory for %s: %w", socketPath, err)
	}

	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		return fmt.Errorf("bind unix socket %s: %w", socketPath, err)
	}

	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()

	var conns sync.WaitGroup
	for {
		conn, err := listener.Accept()
		if err != nil {
			conns.Wait()
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept unix connection: %w", err)
		}
		conns.Add(1)
		go func() {
			defer conns.Done()
			handleUnixConn(ctx, conn, engine)
		}()
	}
}

// clearStaleSocket implements ADR 0005's "Startup: stale socket file" check:
// dial first, and only unlink+bind if the dial proves no instance is live.
func clearStaleSocket(socketPath string) error {
	conn, err := net.DialTimeout("unix", socketPath, staleSocketDialTimeout)
	if err == nil {
		_ = conn.Close()
		return fmt.Errorf("pathpulse run is already active on %s", socketPath)
	}
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT) || os.IsNotExist(err) {
		if rmErr := os.Remove(socketPath); rmErr != nil && !os.IsNotExist(rmErr) {
			return fmt.Errorf("remove stale socket %s: %w", socketPath, rmErr)
		}
		return nil
	}
	return fmt.Errorf("check existing socket %s: %w", socketPath, err)
}

func handleUnixConn(ctx context.Context, conn net.Conn, engine *Engine) {
	defer conn.Close()

	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil && line == "" {
		return
	}

	var req Request
	if err := json.Unmarshal([]byte(strings.TrimRight(line, "\r\n")), &req); err != nil {
		_ = json.NewEncoder(conn).Encode(map[string]string{"error": fmt.Sprintf("invalid request: %v", err)})
		return
	}

	switch req.Type {
	case RequestTypeLive:
		serveLiveUnix(ctx, conn, engine, req.MaxEvents)
	case RequestTypeTop:
		serveTopUnix(ctx, conn, engine, req.WindowNS, req.Limit)
	default:
		_ = json.NewEncoder(conn).Encode(map[string]string{"error": fmt.Sprintf("unknown request type %q", req.Type)})
	}
}

func serveLiveUnix(ctx context.Context, conn net.Conn, engine *Engine, maxEvents uint64) {
	events, unsubscribe, err := engine.Subscribe(ctx)
	if err != nil {
		_ = json.NewEncoder(conn).Encode(map[string]string{"error": err.Error()})
		return
	}
	defer unsubscribe()

	encoder := json.NewEncoder(conn)
	var sent uint64
	// Deliberately no ctx.Done() case: the drain sequence (ADR 0005's
	// shutdown steps 5-9), not this connection's lifetime, decides when the
	// stream ends. It ends on events closing (pipelineG's own shutdown),
	// a write failing (client gone), or max_events -- never abruptly on
	// signal, so a client still sees the tail of the drain.
	for {
		event, ok := <-events
		if !ok {
			return
		}
		if err := encoder.Encode(event); err != nil {
			return
		}
		sent++
		if maxEvents > 0 && sent >= maxEvents {
			return
		}
	}
}

func serveTopUnix(ctx context.Context, conn net.Conn, engine *Engine, windowNS uint64, limit int) {
	qctx, cancel := context.WithTimeout(ctx, syncedRequestTimeout)
	defer cancel()
	resp, err := engine.Query(qctx, windowNS, limit)
	if err != nil {
		_ = json.NewEncoder(conn).Encode(map[string]string{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(conn).Encode(resp)
}
