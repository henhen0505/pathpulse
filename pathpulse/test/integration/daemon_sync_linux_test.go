//go:build integration && linux

package integration_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"pathpulse/internal/agent"
	"pathpulse/internal/aggregate"
	pathbpf "pathpulse/internal/bpf"
	"pathpulse/internal/enrich"
)

type syncedDaemon struct {
	engine     *agent.Engine
	source     *pathbpf.Source
	socketPath string
	httpAddr   string
	cancel     context.CancelFunc
	engineDone chan error
	unixDone   chan error
	server     *http.Server
}

func startSyncedDaemon(t *testing.T, interval time.Duration) *syncedDaemon {
	t.Helper()
	return startSyncedDaemonWindow(t, interval, 30*time.Second)
}

func startSyncedDaemonWindow(t *testing.T, interval, window time.Duration) *syncedDaemon {
	t.Helper()
	source, err := pathbpf.Open()
	if err != nil {
		t.Fatalf("open eBPF source (run as root): %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	enricher := enrich.NewCachingEnricher(&noopResolver{}, 60*time.Second, 100)
	engine := agent.NewEngine(source, enricher, window, aggregate.DefaultMaxEdges, agent.WithRingPollInterval(interval))

	d := &syncedDaemon{
		engine:     engine,
		source:     source,
		socketPath: filepath.Join(t.TempDir(), "sync.sock"),
		cancel:     cancel,
		engineDone: make(chan error, 1),
		unixDone:   make(chan error, 1),
	}
	go func() { d.engineDone <- engine.Run(ctx) }()
	waitReady(t, engine, 5*time.Second, "synced daemon")

	httpAddr := reserveClosedPorts(t, 1)[0]
	d.httpAddr = httpAddr
	d.server, err = agent.ServeHTTP(ctx, httpAddr, engine)
	if err != nil {
		cancel()
		<-d.engineDone
		source.Close()
		t.Fatalf("serve http: %v", err)
	}
	go func() { d.unixDone <- agent.ServeUnix(ctx, d.socketPath, engine) }()
	waitForSocket(t, d.socketPath)
	return d
}

func waitForSocket(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.Dial("unix", path)
		if err == nil {
			c.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("unix socket %s not accepting: %v", path, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// stop mirrors the daemon's shutdown order and returns how long engine.Run
// took to return after the cancel.
func (d *syncedDaemon) stop(t *testing.T) time.Duration {
	t.Helper()
	start := time.Now()
	d.cancel()
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelShutdown()
	if err := d.server.Shutdown(shutdownCtx); err != nil {
		t.Errorf("http shutdown: %v", err)
	}
	select {
	case <-d.unixDone:
	case <-time.After(5 * time.Second):
		t.Fatal("unix server did not stop within 5s")
	}
	select {
	case err := <-d.engineDone:
		if err != nil {
			t.Errorf("engine Run returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("engine shutdown did not complete within 5s (possible hang)")
	}
	elapsed := time.Since(start)
	if err := d.source.Close(); err != nil {
		t.Errorf("close source: %v", err)
	}
	return elapsed
}

func (d *syncedDaemon) top(t *testing.T) agent.TopResponse {
	t.Helper()
	conn, err := net.Dial("unix", d.socketPath)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer conn.Close()
	line, _ := json.Marshal(agent.Request{Type: agent.RequestTypeTop, WindowNS: uint64(30 * time.Second), Limit: 1000})
	if _, err := conn.Write(append(line, '\n')); err != nil {
		t.Fatalf("write request: %v", err)
	}
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var resp agent.TopResponse
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		t.Fatalf("decode top response: %v", err)
	}
	return resp
}

func (d *syncedDaemon) syncedMetrics(t *testing.T) map[string]float64 {
	t.Helper()
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get("http://" + d.httpAddr + "/metrics?sync=1")
	if err != nil {
		t.Fatalf("get /metrics?sync=1: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-PathPulse-Synced") != "1" {
		t.Fatalf("/metrics?sync=1: status %d, synced header %q", resp.StatusCode, resp.Header.Get("X-PathPulse-Synced"))
	}
	var m map[string]float64
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatalf("decode metrics: %v", err)
	}
	return m
}

// TestSyncedTopReadYourWrites checks that a top query issued immediately
// after a connect sees it even when the reader sleeps up to 200 ms between
// ring drains.
func TestSyncedTopReadYourWrites(t *testing.T) {
	d := startSyncedDaemon(t, 200*time.Millisecond)
	defer func() {
		if d.cancel != nil {
			d.stop(t)
		}
	}()

	comm := selfCommand()
	for trial := 0; trial < 5; trial++ {
		port := reserveClosedPorts(t, 1)[0]
		dialN(port, 1)
		resp := d.top(t)

		_, portStr, _ := net.SplitHostPort(port)
		want, _ := strconv.Atoi(portStr)
		var found bool
		for _, edge := range resp.Ranked {
			if edge.Key.Command == comm && edge.Key.DestinationAddr == "127.0.0.1" && int(edge.Key.DestinationPort) == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("trial %d: edge to %s missing from top issued right after connect (%d edges)", trial, port, len(resp.Ranked))
		}
	}
}

// TestShutdownWithSlowRingPoll checks that a 200 ms poll interval does not
// stretch shutdown past the bound the restart test uses.
func TestShutdownWithSlowRingPoll(t *testing.T) {
	d := startSyncedDaemon(t, 200*time.Millisecond)
	dialN(reserveClosedPorts(t, 1)[0], 10)
	time.Sleep(300 * time.Millisecond)

	elapsed := d.stop(t)
	d.cancel = nil
	t.Logf("shutdown at 200ms poll interval: %v", elapsed)
	if elapsed > 5*time.Second {
		t.Errorf("shutdown took %v, want <= 5s", elapsed)
	}
}

// TestSyncedMetricsResidualZero dials about 5k connects, stops, and checks
// that a synced /metrics read accounts for every record the BPF side emitted.
// Background host traffic can add records between the sync and the counter
// read, so a nonzero residual is retried, but only while the emitted sum is
// still moving: a nonzero residual on a read whose emitted sum equals the
// previous read's is a sync failure.
func TestSyncedMetricsResidualZero(t *testing.T) {
	d := startSyncedDaemon(t, agent.DefaultRingPollInterval)
	defer d.stop(t)

	dialN(reserveClosedPorts(t, 1)[0], 5000)

	const maxAttempts = 5
	var prevEmitted float64
	for attempt := 0; attempt < maxAttempts; attempt++ {
		m := d.syncedMetrics(t)
		emitted := m["bpf_connect_started_emitted"] + m["bpf_outcome_emitted"] + m["bpf_retransmit_emitted"]
		residual := emitted - m["go_events_processed"] - m["go_queue_overflow"] - m["go_decode_errors"]
		t.Log(fmt.Sprintf("attempt %d: emitted=%.0f processed=%.0f overflow=%.0f decode_errors=%.0f residual=%.0f",
			attempt, emitted, m["go_events_processed"], m["go_queue_overflow"], m["go_decode_errors"], residual))
		if residual == 0 {
			return
		}
		if attempt > 0 && emitted == prevEmitted {
			t.Fatalf("residual = %.0f with emitted unchanged at %.0f since the previous synced read; sync did not cover all committed records", residual, emitted)
		}
		prevEmitted = emitted
	}
	t.Errorf("residual still nonzero after %d synced reads while emitted kept changing", maxAttempts)
}
