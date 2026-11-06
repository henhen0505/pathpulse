//go:build integration && linux

package integration_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"pathpulse/internal/agent"
	"pathpulse/internal/aggregate"
	pathbpf "pathpulse/internal/bpf"
	"pathpulse/internal/enrich"
)

func TestDaemonLiveOverSocket(t *testing.T) {
	source, err := pathbpf.Open()
	if err != nil {
		t.Fatalf("open eBPF source (run as root): %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	enricher := enrich.NewCachingEnricher(&noopResolver{}, 60*time.Second, 100)
	engine := agent.NewEngine(source, enricher, 5*time.Second, aggregate.DefaultMaxEdges)

	engineDone := make(chan error, 1)
	go func() { engineDone <- engine.Run(ctx) }()

	socketPath := filepath.Join(t.TempDir(), "test.sock")
	unixDone := make(chan error, 1)
	go func() { unixDone <- agent.ServeUnix(ctx, socketPath, engine) }()

	time.Sleep(500 * time.Millisecond)

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer conn.Close()

	// No MaxEvents: the server counts events from every process on the host,
	// so on a host with other TCP traffic a small limit can close the stream
	// before this process's own events arrive. The client stops by itself
	// below; TestDaemonLiveMaxEvents covers the limit.
	req := agent.Request{Type: agent.RequestTypeLive}
	line, _ := json.Marshal(req)
	if _, err := conn.Write(append(line, '\n')); err != nil {
		t.Fatalf("write request: %v", err)
	}

	go func() {
		time.Sleep(200 * time.Millisecond)
		for i := 0; i < 5; i++ {
			c, err := net.DialTimeout("tcp", "127.0.0.1:1", 100*time.Millisecond)
			if err == nil {
				c.Close()
			}
		}
	}()

	comm := selfCommand()
	decoder := json.NewDecoder(conn)
	var received int
	deadline := time.After(15 * time.Second)
	for received < 3 {
		select {
		case <-deadline:
			t.Fatalf("timed out after receiving %d/3 events", received)
		default:
		}
		conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		var event pathbpf.Event
		if err := decoder.Decode(&event); err != nil {
			t.Fatalf("decode event %d: %v", received+1, err)
		}
		if event.Command != comm {
			continue
		}
		received++
		t.Logf("event %d: kind=%s outcome=%s dst=%s", received, event.Kind, event.Outcome, event.Destination)
	}

	conn.Close()
	cancel()
	<-unixDone
	<-engineDone
	source.Close()
}

// TestDaemonLiveMaxEvents proves max_events ends the stream after exactly N
// events. It counts events from any process rather than filtering by comm,
// because that is what the limit counts, so other traffic on the host only
// makes the limit arrive sooner.
func TestDaemonLiveMaxEvents(t *testing.T) {
	source, err := pathbpf.Open()
	if err != nil {
		t.Fatalf("open eBPF source (run as root): %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	enricher := enrich.NewCachingEnricher(&noopResolver{}, 60*time.Second, 100)
	engine := agent.NewEngine(source, enricher, 5*time.Second, aggregate.DefaultMaxEdges)

	engineDone := make(chan error, 1)
	go func() { engineDone <- engine.Run(ctx) }()

	socketPath := filepath.Join(t.TempDir(), "test.sock")
	unixDone := make(chan error, 1)
	go func() { unixDone <- agent.ServeUnix(ctx, socketPath, engine) }()

	time.Sleep(500 * time.Millisecond)

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer conn.Close()

	const maxEvents = 3
	line, _ := json.Marshal(agent.Request{Type: agent.RequestTypeLive, MaxEvents: maxEvents})
	if _, err := conn.Write(append(line, '\n')); err != nil {
		t.Fatalf("write request: %v", err)
	}

	go func() {
		time.Sleep(200 * time.Millisecond)
		for i := 0; i < 5; i++ {
			c, err := net.DialTimeout("tcp", "127.0.0.1:1", 100*time.Millisecond)
			if err == nil {
				c.Close()
			}
		}
	}()

	conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	decoder := json.NewDecoder(conn)
	for i := 1; i <= maxEvents; i++ {
		var event pathbpf.Event
		if err := decoder.Decode(&event); err != nil {
			t.Fatalf("decode event %d/%d: %v", i, maxEvents, err)
		}
	}
	var extra pathbpf.Event
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		t.Fatalf("after %d events: got err=%v (event %+v), want EOF", maxEvents, err, extra)
	}

	conn.Close()
	cancel()
	<-unixDone
	<-engineDone
	source.Close()
}

func TestDaemonTopOverSocket(t *testing.T) {
	source, err := pathbpf.Open()
	if err != nil {
		t.Fatalf("open eBPF source (run as root): %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	enricher := enrich.NewCachingEnricher(&noopResolver{}, 60*time.Second, 100)
	engine := agent.NewEngine(source, enricher, 30*time.Second, aggregate.DefaultMaxEdges)

	engineDone := make(chan error, 1)
	go func() { engineDone <- engine.Run(ctx) }()

	socketPath := filepath.Join(t.TempDir(), "test.sock")
	unixDone := make(chan error, 1)
	go func() { unixDone <- agent.ServeUnix(ctx, socketPath, engine) }()

	time.Sleep(500 * time.Millisecond)

	for i := 0; i < 3; i++ {
		c, err := net.DialTimeout("tcp", "127.0.0.1:1", 100*time.Millisecond)
		if err == nil {
			c.Close()
		}
	}
	time.Sleep(1 * time.Second)

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer conn.Close()

	req := agent.Request{Type: agent.RequestTypeTop, WindowNS: uint64(30 * time.Second), Limit: 10}
	line, _ := json.Marshal(req)
	if _, err := conn.Write(append(line, '\n')); err != nil {
		t.Fatalf("write request: %v", err)
	}

	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var resp agent.TopResponse
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		t.Fatalf("decode top response: %v", err)
	}

	t.Logf("top response: window=[%d, %d] edges=%d", resp.Window.StartNS, resp.Window.EndNS, len(resp.Ranked))
	if len(resp.Ranked) == 0 {
		t.Log("no ranked edges (traffic may not have been captured yet)")
	}
	for i, edge := range resp.Ranked {
		t.Logf("  edge %d: %s -> %s:%d attempts=%d",
			i, edge.Key.Command, edge.Key.DestinationAddr, edge.Key.DestinationPort, edge.Stats.Attempts)
	}

	conn.Close()
	cancel()
	<-unixDone
	<-engineDone
	source.Close()
}

type noopResolver struct{}

func (r *noopResolver) Resolve(cgroupID uint64, tgid uint32) (enrich.EnrichedInfo, bool) {
	return enrich.EnrichedInfo{}, false
}
