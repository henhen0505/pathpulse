//go:build linux

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"

	"pathpulse/internal/agent"
)

// serveOnce answers one request line on a Unix socket with reply, and returns
// the request line it received.
func serveOnce(t *testing.T, reply any) (sock string, got <-chan string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "ppwin")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock = filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ch := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		line, _ := bufio.NewReader(conn).ReadString('\n')
		ch <- line
		_ = json.NewEncoder(conn).Encode(reply)
	}()
	return sock, ch
}

// The bench's mirror decodes what the agent sends, field for field.
func TestWindowsWireMatchesAgent(t *testing.T) {
	resp := agent.WindowsResponse{
		Dropped: true, DroppedTotal: 4,
		Windows: []agent.WindowRecord{{
			StartNS: 10, EndNS: 20, EdgeCardinalityOverflow: 2,
			Edges: []agent.WindowEdge{{TGID: 5, Command: "gen", DestinationAddr: "127.0.0.1", DestinationPort: 9000, Attempts: 7, Established: 6, Failed: 1}},
		}},
	}
	sock, got := serveOnce(t, resp)
	w, err := queryWindowsSocket(context.Background(), sock, 123)
	if err != nil {
		t.Fatal(err)
	}
	var req agent.Request
	if err := json.Unmarshal([]byte(<-got), &req); err != nil {
		t.Fatal(err)
	}
	if req.Type != agent.RequestTypeWindows || req.SinceNS != 123 {
		t.Fatalf("request %+v", req)
	}
	e := w.Windows[0].Edges[0]
	if !w.Dropped || w.DroppedTotal != 4 || len(w.Windows) != 1 || w.Windows[0].StartNS != 10 || w.Windows[0].EndNS != 20 ||
		w.Windows[0].EdgeCardinalityOverflow != 2 ||
		e.TGID != 5 || e.Command != "gen" || e.DestinationAddr != "127.0.0.1" || e.DestinationPort != 9000 ||
		e.Attempts != 7 || e.Established != 6 || e.Failed != 1 {
		t.Fatalf("decoded %+v", w)
	}
}

func TestQueryWindowsSocketSurfacesDaemonError(t *testing.T) {
	sock, _ := serveOnce(t, map[string]string{"error": "invalid request"})
	if _, err := queryWindowsSocket(context.Background(), sock, 0); err == nil {
		t.Fatal("a daemon error must be an error")
	}
	if _, err := queryWindowsSocket(context.Background(), filepath.Join(t.TempDir(), "none.sock"), 0); err == nil {
		t.Fatal("no daemon must be an error")
	}
}
