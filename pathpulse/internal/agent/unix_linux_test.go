//go:build linux

package agent

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pathpulse/internal/aggregate"
)

// serveUnixForTest runs ServeUnix on a fresh socket and returns the socket
// path, a function that cancels it, and the channel its result arrives on.
func serveUnixForTest(t *testing.T, engine *Engine) (string, context.CancelFunc, <-chan error) {
	t.Helper()
	dir, err := os.MkdirTemp("", "ppunix")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ServeUnix(ctx, sock, engine); close(done) }() // a closed channel lets cleanup wait again
	t.Cleanup(func() { cancel(); <-done })
	waitFor(t, 2*time.Second, func() bool {
		_, err := os.Stat(sock)
		return err == nil
	})
	return sock, cancel, done
}

func shortUnixLimits(t *testing.T, read, write time.Duration, conns int) {
	t.Helper()
	oldRead, oldWrite, oldConns := unixReadTimeout, unixWriteTimeout, maxUnixConns
	unixReadTimeout, unixWriteTimeout, maxUnixConns = read, write, conns
	t.Cleanup(func() { unixReadTimeout, unixWriteTimeout, maxUnixConns = oldRead, oldWrite, oldConns })
}

// A client that asks for the windows history and never reads the response
// (several MB, far over the socket buffers) must not keep ServeUnix from
// returning after cancel.
func TestServeUnixStopsWithClientThatNeverReads(t *testing.T) {
	shortUnixLimits(t, time.Second, 300*time.Millisecond, 16)
	engine := NewEngine(newMockSource(nil, true), &mockEnricher{}, time.Hour, aggregate.DefaultMaxEdges)
	for w := 0; w < 2; w++ {
		engine.history.add(edgeWindow(w, aggregate.DefaultMaxEdges), 0)
	}
	if got := len(engine.history.since(0).Windows); got != 2 {
		t.Fatalf("history holds %d windows, want 2", got)
	}
	sock, cancel, done := serveUnixForTest(t, engine)

	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(`{"type":"windows"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // the handler is now blocked writing

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServeUnix: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ServeUnix still running 5s after cancel with a client that never reads")
	}
}

// A client that never sends its request line is dropped at the read deadline.
func TestServeUnixDropsClientThatSendsNothing(t *testing.T) {
	shortUnixLimits(t, 200*time.Millisecond, time.Second, 16)
	engine := NewEngine(newMockSource(nil, true), &mockEnricher{}, time.Hour, aggregate.DefaultMaxEdges)
	sock, _, _ := serveUnixForTest(t, engine)

	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1)
	start := time.Now()
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("read data from a connection that sent no request")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("server held the silent connection open for %v", time.Since(start))
	}
}

// Connections over the cap are answered with an error and closed; once one
// finishes, a new request is served again.
func TestServeUnixRejectsConnectionsOverTheCap(t *testing.T) {
	shortUnixLimits(t, 5*time.Second, time.Second, 2)
	engine := NewEngine(newMockSource(nil, true), &mockEnricher{}, time.Hour, aggregate.DefaultMaxEdges)
	sock, _, _ := serveUnixForTest(t, engine)

	var held []net.Conn
	for i := 0; i < 2; i++ {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c) // sends nothing, so its handler waits for a request line
	}
	time.Sleep(100 * time.Millisecond)

	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, err := c.Read(buf)
	if err != nil || !strings.Contains(string(buf[:n]), "too many connections") {
		t.Fatalf("over-cap connection got %q, err %v; want a too-many-connections error", buf[:n], err)
	}

	for _, h := range held {
		_ = h.Close()
	}
	waitFor(t, 2*time.Second, func() bool {
		resp, err := QueryWindows(context.Background(), sock, 0)
		return err == nil && resp.Windows != nil
	})
}
