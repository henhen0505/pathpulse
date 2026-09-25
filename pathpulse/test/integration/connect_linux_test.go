//go:build integration && linux

package integration_test

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	pathbpf "pathpulse/internal/bpf"
)

// selfCommand returns this test binary's kernel comm string, truncated to
// TASK_COMM_LEN-1 (15) bytes to match bpf_get_current_comm's NUL-terminated
// 16-byte buffer. Events are matched against this instead of TGID: kernel
// PID-tracing helpers like bpf_get_current_pid_tgid() report the *root*
// PID namespace, which can differ from os.Getpid()'s namespace-local view
// under a namespaced test harness (observed under WSL2's interop launcher;
// the same gap can appear in containerized CI). comm is a task_struct
// field, not PID-namespace-relative, so it stays reliable everywhere.
func selfCommand() string {
	name := filepath.Base(os.Args[0])
	if len(name) > 15 {
		name = name[:15]
	}
	return name
}

func TestLoopbackConnectStarted(t *testing.T) {
	source, err := pathbpf.Open()
	if err != nil {
		t.Fatalf("open eBPF source (run this test binary as root): %v", err)
	}
	t.Cleanup(func() {
		if err := source.Close(); err != nil {
			t.Errorf("close source: %v", err)
		}
	})

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- conn
			return
		}
		close(accepted)
	}()

	connection, err := net.DialTimeout("tcp4", listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = connection.Close() })

	select {
	case acceptedConnection, ok := <-accepted:
		if ok {
			t.Cleanup(func() { _ = acceptedConnection.Close() })
		}
	case <-time.After(2 * time.Second):
		t.Fatal("listener did not accept loopback connection")
	}

	destination := listener.Addr().(*net.TCPAddr)
	wantCommand := selfCommand()
	source.SetDeadline(time.Now().Add(5 * time.Second))

	var sawStarted, sawEstablished bool
	for !sawStarted || !sawEstablished {
		event, err := source.Read()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("timed out waiting for %q to connect to %s (started=%v established=%v)",
					wantCommand, listener.Addr(), sawStarted, sawEstablished)
			}
			t.Fatalf("read event: %v", err)
		}
		if event.Command != wantCommand ||
			event.Destination.Addr().String() != "127.0.0.1" ||
			event.Destination.Port() != uint16(destination.Port) {
			continue
		}
		if event.SchemaVersion != pathbpf.SchemaVersionV2 {
			t.Fatalf("schema version = %d", event.SchemaVersion)
		}

		switch event.Kind {
		case "connect_started":
			if event.Command == "" {
				t.Fatalf("unexpected event identity: %#v", event)
			}
			// The kernel has not yet assigned a local address/port at
			// fentry time, so source is deliberately unset here (ADR 0004).
			sawStarted = true
		case "connect_outcome":
			if event.Outcome != "established" {
				t.Fatalf("outcome = %q, want established", event.Outcome)
			}
			if !event.Source.Addr().IsLoopback() || event.Source.Port() == 0 {
				t.Fatalf("unexpected source tuple: %s", event.Source)
			}
			if event.ConnectStartNS == 0 {
				t.Fatal("expected non-zero ConnectStartNS on established outcome")
			}
			if event.ObservedAtNS <= event.ConnectStartNS {
				t.Fatalf("ObservedAtNS (%d) should be after ConnectStartNS (%d)",
					event.ObservedAtNS, event.ConnectStartNS)
			}
			sawEstablished = true
		}
	}

	if err := source.Stop(); err != nil {
		t.Fatalf("stop source: %v", err)
	}
	for {
		_, err := source.Read()
		if errors.Is(err, pathbpf.ErrDrained) {
			break
		}
		if err != nil {
			t.Fatalf("drain source: %v", err)
		}
	}

	stats, err := source.ReadStats()
	if err != nil {
		t.Fatalf("read stats: %v", err)
	}
	if stats["connect_started_emitted"] == 0 {
		t.Fatalf("connect_started_emitted = 0, want at least 1 after a loopback connect")
	}
}

func TestRefusedConnectionOutcome(t *testing.T) {
	source, err := pathbpf.Open()
	if err != nil {
		t.Fatalf("open eBPF source (run this test binary as root): %v", err)
	}
	t.Cleanup(func() {
		if err := source.Close(); err != nil {
			t.Errorf("close source: %v", err)
		}
	})

	// Bind a listener, then close it so the port is definitely unused but
	// the destination is still routable, producing a fast RST/refusal
	// rather than a silent timeout.
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	destination := listener.Addr().(*net.TCPAddr)
	if err := listener.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	wantCommand := selfCommand()

	source.SetDeadline(time.Now().Add(5 * time.Second))

	go func() {
		conn, dialErr := net.DialTimeout("tcp4", destination.String(), 2*time.Second)
		if dialErr == nil {
			_ = conn.Close()
		}
	}()

	for {
		event, err := source.Read()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("timed out waiting for refused connection to %s", destination)
			}
			t.Fatalf("read event: %v", err)
		}
		if event.Command != wantCommand ||
			event.Kind != "connect_outcome" ||
			event.Destination.Addr().String() != "127.0.0.1" ||
			event.Destination.Port() != uint16(destination.Port) {
			continue
		}

		if event.Outcome != "setup_error" && event.Outcome != "close_error" {
			t.Fatalf("outcome = %q, want setup_error or close_error", event.Outcome)
		}
		if event.PositiveErrno == 0 {
			t.Fatalf("expected non-zero PositiveErrno for a refused connection, got 0")
		}
		break
	}

	if err := source.Stop(); err != nil {
		t.Fatalf("stop source: %v", err)
	}
	for {
		_, err := source.Read()
		if errors.Is(err, pathbpf.ErrDrained) {
			break
		}
		if err != nil {
			t.Fatalf("drain source: %v", err)
		}
	}
}
