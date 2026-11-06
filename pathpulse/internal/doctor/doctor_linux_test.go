//go:build linux

package doctor

import (
	"errors"
	"net"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestLoadAttachSkippedWhenDaemonRuns(t *testing.T) {
	called := false
	check := loadAttachCheck(daemonRunning, nil, func() error { called = true; return nil })
	if called {
		t.Fatal("tryLoad ran although a daemon is running")
	}
	if !check.Skipped || check.Passed {
		t.Fatalf("check = %+v, want skipped and not passed", check)
	}
}

func TestLoadAttachSkippedWhenUndetermined(t *testing.T) {
	called := false
	check := loadAttachCheck(daemonUnknown, syscall.EACCES, func() error { called = true; return nil })
	if called {
		t.Fatal("tryLoad ran although the daemon state is unknown")
	}
	if !check.Skipped || check.Passed || !strings.Contains(check.Detail, "could not determine") ||
		!strings.Contains(check.Detail, "permission denied") {
		t.Fatalf("check = %+v, want skipped with the dial error", check)
	}
}

func TestLoadAttachRunsWhenNoDaemon(t *testing.T) {
	check := loadAttachCheck(daemonAbsent, nil, func() error { return nil })
	if !check.Passed || check.Skipped {
		t.Fatalf("check = %+v, want passed", check)
	}
	check = loadAttachCheck(daemonAbsent, nil, func() error { return errors.New("denied") })
	if check.Passed || check.Skipped {
		t.Fatalf("check = %+v, want failed", check)
	}
}

func TestClassifyDial(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want daemonState
	}{
		{"success", nil, daemonRunning},
		{"no socket", &net.OpError{Err: syscall.ENOENT}, daemonAbsent},
		{"refused", &net.OpError{Err: syscall.ECONNREFUSED}, daemonAbsent},
		{"permission", &net.OpError{Err: syscall.EACCES}, daemonUnknown},
		{"backlog full", &net.OpError{Err: syscall.EAGAIN}, daemonUnknown},
		{"other", errors.New("boom"), daemonUnknown},
	}
	for _, c := range cases {
		if got := classifyDial(c.err); got != c.want {
			t.Errorf("%s: classifyDial = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestProbeDaemon(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d.sock")
	if state, _ := probeDaemon(path); state != daemonAbsent {
		t.Fatalf("state = %v with no socket, want absent", state)
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	if state, _ := probeDaemon(path); state != daemonRunning {
		t.Fatalf("state = %v with a listener, want running", state)
	}
	_ = l.Close()
	if state, _ := probeDaemon(path); state != daemonAbsent {
		t.Fatalf("state = %v after the listener closed, want absent", state)
	}
}
