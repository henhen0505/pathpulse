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

type fakeProbe struct {
	variant string
	pre     map[string]uint64
	post    map[string]uint64
	misses  map[string]uint64
	reads   int
}

func (f *fakeProbe) RetransmitVariant() string { return f.variant }
func (f *fakeProbe) ReadStats() (map[string]uint64, error) {
	f.reads++
	if f.reads == 1 {
		return f.pre, nil
	}
	return f.post, nil
}
func (f *fakeProbe) ReadRecursionMisses() (map[string]uint64, error) { return f.misses, nil }

func TestSourceChecks(t *testing.T) {
	good := &fakeProbe{
		variant: "v6",
		pre:     map[string]uint64{},
		post:    map[string]uint64{"fentry_entered": 1, "metadata_insert_ok": 1},
		misses: map[string]uint64{
			"recursion_misses_state_change": 0, "recursion_misses_state_change_b": 2,
		},
	}
	checks := sourceChecks(good, func() (string, error) { return "v6", nil })
	for _, c := range checks {
		if !c.Passed {
			t.Errorf("check %q failed: %s", c.Name, c.Detail)
		}
	}
	var misses string
	for _, c := range checks {
		if c.Name == "recursion misses" {
			misses = c.Detail
		}
	}
	if !strings.Contains(misses, "state_change_b=2") {
		t.Errorf("recursion misses detail %q lacks state_change_b", misses)
	}

	// The loaded program disagrees with BTF.
	bad := &fakeProbe{variant: "v6", pre: map[string]uint64{}, post: map[string]uint64{"fentry_entered": 1, "metadata_insert_ok": 1}}
	if c := loadedRetransmitCheck(bad, func() (string, error) { return "v7", nil }); c.Passed {
		t.Error("a retransmit program that disagrees with BTF passed")
	}
	// A zero cookie, and a connect that made no entry, fail the cookie check.
	zero := &fakeProbe{pre: map[string]uint64{}, post: map[string]uint64{"fentry_entered": 1, "cookie_zero": 1}}
	if c := cookieHelperCheck(zero); c.Passed {
		t.Error("cookie_zero passed")
	}
	none := &fakeProbe{pre: map[string]uint64{}, post: map[string]uint64{}}
	if c := cookieHelperCheck(none); c.Passed {
		t.Error("a connect with no tracked entry passed")
	}
}

func TestRetransmitSelectionCheck(t *testing.T) {
	if c := retransmitSelectionCheck(func() (string, error) { return "v7", nil }); !c.Passed || !strings.Contains(c.Detail, "v7") {
		t.Errorf("check = %+v", c)
	}
	if c := retransmitSelectionCheck(func() (string, error) { return "", errors.New("odd BTF") }); c.Passed {
		t.Errorf("check = %+v, want failed", c)
	}
}
