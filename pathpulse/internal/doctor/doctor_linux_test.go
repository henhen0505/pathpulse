//go:build linux

package doctor

import (
	"errors"
	"net"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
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
	shortSettle(t)
	good := &fakeProbe{
		variant: "v6",
		pre:     map[string]uint64{},
		post:    healthyCookieStats(),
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
	bad := &fakeProbe{variant: "v6", pre: map[string]uint64{}, post: healthyCookieStats()}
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

// healthyCookieStats is the counter state after a loopback connect whose
// whole life cycle the hooks saw.
func healthyCookieStats() map[string]uint64 {
	return map[string]uint64{
		"fentry_entered": 1, "metadata_insert_ok": 1, "outcome_emitted": 1, "metadata_delete_ok": 1,
	}
}

// shortSettle keeps the cookie check's wait for closing hooks short in tests
// that expect it to give up.
func shortSettle(t *testing.T) {
	t.Helper()
	old := cookieSettle
	cookieSettle = 30 * time.Millisecond
	t.Cleanup(func() { cookieSettle = old })
}

func TestCookieCheckRequiresOwnershipToWork(t *testing.T) {
	shortSettle(t)
	run := func(mutate func(map[string]uint64)) Check {
		post := healthyCookieStats()
		mutate(post)
		return cookieHelperCheck(&fakeProbe{pre: map[string]uint64{}, post: post})
	}
	if c := run(func(map[string]uint64) {}); !c.Passed {
		t.Fatalf("healthy counters failed: %s", c.Detail)
	}
	for _, name := range []string{
		"stale_mismatch_fexit", "stale_mismatch_state_change", "stale_mismatch_retransmit", "fexit_stale_same_socket",
	} {
		c := run(func(m map[string]uint64) { m[name] = 1 })
		if c.Passed || !strings.Contains(c.Detail, "different owner") || !strings.Contains(c.Detail, name+"=1") {
			t.Errorf("%s=1: check = %+v, want an ownership failure naming it", name, c)
		}
	}
	for _, name := range []string{"outcome_emitted", "metadata_delete_ok"} {
		c := run(func(m map[string]uint64) { delete(m, name) })
		if c.Passed || !strings.Contains(c.Detail, "want at least 1") {
			t.Errorf("no %s: check = %+v, want failure", name, c)
		}
	}
}

func TestCookieCheckCountsOnlyItsOwnConnect(t *testing.T) {
	shortSettle(t)
	// Counters that were already high before the connect do not count.
	pre := map[string]uint64{"stale_mismatch_fexit": 5, "outcome_emitted": 9, "metadata_delete_ok": 9}
	post := map[string]uint64{
		"stale_mismatch_fexit": 5, "outcome_emitted": 10, "metadata_delete_ok": 10,
		"fentry_entered": 1, "metadata_insert_ok": 1,
	}
	if c := cookieHelperCheck(&fakeProbe{pre: pre, post: post}); !c.Passed {
		t.Fatalf("check failed on unchanged pre-existing counters: %s", c.Detail)
	}
}

func TestHasPathPulseProgram(t *testing.T) {
	// The kernel keeps 15 characters of a program name.
	trunc := func(s string) string {
		if len(s) > 15 {
			return s[:15]
		}
		return s
	}
	for _, full := range []string{
		"pathpulse_connect_entry", "pathpulse_connect_exit", "pathpulse_state_change",
		"pathpulse_state_change_b", "pathpulse_retransmit", "pathpulse_retransmit_v7",
	} {
		if !hasPathPulseProgram([]string{"other", trunc(full)}) {
			t.Errorf("%s (stored as %q) not recognized", full, trunc(full))
		}
	}
	if hasPathPulseProgram([]string{"", "cil_from_netdev", "sd_devices", "my_pathpulse_x"}) {
		t.Error("unrelated programs matched")
	}
	if hasPathPulseProgram(nil) {
		t.Error("an empty list matched")
	}
}

func TestDetectDaemon(t *testing.T) {
	absent := filepath.Join(t.TempDir(), "none.sock")
	list := func(names ...string) func() ([]string, error) {
		return func() ([]string, error) { return names, nil }
	}

	if state, _ := detectDaemon(absent, list("cil_from_netdev")); state != daemonAbsent {
		t.Errorf("no socket and no program: state = %v, want absent", state)
	}
	if state, _ := detectDaemon(absent, list("pathpulse_conne")); state != daemonRunning {
		t.Errorf("no socket but programs loaded: state = %v, want running", state)
	}
	state, err := detectDaemon(absent, func() ([]string, error) { return nil, syscall.EPERM })
	if state != daemonUnknown || err == nil || !strings.Contains(err.Error(), "list loaded BPF programs") {
		t.Errorf("unreadable program list: state = %v err = %v, want unknown with the cause", state, err)
	}

	// An answering socket decides without listing programs.
	path := filepath.Join(t.TempDir(), "d.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	listed := false
	state, _ = detectDaemon(path, func() ([]string, error) { listed = true; return nil, nil })
	if state != daemonRunning || listed {
		t.Errorf("answering socket: state = %v listed = %v, want running without listing", state, listed)
	}
}
