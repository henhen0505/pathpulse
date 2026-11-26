//go:build linux

package main

import (
	"context"
	"net"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"pathpulse/internal/bpf"
)

// TestAllStatNamesMatchBPF keeps the bench's list of kernel stats in step with
// the agent's.
func TestAllStatNamesMatchBPF(t *testing.T) {
	if got := bpf.StatNames(); !slices.Equal(got, allStatNames) {
		t.Errorf("bpf.StatNames() = %v\nbench allStatNames = %v", got, allStatNames)
	}
	// The terms H and R read are real stats.
	for _, n := range []string{statStartedEmitted, statStartedReserveFail, statRingReserveFailed, statInsertOK, statInsertFail,
		statInsertFailE2big, statOutcomeEmitted, statOutcomeDropped, statStaleOutcomeLost, statMetadataDeleteOK} {
		if !slices.Contains(bpf.StatNames(), n) {
			t.Errorf("stat %q is not a kernel stat", n)
		}
	}
}

func TestCensusFromBPF(t *testing.T) {
	in := bpf.CensusResult{
		Status: bpf.CensusOK, Attempts: 2, Counters: map[string]uint64{"outcome_emitted": 3},
		Total: 9, Unclaimed: 4, ByFlag: map[string]uint64{"fexit_ready": 1},
		Old:      []bpf.CensusEntry{{Cookie: 5, Flags: 8, AgeNS: 2e9}},
		OldTotal: 7, OldTruncated: true, Stuck: []bpf.CensusEntry{{Cookie: 6}}, StatSumsError: "x",
	}
	got := censusFromBPF(in)
	want := censusRecord{
		Status: "ok", Attempts: 2, Counters: map[string]uint64{"outcome_emitted": 3},
		Total: 9, Unclaimed: 4, ByFlag: map[string]uint64{"fexit_ready": 1},
		Old: []censusEntry{{Cookie: 5, Flags: 8, AgeNS: 2e9}}, OldTotal: 7, OldTruncated: true,
		Stuck: []censusEntry{{Cookie: 6}}, StatSumsError: "x",
	}
	if got.Status != want.Status || got.Total != want.Total || got.Unclaimed != want.Unclaimed || got.OldTotal != want.OldTotal ||
		!got.OldTruncated || got.StatSumsError != "x" || !slices.Equal(got.Old, want.Old) || !slices.Equal(got.Stuck, want.Stuck) ||
		got.Counters["outcome_emitted"] != 3 || got.ByFlag["fexit_ready"] != 1 || got.Attempts != 2 {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	if bpf.CensusOK != censusStatusOK || bpf.CensusUnstable != censusStatusUnstable {
		t.Error("census status strings differ from the agent's")
	}
}

// socketCookie reads SO_COOKIE of a connected TCP socket.
func socketCookie(t *testing.T, c *net.TCPConn) uint64 {
	t.Helper()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var cookie uint64
	var serr error
	if err := raw.Control(func(fd uintptr) { cookie, serr = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE) }); err != nil || serr != nil {
		t.Skipf("SO_COOKIE unavailable: %v %v", err, serr)
	}
	return cookie
}

// TestDumpFullTCPCookiesAgainstKernel checks the real netlink dump (it needs
// no privilege): a live connection's SO_COOKIE is in the dump, the listener's
// is too, and after the connection closes its cookie is gone from the dump of
// FULL sockets even though the socket now sits in TIME_WAIT.
func TestDumpFullTCPCookiesAgainstKernel(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback: %v", err)
	}
	defer func() { _ = ln.Close() }()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server := <-accepted
	defer func() { _ = server.Close() }()
	client := conn.(*net.TCPConn)
	cookie := socketCookie(t, client)
	if cookie == 0 {
		t.Fatal("zero cookie")
	}

	ctx := context.Background()
	live, err := dumpFullTCPCookies(ctx)
	if err != nil {
		t.Skipf("inet_diag dump unavailable here: %v", err)
	}
	if _, ok := live[cookie]; !ok {
		t.Errorf("live socket cookie %d not in a dump of %d sockets: idiag_cookie != SO_COOKIE", cookie, len(live))
	}
	if _, ok := live[socketCookieOfListener(t, ln)]; !ok {
		t.Error("listener cookie not in the dump")
	}

	// Close both ends: the active closer ends in TIME_WAIT, which a full-socket
	// dump omits. Give the loopback FIN exchange a moment to finish.
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	_ = server.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		after, err := dumpFullTCPCookies(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := after[cookie]; !ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("closed socket cookie %d is still in the full-socket dump (TIME_WAIT rows must be skipped)", cookie)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func socketCookieOfListener(t *testing.T, ln net.Listener) uint64 {
	t.Helper()
	raw, err := ln.(*net.TCPListener).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var cookie uint64
	if err := raw.Control(func(fd uintptr) { cookie, _ = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE) }); err != nil {
		t.Fatal(err)
	}
	return cookie
}
