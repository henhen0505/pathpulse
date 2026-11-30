//go:build integration && linux

package bpf

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func openSourceWith(t *testing.T, opts openOptions) *Source {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Fatal("integration tests must run as root")
	}
	s, err := open(opts)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func readStats(t *testing.T, s *Source) map[string]uint64 {
	t.Helper()
	stats, err := s.ReadStats()
	if err != nil {
		t.Fatalf("ReadStats: %v", err)
	}
	return stats
}

func statDelta(pre, post map[string]uint64) map[string]int64 {
	d := make(map[string]int64, len(post))
	for k, v := range post {
		d[k] = int64(v) - int64(pre[k])
	}
	return d
}

// waitDelta polls until the named stat has moved by at least want since pre.
func waitDelta(t *testing.T, s *Source, pre map[string]uint64, name string, want int64) map[string]uint64 {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		post := readStats(t, s)
		if got := int64(post[name]) - int64(pre[name]); got >= want {
			return post
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s moved by %d, want %d", name, int64(post[name])-int64(pre[name]), want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// outcomesFrom drains the ring and counts connect_outcome events whose
// command is cmd, and events of any kind from another command.
func outcomesFrom(t *testing.T, s *Source, cmd string) (outcomes, foreign int) {
	t.Helper()
	dst := make([]Event, 0, 512)
	for {
		batch, err := s.ReadBatch(dst)
		if err != nil {
			t.Fatalf("ReadBatch: %v", err)
		}
		if len(batch) == 0 {
			return outcomes, foreign
		}
		for _, e := range batch {
			switch {
			case e.Command != cmd:
				foreign++
			case e.Kind == "connect_outcome":
				outcomes++
			}
		}
	}
}

// churn makes n connections and returns the stat deltas once every one has
// been deleted (so every close has been processed) and the outcome count.
// The counters are host-wide, so other TCP activity on the host shows up in
// them: a connect (fentry_entered moves), the outcome of a connect that began
// before the bracket (an event from another command), the close of a
// connection opened before it (one more delete than this churn's n), or a
// retransmit on a socket this test does not own. Such an attempt is repeated.
func churn(t *testing.T, s *Source, cmd string, n int) (map[string]int64, int) {
	t.Helper()
	addr := listenAccept(t)
	for attempt := 0; attempt < 10; attempt++ {
		drainAll(t, s)
		pre := readStats(t, s)
		dialAs(t, cmd, addr, n)
		waitDelta(t, s, pre, "metadata_delete_ok", int64(n))
		// Let any straggler from a second program show up before sampling.
		time.Sleep(100 * time.Millisecond)
		d := statDelta(pre, readStats(t, s))
		outcomes, foreign := outcomesFrom(t, s, cmd)
		if d["fentry_entered"] == int64(n) && d["metadata_delete_ok"] == int64(n) && foreign == 0 &&
			d["metadata_miss_retransmit"] == 0 && d["retransmit_emitted"] == 0 {
			return d, outcomes
		}
		t.Logf("attempt %d: %d connects and %d deletes for %d dialed, %d foreign events, %d+%d retransmits (other host traffic); retrying",
			attempt, d["fentry_entered"], d["metadata_delete_ok"], n, foreign, d["metadata_miss_retransmit"], d["retransmit_emitted"])
	}
	t.Fatal("host TCP traffic never quiesced")
	return nil, 0
}

func TestIntegrationAllProgramsLoadedAndRetransmitVariant(t *testing.T) {
	s := openSource(t)

	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		t.Fatalf("uname: %v", err)
	}
	release := unix.ByteSliceToString(uts.Release[:])
	want, readable, err := expectedRetransmitVariant(release, readRetransmitFormat)
	if err != nil {
		t.Fatal(err)
	}
	if !readable {
		t.Log("tracepoint format file unreadable; relying on the release table")
	}
	if got := s.RetransmitVariant(); got != want {
		t.Fatalf("kernel %s: retransmit variant %q, want %q", release, got, want)
	}
	t.Logf("kernel %s: retransmit variant %s", release, s.RetransmitVariant())

	o := s.objects
	if o.PathpulseConnectEntry == nil || o.PathpulseConnectExit == nil ||
		o.PathpulseStateChange == nil || o.PathpulseStateChangeB == nil {
		t.Fatal("a fixed program was not loaded")
	}
	if (o.PathpulseRetransmit == nil) == (o.PathpulseRetransmitV7 == nil) {
		t.Fatal("exactly one retransmit program must be loaded")
	}
	if want == retransmitV6 && o.PathpulseRetransmit == nil {
		t.Fatal("6.x kernel loaded the 7.0 retransmit program")
	}

	// Every loaded program has a link, fentry last.
	if len(s.links) != 5 {
		t.Fatalf("attached %d links, want 5", len(s.links))
	}
	misses, err := s.ReadRecursionMisses()
	if err != nil {
		t.Fatalf("ReadRecursionMisses: %v", err)
	}
	for _, k := range []string{
		"recursion_misses_connect_entry", "recursion_misses_connect_exit",
		"recursion_misses_state_change", "recursion_misses_state_change_b",
		"recursion_misses_retransmit",
	} {
		if _, ok := misses[k]; !ok {
			t.Errorf("recursion misses missing %q", k)
		}
	}
	if err := CheckStatSums(readStats(t, s)); err != nil {
		t.Fatalf("stat sums at start: %v", err)
	}
}

// With both state-change programs attached and neither skipped, the second
// must add nothing: every counter delta and the outcome count equal the
// single-program run over the same churn.
func TestIntegrationDualStateChangeDoesNotDoubleCount(t *testing.T) {
	const n = 50

	single := openSourceWith(t, openOptions{onlyFirstStateChange: true})
	if len(single.links) != 4 {
		t.Fatalf("single-program source has %d links, want 4", len(single.links))
	}
	singleDelta, singleOutcomes := churn(t, single, "ppdual1", n)
	if err := single.Close(); err != nil {
		t.Fatalf("close single: %v", err)
	}

	dual := openSourceWith(t, openOptions{})
	dualDelta, dualOutcomes := churn(t, dual, "ppdual2", n)

	if singleOutcomes != n || dualOutcomes != n {
		t.Fatalf("outcome events: single=%d dual=%d, want %d each", singleOutcomes, dualOutcomes, n)
	}
	for _, name := range statNames {
		if singleDelta[name] != dualDelta[name] {
			t.Errorf("%s: single-program delta %d, dual-program delta %d", name, singleDelta[name], dualDelta[name])
		}
	}
	if dualDelta["outcome_emitted"] != n {
		t.Errorf("outcome_emitted delta = %d, want %d", dualDelta["outcome_emitted"], n)
	}
	for _, name := range []string{
		"established_inferred", "stale_replaced", "stale_outcome_lost", "delete_contended",
		"metadata_delete_fail", "entry_recycled_during_read",
	} {
		if dualDelta[name] != 0 {
			t.Errorf("%s delta = %d, want 0", name, dualDelta[name])
		}
	}
	if err := CheckStatSums(readStats(t, dual)); err != nil {
		t.Errorf("stat sums: %v", err)
	}
}

// A connect to a v4-mapped address goes through tcp_v4_connect on an AF_INET6
// socket. It is counted and not tracked.
func TestIntegrationV4MappedConnectIsCountedNotTracked(t *testing.T) {
	s := openSource(t)
	addr := listenAccept(t) // 127.0.0.1:port
	_, port, ok := strings.Cut(addr, ":")
	if !ok {
		t.Fatalf("listener address %q", addr)
	}
	portNum, _ := strconv.Atoi(port)
	drainAll(t, s)
	pre := readStats(t, s)

	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Skipf("no AF_INET6 sockets: %v", err)
	}
	defer unix.Close(fd)
	sa := &unix.SockaddrInet6{Port: portNum}
	copy(sa.Addr[:], []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1})
	if err := unix.Connect(fd, sa); err != nil {
		t.Fatalf("connect ::ffff:127.0.0.1:%d: %v", portNum, err)
	}
	// Close and let the close settle.
	unix.Close(fd)
	time.Sleep(200 * time.Millisecond)

	d := statDelta(pre, readStats(t, s))
	if d["connect_v4mapped_skipped"] != 1 {
		t.Errorf("connect_v4mapped_skipped delta = %d, want 1", d["connect_v4mapped_skipped"])
	}
	for _, name := range []string{"fentry_entered", "metadata_insert_ok", "metadata_insert_fail", "connect_started_emitted", "outcome_emitted"} {
		if d[name] != 0 {
			t.Errorf("%s delta = %d, want 0 (no entry for a v4-mapped connect)", name, d[name])
		}
	}
	// No entry carries this process's command name.
	raw, err := os.ReadFile("/proc/thread-self/comm")
	if err != nil {
		t.Fatalf("read comm: %v", err)
	}
	comm := strings.TrimSpace(string(raw))
	var key uint64
	var val [80]byte
	it := s.objects.Connections.Iterate()
	for it.Next(&key, &val) {
		if got := unix.ByteSliceToString(val[64:80]); got == comm {
			t.Errorf("connections map holds an entry for %q after a v4-mapped connect", comm)
		}
	}
}

// The fault knob drops every Nth outcome and moves no counter: against a run
// without the knob over the same churn, only the outcome events (and
// outcome_emitted, which counts submitted ones) differ.
func TestIntegrationFaultKnobDropsOutcomesUncounted(t *testing.T) {
	const n = 100
	const every = 10

	base := openSourceWith(t, openOptions{})
	baseDelta, baseOutcomes := churn(t, base, "ppknob0", n)
	if err := base.Close(); err != nil {
		t.Fatalf("close base: %v", err)
	}

	knob := openSourceWith(t, openOptions{faultDropOutcomeEveryN: every})
	knobDelta, knobOutcomes := churn(t, knob, "ppknob1", n)

	if baseOutcomes != n {
		t.Fatalf("baseline outcomes = %d, want %d", baseOutcomes, n)
	}
	if want := n - n/every; knobOutcomes != want {
		t.Fatalf("knob outcomes = %d, want %d", knobOutcomes, want)
	}
	for _, name := range statNames {
		b, k := baseDelta[name], knobDelta[name]
		if name == "outcome_emitted" {
			if b-k != int64(n/every) {
				t.Errorf("outcome_emitted: base %d, knob %d, want a difference of %d", b, k, n/every)
			}
			continue
		}
		if b != k {
			t.Errorf("%s moved under the knob: base %d, knob %d", name, b, k)
		}
	}
	// The residual the knob creates is visible only as started - outcomes.
	if got := knobDelta["connect_started_emitted"] - knobDelta["outcome_emitted"] - knobDelta["outcome_dropped"]; got != int64(n/every) {
		t.Errorf("residual = %d, want %d", got, n/every)
	}
	t.Logf("knob every=%d: %d of %d outcomes dropped, counters otherwise equal", every, n-knobOutcomes, n)
}
