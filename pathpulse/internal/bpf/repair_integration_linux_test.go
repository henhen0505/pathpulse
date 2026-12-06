//go:build integration && linux

package bpf

import (
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A connect on a socket in TCP_REPAIR mode sends no SYN: the socket goes
// SYN_SENT and ESTABLISHED inside tcp_v4_connect. The agent leaves it
// untracked, but still clears whatever entry sits at the socket's key.

// tcpEstablished is TCP_ESTABLISHED in tcp_info.
const tcpEstablished = 1

// setRepair puts fd in TCP_REPAIR mode (CAP_NET_ADMIN, not listening).
func setRepair(t *testing.T, fd int) {
	t.Helper()
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR, unix.TCP_REPAIR_ON); err != nil {
		t.Fatalf("TCP_REPAIR: %v", err)
	}
}

// settledStats waits for connect_repair_skipped to move, gives the closing
// hooks a moment, and returns the stat deltas since pre.
func settledStats(t *testing.T, s *Source, pre map[string]uint64) map[string]int64 {
	t.Helper()
	waitDelta(t, s, pre, "connect_repair_skipped", 1)
	time.Sleep(150 * time.Millisecond)
	return statDelta(pre, readStats(t, s))
}

// onlyDeltas fails unless every stat moved by exactly want (absent means 0).
func onlyDeltas(t *testing.T, d map[string]int64, want map[string]int64) {
	t.Helper()
	for name, got := range d {
		if got != want[name] {
			t.Errorf("%s delta = %d, want %d", name, got, want[name])
		}
	}
	for name := range want {
		if _, ok := d[name]; !ok {
			t.Errorf("stat %q is not reported", name)
		}
	}
}

// repairAttempts bounds the retries when other host traffic lands in a
// bracket.
const repairAttempts = 10

// quietHost reports whether a bracket's stat deltas and foreign events show
// only the test's own activity. The counters are host-wide, so a background
// connect (fentry_entered moves), the close of a connection opened before the
// bracket (another delete), an event from another command or a retransmit
// would all disturb an exact assertion; such an attempt is repeated. deletes
// is the metadata_delete_ok the test itself causes.
func quietHost(d map[string]int64, foreign int, deletes int64) bool {
	return d["fentry_entered"] == 0 && d["metadata_delete_ok"] == deletes && foreign == 0 &&
		d["metadata_miss_retransmit"] == 0 && d["retransmit_emitted"] == 0
}

// splitEvents separates the events the repair connect itself would have
// produced (its thread or command) from the rest of the host's.
func splitEvents(events []Event, tid uint32, comm string) (own []Event, foreign int) {
	for _, e := range events {
		switch {
		case e.TID == tid || e.Command == comm:
			own = append(own, e)
		case isDeadIdentity(e):
			own = append(own, e)
		default:
			foreign++
		}
	}
	return own, foreign
}

// A repair connect and close on a clean key moves connect_repair_skipped and
// nothing else: no entry, no events, no miss counters.
func TestIntegrationRepairConnectIsUntracked(t *testing.T) {
	const comm = "pprepair"
	s := openSourceWith(t, openOptions{})
	srv := newHoldServer(t)

	for attempt := 0; attempt < repairAttempts; attempt++ {
		base := acceptedCensus(t, s)
		drainAll(t, s)
		pre := readStats(t, s)

		fd := tcp4Socket(t)
		open := true
		t.Cleanup(func() {
			if open {
				_ = unix.Close(fd)
			}
		})
		setRepair(t, fd)
		var tid uint32
		if err := onThread(comm, func() error {
			tid = uint32(unix.Gettid())
			return unix.Connect(fd, srv.sa)
		}); err != nil {
			t.Fatalf("repair connect: %v", err)
		}
		cookie, err := socketCookie(fd)
		if err != nil {
			t.Fatalf("SO_COOKIE: %v", err)
		}
		state, stateErr := tcpState(fd)
		var cookieKeys []uint64
		for k, v := range mapEntries(t, s) {
			if v.Cookie == cookie {
				cookieKeys = append(cookieKeys, k)
			}
		}
		if err := unix.Close(fd); err != nil {
			t.Fatalf("close: %v", err)
		}
		open = false

		d := settledStats(t, s, pre)
		own, foreign := splitEvents(readEvents(t, s), tid, comm)
		after := acceptedCensus(t, s)
		if !quietHost(d, foreign, 0) {
			t.Logf("attempt %d: %d connects, %d deletes, %d foreign events (other host traffic); retrying",
				attempt, d["fentry_entered"], d["metadata_delete_ok"], foreign)
			continue
		}

		if stateErr != nil || state != tcpEstablished {
			t.Fatalf("socket state %d (err %v), want ESTABLISHED without a SYN", state, stateErr)
		}
		for _, k := range cookieKeys {
			t.Errorf("entry at %#x carries the repair socket's cookie", k)
		}
		onlyDeltas(t, d, map[string]int64{"connect_repair_skipped": 1})
		for _, e := range own {
			t.Errorf("event from the repair connect: %+v", e)
		}
		if got, want := conservationResidual(after), conservationResidual(base); got != want {
			t.Errorf("R = %d after the repair connect, was %d", got, want)
		}
		if after.Counters["fentry_entered"] != base.Counters["fentry_entered"] {
			t.Errorf("fentry_entered moved: %d to %d", base.Counters["fentry_entered"], after.Counters["fentry_entered"])
		}
		return
	}
	t.Fatal("host TCP traffic never quiesced")
}

// A repair connect onto an entry left at its key evicts it, and counts the
// eviction as same-socket only when the entry carries the socket's cookie.
func TestIntegrationRepairConnectEvictsEntry(t *testing.T) {
	const comm = "pprepairev"
	cases := []struct {
		name       string
		ownCookie  bool
		wantSameSk int64
	}{
		{name: "same socket", ownCookie: true, wantSameSk: 1},
		{name: "foreign cookie"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := openSourceWith(t, openOptions{})
			srv := newHoldServer(t)

			for attempt := 0; attempt < repairAttempts; attempt++ {
				fd, key, cookie := closedSocketWithKey(t, s, srv)
				base := acceptedCensus(t, s)

				meta := deadMeta(1, flagFexitReady) // an unclaimed entry
				if tc.ownCookie {
					meta.Cookie = cookie
				}
				if err := s.objects.Connections.Update(key, meta, 0); err != nil {
					t.Fatalf("inject: %v", err)
				}
				setRepair(t, fd)
				pre := readStats(t, s)
				var tid uint32
				if err := onThread(comm, func() error {
					tid = uint32(unix.Gettid())
					return unix.Connect(fd, srv.sa)
				}); err != nil {
					t.Fatalf("repair connect: %v", err)
				}

				d := settledStats(t, s, pre)
				_, stillThere := mapEntries(t, s)[key]
				own, foreign := splitEvents(readEvents(t, s), tid, comm)
				after := acceptedCensus(t, s)
				// The eviction is the one delete this test causes.
				if !quietHost(d, foreign, 1) {
					t.Logf("attempt %d: %d connects, %d deletes, %d foreign events (other host traffic); retrying",
						attempt, d["fentry_entered"], d["metadata_delete_ok"], foreign)
					continue
				}

				onlyDeltas(t, d, map[string]int64{
					"connect_repair_skipped":     1,
					"stale_replaced":             1,
					"stale_replaced_same_socket": tc.wantSameSk,
					"stale_outcome_lost":         1,
					"metadata_delete_ok":         1,
				})
				if stillThere {
					t.Error("the evicted entry is still in the map")
				}
				for _, e := range own {
					t.Errorf("event from the repair connect: %+v", e)
				}

				// The injected entry was never counted by a fentry run, so its
				// eviction moves R by exactly -1; the sum identities hold.
				if got, want := conservationResidual(after), conservationResidual(base)-1; got != want {
					t.Errorf("R = %d, want %d", got, want)
				}
				if after.Counters["fentry_entered"] != base.Counters["fentry_entered"] {
					t.Errorf("fentry_entered moved: %d to %d", base.Counters["fentry_entered"], after.Counters["fentry_entered"])
				}
				return
			}
			t.Fatal("host TCP traffic never quiesced")
		})
	}
}
