//go:build integration && linux

package bpf

import (
	"errors"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// closedSocketWithKey connects a socket, copies its map key out, disconnects it
// (CLOSE, which discards the entry) and drains the ring. The socket can listen
// next, and the returned key is its sk pointer.
func closedSocketWithKey(t *testing.T, s *Source, srv *holdServer) (fd int, key, cookie uint64) {
	t.Helper()
	fd, key, cookie = connectedSocketWithKey(t, s, srv)
	if err := disconnect(fd); err != nil {
		t.Fatalf("connect(AF_UNSPEC): %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		var cur connectSockMetadata
		if err := s.objects.Connections.Lookup(key, &cur); errors.Is(err, ebpf.ErrKeyNotExist) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the disconnect did not discard the entry")
		}
		time.Sleep(5 * time.Millisecond)
	}
	drainAll(t, s)
	return fd, key, cookie
}

// connectedSocketWithKey connects a socket to srv and returns it with the map
// key and cookie of its entry. The socket is closed when the test ends.
func connectedSocketWithKey(t *testing.T, s *Source, srv *holdServer) (fd int, key, cookie uint64) {
	t.Helper()
	fd = tcp4Socket(t)
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err := unix.Connect(fd, srv.sa); err != nil {
		t.Fatalf("connect: %v", err)
	}
	cookie, err := socketCookie(fd)
	if err != nil {
		t.Fatalf("SO_COOKIE: %v", err)
	}
	key, ok := keysByCookie(t, s, map[uint64]bool{cookie: true})[cookie]
	if !ok {
		t.Fatal("no entry for the connected socket")
	}
	return fd, key, cookie
}

// readEvents returns every event currently in the ring.
func readEvents(t *testing.T, s *Source) []Event {
	t.Helper()
	var all []Event
	dst := make([]Event, 0, 256)
	for {
		batch, err := s.ReadBatch(dst)
		if err != nil {
			t.Fatalf("ReadBatch: %v", err)
		}
		if len(batch) == 0 {
			return all
		}
		all = append(all, batch...)
	}
}

// listen() on a socket whose entry outlived its connect (CLOSE to LISTEN)
// discards the entry whatever its cookie. An entry whose outcome was already
// claimed is not a lost outcome; an unclaimed foreign one is.
func TestIntegrationListenDiscardsEntryAtSocketKey(t *testing.T) {
	cases := []struct {
		name        string
		ownCookie   bool
		state       uint64
		outcomeLost int64
	}{
		{name: "own cookie, outcome claimed", ownCookie: true, state: flagFexitReady | flagEstablishedReady | flagOutcomeClaimed},
		{name: "foreign cookie, unclaimed", state: 0, outcomeLost: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := openSourceWith(t, openOptions{})
			fd, key, cookie := closedSocketWithKey(t, s, newHoldServer(t))

			meta := deadMeta(1, tc.state)
			if tc.ownCookie {
				meta.Cookie = cookie
			}
			if err := s.objects.Connections.Update(key, meta, ebpf.UpdateNoExist); err != nil {
				t.Fatalf("inject: %v", err)
			}
			pre := readStats(t, s)
			if err := unix.Listen(fd, 1); err != nil {
				t.Fatalf("listen: %v", err)
			}
			waitDelta(t, s, pre, "listen_discard", 1)
			time.Sleep(100 * time.Millisecond) // let a second program show up
			d := statDelta(pre, readStats(t, s))

			if d["listen_discard"] != 1 {
				t.Errorf("listen_discard delta = %d, want 1", d["listen_discard"])
			}
			if d["stale_outcome_lost"] != tc.outcomeLost {
				t.Errorf("stale_outcome_lost delta = %d, want %d", d["stale_outcome_lost"], tc.outcomeLost)
			}
			if d["stale_mismatch_state_change"] != 0 {
				t.Errorf("stale_mismatch_state_change delta = %d, want 0", d["stale_mismatch_state_change"])
			}
			var cur connectSockMetadata
			if err := s.objects.Connections.Lookup(key, &cur); !errors.Is(err, ebpf.ErrKeyNotExist) {
				t.Errorf("entry still in the map after listen: err=%v", err)
			}
			noDeadEvents(t, readEvents(t, s))
		})
	}
}

// An entry whose delete claim is already held (a failed delete left it) is
// still found by later hooks, but they must not count it again: the mismatch
// and listen_discard counters move only for the call that wins the claim.
func TestIntegrationStuckDeleteClaimIsNotCountedAgain(t *testing.T) {
	const stuck = flagFexitReady | flagEstablishedReady | flagOutcomeClaimed | flagDeleteClaimed

	t.Run("listen", func(t *testing.T) {
		s := openSourceWith(t, openOptions{})
		fd, key, cookie := closedSocketWithKey(t, s, newHoldServer(t))
		meta := deadMeta(1, stuck)
		meta.Cookie = cookie
		if err := s.objects.Connections.Update(key, meta, ebpf.UpdateNoExist); err != nil {
			t.Fatalf("inject: %v", err)
		}
		pre := readStats(t, s)
		if err := unix.Listen(fd, 1); err != nil {
			t.Fatalf("listen: %v", err)
		}
		waitDelta(t, s, pre, "delete_contended", 1)
		time.Sleep(100 * time.Millisecond)
		d := statDelta(pre, readStats(t, s))
		if d["listen_discard"] != 0 {
			t.Errorf("listen_discard delta = %d, want 0", d["listen_discard"])
		}
		if d["metadata_delete_ok"] != 0 {
			t.Errorf("metadata_delete_ok delta = %d, want 0", d["metadata_delete_ok"])
		}
		var cur connectSockMetadata
		if err := s.objects.Connections.Lookup(key, &cur); err != nil || cur.StateWord&flagDeleteClaimed == 0 {
			t.Errorf("stuck entry changed: err=%v state=%#x", err, cur.StateWord)
		}
	})

	// A connect onto an entry whose claim is stuck evicts nothing: no
	// replacement is counted, the contended claim is, and the insert fails.
	// The socket owns the entry, so its fexit finds the same-socket stale
	// check true and must not count it either. A repair connect does the same
	// through its own eviction. Later hooks of the same connect find the entry
	// too, so delete_contended rises by at least one.
	for _, tc := range []struct {
		name   string
		repair bool
	}{{name: "connect"}, {name: "repair connect", repair: true}} {
		t.Run(tc.name+" onto a stuck entry", func(t *testing.T) {
			s := openSourceWith(t, openOptions{})
			srv := newHoldServer(t)
			fd, key, cookie := closedSocketWithKey(t, s, srv)
			meta := deadMeta(1, stuck)
			meta.Cookie = cookie
			if err := s.objects.Connections.Update(key, meta, ebpf.UpdateNoExist); err != nil {
				t.Fatalf("inject: %v", err)
			}
			if tc.repair {
				setRepair(t, fd)
			}
			pre := readStats(t, s)
			if err := unix.Connect(fd, srv.sa); err != nil {
				t.Fatalf("connect: %v", err)
			}
			waitDelta(t, s, pre, "delete_contended", 1)
			time.Sleep(100 * time.Millisecond)
			d := statDelta(pre, readStats(t, s))
			for _, name := range []string{"stale_replaced", "stale_replaced_same_socket", "fexit_stale_same_socket", "metadata_delete_ok"} {
				if d[name] != 0 {
					t.Errorf("%s delta = %d, want 0", name, d[name])
				}
			}
			if tc.repair {
				if d["connect_repair_skipped"] != 1 || d["insert_fail_other"] != 0 {
					t.Errorf("connect_repair_skipped %d insert_fail_other %d, want 1 and 0",
						d["connect_repair_skipped"], d["insert_fail_other"])
				}
			} else if d["insert_fail_other"] != 1 {
				t.Errorf("insert_fail_other delta = %d, want 1", d["insert_fail_other"])
			}
			var cur connectSockMetadata
			if err := s.objects.Connections.Lookup(key, &cur); err != nil || cur.StateWord&flagDeleteClaimed == 0 {
				t.Errorf("stuck entry changed: err=%v state=%#x", err, cur.StateWord)
			}
			if err := CheckStatSums(readStats(t, s)); err != nil {
				t.Errorf("stat sums: %v", err)
			}
		})
	}

	t.Run("state change mismatch", func(t *testing.T) {
		s := openSourceWith(t, openOptions{})
		fd, key, _ := connectedSocketWithKey(t, s, newHoldServer(t))
		meta := deadMeta(1, stuck) // foreign cookie
		if err := s.objects.Connections.Update(key, meta, ebpf.UpdateAny); err != nil {
			t.Fatalf("inject: %v", err)
		}
		drainAll(t, s)
		pre := readStats(t, s)
		if err := unix.Shutdown(fd, unix.SHUT_WR); err != nil {
			t.Fatalf("shutdown: %v", err)
		}
		waitDelta(t, s, pre, "delete_contended", 1)
		time.Sleep(100 * time.Millisecond)
		d := statDelta(pre, readStats(t, s))
		if mismatchTotal(d) != 0 {
			t.Errorf("mismatch deltas = fexit %d, state_change %d, retransmit %d, want 0",
				d["stale_mismatch_fexit"], d["stale_mismatch_state_change"], d["stale_mismatch_retransmit"])
		}
		if d["metadata_delete_ok"] != 0 {
			t.Errorf("metadata_delete_ok delta = %d, want 0", d["metadata_delete_ok"])
		}
		noDeadEvents(t, readEvents(t, s))
	})
}
