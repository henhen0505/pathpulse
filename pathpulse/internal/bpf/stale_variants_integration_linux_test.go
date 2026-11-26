//go:build integration && linux

package bpf

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"pathpulse/internal/aggregate"
)

// Injected-stale variants. Each one copies real keys out of the map, puts an
// entry for a dead connection at those sk pointers, and lets real sockets land
// on them. The design says the stale entry is found, counted and discarded,
// and that nothing it carries ever reaches an event.

// noDeadEvents fails for every event that carries the injected identity.
func noDeadEvents(t *testing.T, events []Event) {
	t.Helper()
	n := 0
	for _, e := range events {
		if isDeadIdentity(e) {
			if n < 5 {
				t.Errorf("event carries the injected dead identity: %+v", e)
			}
			n++
		}
	}
	if n > 0 {
		t.Errorf("%d events carry the injected dead identity", n)
	}
}

// checkOwnOutcomes joins every outcome from comm to its connect_started by
// (tid, connect_start_ns) and checks the pair carries one identity.
func checkOwnOutcomes(t *testing.T, events []Event, comm string, wantTGID uint32, want int) {
	t.Helper()
	type startKey struct {
		tid   uint32
		start uint64
	}
	started := make(map[startKey]Event)
	var outcomes []Event
	for _, e := range events {
		if e.Command != comm {
			continue
		}
		switch e.Kind {
		case "connect_started":
			started[startKey{e.TID, e.ObservedAtNS}] = e
		case "connect_outcome":
			outcomes = append(outcomes, e)
		}
	}
	if len(started) != want || len(outcomes) != want {
		t.Errorf("%s: %d started and %d outcomes, want %d each", comm, len(started), len(outcomes), want)
	}
	bad := 0
	for _, o := range outcomes {
		st, ok := started[startKey{o.TID, o.ConnectStartNS}]
		switch {
		case !ok:
			bad++
			if bad <= 3 {
				t.Errorf("outcome %+v has no connect_started with its tid and start time", o)
			}
		case st.TGID != o.TGID || st.Destination != o.Destination || st.CgroupID != o.CgroupID:
			bad++
			if bad <= 3 {
				t.Errorf("outcome %+v does not match its connect_started %+v", o, st)
			}
		case wantTGID != 0 && o.TGID != wantTGID:
			bad++
			if bad <= 3 {
				t.Errorf("outcome tgid %d, the test process is %d", o.TGID, wantTGID)
			}
		}
	}
}

// (a) Unclaimed stale entries reused by outbound connects. Half the entries
// look like a refused connect whose CLOSE was skipped (FEXIT_READY only), half
// like a connect whose fexit was skipped too (no flags). The churn creates only
// outbound AF_INET sockets, so its reuse goes through fentry's EEXIST path.
//
// Other host traffic is tolerated rather than retried: every stale counter is
// checked against the set of injected keys that were reused, whoever reused
// them, and this test's own connections are picked out by command.
func TestIntegrationStaleUnclaimedEntryReusedByOutbound(t *testing.T) {
	const (
		harvest  = 200
		workers  = 4
		hold     = 250
		maxRound = 10
		comm     = "ppreuse"
	)
	wantTGID := groundTruthTGID(t)

	for attempt := 1; attempt <= 3; attempt++ {
		s := openSourceWith(t, openOptions{})
		// Anything that may open a TCP socket is set up before the injection:
		// a listener landing on an injected key would discard it at LISTEN.
		closed := closedAddr4(t)
		keys := harvestKeys(t, s, harvest)
		injected := injectAt(t, s, keys, func(i int) connectSockMetadata {
			if i%2 == 0 {
				return deadMeta(i, flagFexitReady)
			}
			return deadMeta(i, 0)
		})
		total := len(injected)
		drainAll(t, s)
		dropTouched(t, s, injected)
		pre := readStats(t, s)
		tap := startTap(s)

		dialed := 0
		for round := 0; round < maxRound && len(reusedKeys(t, s, injected)) < len(injected); round++ {
			if err := refusedDials(comm, closed, workers, 1, hold); err != nil {
				t.Fatal(err)
			}
			dialed += workers * hold
		}
		// Refused connects finish inside connect(), so every discard is done.
		reused := reusedKeys(t, s, injected)
		time.Sleep(100 * time.Millisecond)
		post := readStats(t, s)
		events := tap.finish(t)
		noDeadEvents(t, events)
		d := statDelta(pre, post)

		n := int64(len(reused))
		var noFexit int64
		for _, k := range reused {
			if injected[k].StateWord&flagFexitReady == 0 {
				noFexit++
			}
		}
		t.Logf("injected %d, reused %d (%d without FEXIT_READY) after %d dials; %d other connects on the host",
			total, n, noFexit, dialed, d["fentry_entered"]-int64(dialed))
		if d["stale_replaced"] == 0 {
			t.Logf("attempt %d: no injected key was reused by an outbound connect; retrying", attempt)
			_ = s.Close()
			continue
		}
		if d["stale_replaced"]+mismatchTotal(d) != n || d["stale_replaced_same_socket"] != 0 {
			t.Errorf("stale_replaced %d + mismatches %d (same socket %d), want %d reused keys and 0",
				d["stale_replaced"], mismatchTotal(d), d["stale_replaced_same_socket"], n)
		}
		if d["stale_outcome_lost"] != n {
			t.Errorf("stale_outcome_lost %d, want %d: every injected entry was unclaimed", d["stale_outcome_lost"], n)
		}
		if d["fexit_skip_evidence"] != noFexit {
			t.Errorf("fexit_skip_evidence %d, want %d (reused entries without FEXIT_READY)", d["fexit_skip_evidence"], noFexit)
		}
		if d["fentry_entered"] < int64(dialed) || d["metadata_insert_ok"] != d["fentry_entered"] ||
			d["metadata_insert_fail"] != 0 || d["fexit_stale_same_socket"] != 0 {
			t.Errorf("fentry_entered %d insert_ok %d insert_fail %d fexit_stale_same_socket %d, want >= %d, equal, 0, 0",
				d["fentry_entered"], d["metadata_insert_ok"], d["metadata_insert_fail"], d["fexit_stale_same_socket"], dialed)
		}
		if d["ring_reserve_failed"] != 0 || d["outcome_dropped"] != 0 {
			t.Fatalf("ring overflowed (%d, %d): the event checks are incomplete", d["ring_reserve_failed"], d["outcome_dropped"])
		}
		checkOwnOutcomes(t, events, comm, wantTGID, dialed)
		for _, e := range events {
			if e.Command == comm && e.Kind == "connect_outcome" && (e.Outcome != "close_error" || e.PositiveErrno != uint32(unix.ECONNREFUSED)) {
				t.Errorf("refused dial reported as %s errno %d", e.Outcome, e.PositiveErrno)
				break
			}
		}

		// Each injected entry is either still in U or counted lost, and no
		// fentry run ever saw it: R is exactly minus the injected count.
		res := acceptedCensus(t, s)
		if r := conservationResidual(res); r != -int64(total) {
			t.Errorf("R = %d, want -%d (U=%d)", r, total, res.Unclaimed)
		}
		if res.Unclaimed < uint64(len(injected))-uint64(n) {
			t.Errorf("U = %d, but %d injected entries were never reused", res.Unclaimed, int64(len(injected))-n)
		}
		return
	}
	t.Fatal("no attempt reused an injected key through fentry")
}

// (b) The same socket, C1: an earlier connect on this socket left an entry
// with CLOSE_READY and no FEXIT_READY (its fexit was skipped, then the connect
// failed), and this connect's fentry does not run. fexit finds an entry with
// this socket's own cookie. Each of the first three cases changes one input
// so exactly one of fexit's same-socket checks decides it.
//
// The two residuals of ADR 0008 ("Residuals and limits") are pinned as they
// stand, so any change in behaviour is noticed: the fexit residual (case 3),
// and the inherited FEXIT_READY residual (case 4), where fexit is skipped too
// and the state hook completes the leftover entry.
func TestIntegrationSameSocketStaleEntryFentryDetached(t *testing.T) {
	const (
		caught         = ""
		fexitResidual  = "fexit"
		inheritedReady = "state"
	)
	cases := []struct {
		name        string
		state       uint64 // the leftover entry's flags
		otherThread bool
		failConnect bool // connect fails inside tcp_v4_connect (ret < 0)
		detachFexit bool
		residual    string
	}{
		{name: "another thread", state: flagCloseReady, otherThread: true, failConnect: true},
		{name: "same thread ret=0", state: flagCloseReady},
		{name: "same thread ret<0 residual", state: flagCloseReady, failConnect: true, residual: fexitResidual},
		{name: "inherited FEXIT_READY residual", state: flagFexitReady, detachFexit: true, residual: inheritedReady},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := openSourceWith(t, openOptions{})
			srv := newHoldServer(t)
			closed := closedAddr4(t)
			const comm = "ppsame"
			const staleComm = "ppstale"
			const marker = deadStartBase + 7

			type step struct {
				fd     int
				cookie uint64
			}
			ready := make(chan step)
			proceed := make(chan struct{})
			var once sync.Once
			release := func() { once.Do(func() { close(proceed) }) }
			t.Cleanup(release) // a failed check must not strand the dialing thread
			result := make(chan error, 1)
			go func() {
				result <- onThread(comm, func() error {
					fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
					if err != nil {
						return err
					}
					defer unix.Close(fd)
					if err := unix.Connect(fd, srv.sa); err != nil {
						return fmt.Errorf("first connect: %w", err)
					}
					cookie, err := socketCookie(fd)
					if err != nil {
						return err
					}
					ready <- step{fd, cookie}
					<-proceed
					if tc.failConnect {
						if err := connectWrongFamily(fd, loopback4, uint16(closed.Port)); !errors.Is(err, unix.EAFNOSUPPORT) {
							return fmt.Errorf("wrong-family connect: %v, want EAFNOSUPPORT", err)
						}
						return nil
					}
					if err := unix.Connect(fd, closed); !errors.Is(err, unix.ECONNREFUSED) {
						return fmt.Errorf("second connect: %v, want ECONNREFUSED", err)
					}
					return nil
				})
			}()
			var st step
			select {
			case st = <-ready:
			case err := <-result:
				t.Fatal(err)
			}

			// This thread's kernel tid, from the entry its first connect made
			// (the namespace-local tid can differ).
			keys := keysByCookie(t, s, map[uint64]bool{st.cookie: true})
			key, ok := keys[st.cookie]
			if !ok {
				t.Fatal("no entry for the first connect")
			}
			var first connectSockMetadata
			if err := s.objects.Connections.Lookup(key, &first); err != nil {
				t.Fatal(err)
			}
			if err := disconnect(st.fd); err != nil {
				t.Fatalf("connect(AF_UNSPEC): %v", err)
			}
			deadline := time.Now().Add(5 * time.Second)
			for {
				var cur connectSockMetadata
				if err := s.objects.Connections.Lookup(key, &cur); errors.Is(err, ebpf.ErrKeyNotExist) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("the disconnect did not discard the first entry")
				}
				time.Sleep(5 * time.Millisecond)
			}

			stale := connectSockMetadata{
				StateWord:       tc.state,
				ConnectStartNs:  marker,
				CgroupId:        deadCgroup,
				Cookie:          st.cookie,
				Tgid:            deadTGID,
				Tid:             first.Tid,
				Uid:             4242,
				FexitRet:        -int32(unix.ECONNREFUSED),
				DestinationAddr: be32(loopback4),
				DestinationPort: be16(uint16(closed.Port)),
			}
			if tc.otherThread {
				stale.Tid = first.Tid ^ 1<<30
			}
			copy(stale.Command[:], staleComm)
			if err := s.objects.Connections.Update(key, stale, ebpf.UpdateNoExist); err != nil {
				t.Fatalf("inject same-socket entry: %v", err)
			}
			detachProgram(t, s, s.objects.PathpulseConnectEntry)
			if tc.detachFexit {
				detachProgram(t, s, s.objects.PathpulseConnectExit)
			}
			drainAll(t, s)
			pre := readStats(t, s)
			release()
			if err := <-result; err != nil {
				t.Fatal(err)
			}
			time.Sleep(200 * time.Millisecond)
			d := statDelta(pre, readStats(t, s))
			var mine []Event
			dst := make([]Event, 0, 256)
			for {
				batch, err := s.ReadBatch(dst)
				if err != nil {
					t.Fatal(err)
				}
				if len(batch) == 0 {
					break
				}
				for _, e := range batch {
					if e.Command == staleComm || e.ConnectStartNS == marker || e.TGID == deadTGID {
						mine = append(mine, e)
					}
				}
			}

			var cur connectSockMetadata
			if err := s.objects.Connections.Lookup(key, &cur); !errors.Is(err, ebpf.ErrKeyNotExist) {
				t.Errorf("entry still present after the connect (%v): %+v", err, cur)
			}
			if d["stale_mismatch_fexit"] != 0 || d["stale_replaced"] != 0 {
				t.Errorf("stale_mismatch_fexit %d stale_replaced %d, want 0: same socket, fentry detached",
					d["stale_mismatch_fexit"], d["stale_replaced"])
			}
			if tc.residual == caught {
				if d["fexit_stale_same_socket"] != 1 || d["stale_outcome_lost"] != 1 || d["fexit_skip_evidence"] != 1 {
					t.Errorf("fexit_stale_same_socket %d stale_outcome_lost %d fexit_skip_evidence %d, want 1 each",
						d["fexit_stale_same_socket"], d["stale_outcome_lost"], d["fexit_skip_evidence"])
				}
				if len(mine) != 0 {
					t.Errorf("caught stale entry still produced events: %+v", mine)
				}
				return
			}

			// A residual as it stands: the leftover entry is accepted and one
			// outcome is emitted under the earlier connect's identity and start
			// time, then discarded as claimed. A change here is a change to a
			// documented residual.
			if d["fexit_stale_same_socket"] != 0 || d["stale_outcome_lost"] != 0 || d["fexit_skip_evidence"] != 0 {
				t.Errorf("residual moved fexit_stale_same_socket %d stale_outcome_lost %d fexit_skip_evidence %d, want 0 each",
					d["fexit_stale_same_socket"], d["stale_outcome_lost"], d["fexit_skip_evidence"])
			}
			if len(mine) != 1 {
				t.Fatalf("residual produced %d events, want exactly one outcome: %+v", len(mine), mine)
			}
			e := mine[0]
			wantDst := netip.AddrPortFrom(netip.AddrFrom4(loopback4), uint16(closed.Port))
			if e.Kind != "connect_outcome" || e.Command != staleComm || e.TGID != deadTGID || e.TID != first.Tid ||
				e.ConnectStartNS != marker || e.Destination != wantDst {
				t.Errorf("residual outcome identity changed: %+v", e)
			}
			switch tc.residual {
			case fexitResidual:
				// fexit emits it: setup_error from tcp_v4_connect's own errno.
				if e.Outcome != "setup_error" || e.PositiveErrno != uint32(unix.EAFNOSUPPORT) || e.OldState != 0 || e.NewState != 0 {
					t.Errorf("fexit residual changed: %+v", e)
				}
			case inheritedReady:
				// The refused connect's SYN_SENT to CLOSE completes the entry.
				if e.Outcome != "close_error" || e.PositiveErrno != uint32(unix.ECONNREFUSED) || e.OldState != 2 || e.NewState != 7 {
					t.Errorf("inherited FEXIT_READY residual changed: %+v", e)
				}
			}
			t.Logf("pinned %s residual: %s errno %d under %q tgid %#x start %d",
				tc.residual, e.Outcome, e.PositiveErrno, e.Command, e.TGID, e.ConnectStartNS)
		})
	}
}

// (c) Inbound reuse. The churn uses v4-mapped clients, so the only AF_INET
// sockets it creates are the listener's accepted children: the stale entries
// it finds are found by the state hook on an inbound socket. At least 50 such
// hits are required so a pass is not vacuous.
//
// Other host traffic is tolerated: the counters are checked against the set of
// injected keys that were reused, whoever reused them.
func TestIntegrationStaleEntryReusedByInboundSocket(t *testing.T) {
	const (
		harvest  = 1000
		wantHits = 50
		workers  = 4
		hold     = 250
		maxRound = 20
		comm     = "ppinbound"
	)
	s := openSourceWith(t, openOptions{})
	// The listener exists before the injection: a listener landing on an
	// injected key would discard it at LISTEN.
	srv := newHoldServer(t)
	keys := harvestKeys(t, s, harvest)
	injected := injectAt(t, s, keys, func(i int) connectSockMetadata { return deadMeta(i, flagFexitReady) })
	total := len(injected)
	drainAll(t, s)
	dropTouched(t, s, injected)
	pre := readStats(t, s)
	tap := startTap(s)

	dialed := 0
	for round := 0; round < maxRound && len(reusedKeys(t, s, injected)) < 2*wantHits; round++ {
		dialed += v4MappedHeld(t, comm, srv, workers, hold)
	}
	// Let the last children close, then wait until the count settles.
	waitStat(t, s, pre, "connect_v4mapped_skipped", int64(dialed), 10*time.Second)
	reused := settleReused(t, s, injected)
	post := readStats(t, s)
	events := tap.finish(t)
	d := statDelta(pre, post)
	noDeadEvents(t, events)

	inbound := d["stale_mismatch_state_change"]
	t.Logf("injected %d, reused %d after %d inbound connections: state_change %d, retransmit %d, fexit %d, replaced %d; %d other connects on the host",
		len(injected), len(reused), dialed, inbound, d["stale_mismatch_retransmit"], d["stale_mismatch_fexit"], d["stale_replaced"], d["fentry_entered"])
	if inbound < wantHits {
		t.Fatalf("%d stale_mismatch_state_change hits, want at least %d", inbound, wantHits)
	}
	if n := int64(len(reused)); mismatchTotal(d)+d["stale_replaced"] != n || d["stale_outcome_lost"] != n {
		t.Errorf("mismatches %d + replaced %d, stale_outcome_lost %d, want both %d reused keys",
			mismatchTotal(d), d["stale_replaced"], d["stale_outcome_lost"], n)
	}
	// An inbound socket that inherited the entry would have it inferred as
	// established and emit under the dead identity (checked above).
	if d["established_inferred"] != 0 {
		t.Errorf("established_inferred %d, want 0: an inbound socket inherited a stale entry", d["established_inferred"])
	}
	for _, e := range events {
		if e.Command == comm {
			t.Errorf("an untracked v4-mapped client produced an event: %+v", e)
			break
		}
	}
	res := acceptedCensus(t, s)
	if r := conservationResidual(res); r != -int64(total) {
		t.Errorf("R = %d, want -%d", r, total)
	}
}

// settleReused polls the reused-key count until it holds still for 300 ms.
func settleReused(t *testing.T, s *Source, injected map[uint64]connectSockMetadata) []uint64 {
	t.Helper()
	last := reusedKeys(t, s, injected)
	for stable := 0; stable < 3; {
		time.Sleep(100 * time.Millisecond)
		cur := reusedKeys(t, s, injected)
		if len(cur) == len(last) {
			stable++
		} else {
			stable = 0
		}
		last = cur
	}
	return last
}

// (d) A retransmit on an inbound socket at a stale pointer. Accepted children
// of v4-mapped clients land on injected keys; their establishment transitions
// are filtered out before any lookup, so the first hook to touch the entry is
// the retransmit hook. Each client drops everything it receives (a per-socket
// filter), so the children's data is never ACKed and they retransmit.
//
// The test plan asks for an iptables DROP. Neither iptables nor nft is installed on
// the WSL dev host, so the test would only ever skip there; a socket filter
// forces the same retransmits with no external tool and no host-wide rule.
func TestIntegrationRetransmitOnInboundSocketAtStalePointer(t *testing.T) {
	const (
		harvest = 300
		clients = 300
		comm    = "ppretx"
	)
	for attempt := 1; attempt <= 3; attempt++ {
		s := openSourceWith(t, openOptions{})
		// The listener exists before the injection (a listener on an injected
		// key would discard it at LISTEN).
		srv := newHoldServer(t)
		keys := harvestKeys(t, s, harvest)
		injected := injectAt(t, s, keys, func(i int) connectSockMetadata { return deadMeta(i, flagFexitReady) })
		drainAll(t, s)

		// Both ends are aborted when done: a child with unacknowledged data
		// and a peer that drops everything would otherwise keep retransmitting
		// into the next test's counters.
		conns := &heldSet{}
		t.Cleanup(func() { conns.close(true); srv.abortAll() })
		err := onThread(comm, func() error {
			for i := 0; i < clients; i++ {
				fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
				if err != nil {
					return err
				}
				conns.fds = append(conns.fds, fd)
				if err := unix.Connect(fd, v4MappedAddr(srv.port())); err != nil {
					return err
				}
				if err := dropAllIngress(fd); err != nil {
					return fmt.Errorf("attach drop filter: %w", err)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		srv.waitAccepted(t, clients)
		// The children's own transitions never look an entry up, so anything
		// touched by now was touched by another process's socket.
		dropTouched(t, s, injected)
		pre := readStats(t, s)
		tap := startTap(s)
		for _, c := range srv.accepted() {
			if _, err := c.Write([]byte("unacknowledged")); err != nil {
				t.Fatalf("server write: %v", err)
			}
		}
		// Every child retransmits; each one either misses or hits a stale entry.
		// The first RTO is at least 200 ms, so after a second every child has
		// retransmitted once, whatever other host traffic adds to the counts.
		time.Sleep(time.Second)
		deadline := time.Now().Add(15 * time.Second)
		for {
			d := statDelta(pre, readStats(t, s))
			if d["stale_mismatch_retransmit"]+d["metadata_miss_retransmit"] >= clients {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("only %d of %d children retransmitted", d["stale_mismatch_retransmit"]+d["metadata_miss_retransmit"], clients)
			}
			time.Sleep(50 * time.Millisecond)
		}
		// A child hits its stale entry only on its first retransmit; later ones
		// miss. Wait until the hit count holds still.
		reused := settleReused(t, s, injected)
		d := statDelta(pre, readStats(t, s))
		events := tap.finish(t)
		conns.close(true)
		srv.abortAll()
		noDeadEvents(t, events)

		hits := d["stale_mismatch_retransmit"]
		t.Logf("injected %d; %d of %d children sat on a stale pointer and retransmitted (state %d, replaced %d from other host traffic)",
			len(injected), hits, clients, d["stale_mismatch_state_change"], d["stale_replaced"])
		if hits == 0 {
			t.Logf("attempt %d: no child landed on an injected key; retrying", attempt)
			_ = s.Close()
			continue
		}
		// Whoever touched an injected key, each touch is one counted discard.
		if n := int64(len(reused)); mismatchTotal(d)+d["stale_replaced"] != n || d["stale_outcome_lost"] != n {
			t.Errorf("mismatches %d + replaced %d, stale_outcome_lost %d, want both %d reused keys",
				mismatchTotal(d), d["stale_replaced"], d["stale_outcome_lost"], n)
		}
		for _, e := range events {
			if e.Kind == "retransmit" && e.Destination.Port() == srv.port() {
				t.Errorf("retransmit event for an untracked inbound socket: %+v", e)
			}
		}
		return
	}
	t.Fatal("no attempt put a retransmitting child on an injected key")
}

// Item 12a: with every hook running, a socket that connects twice gets two
// correct outcomes and no stale counter moves. Two ways to reconnect:
// connect(AF_UNSPEC) after an established connect, and a retry after a
// refused connect.
func TestIntegrationSameSocketReconnectNoSkips(t *testing.T) {
	cases := []struct {
		name    string
		refused bool
	}{
		{name: "disconnect then reconnect"},
		{name: "refused then retry", refused: true},
	}
	zero := append(append([]string(nil), staleCounters...),
		"established_inferred", "listen_discard", "delete_contended", "metadata_delete_fail",
		"entry_recycled_during_read", "metadata_insert_fail", "metadata_miss_fexit")
	wantTGID := groundTruthTGID(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const comm = "ppreconn"
			s := openSourceWith(t, openOptions{})
			srvA, srvB := newHoldServer(t), newHoldServer(t)
			closed := closedAddr4(t)
			for attempt := 1; attempt <= 10; attempt++ {
				drainAll(t, s)
				pre := readStats(t, s)
				var ports [2]uint16
				err := onThread(comm, func() error {
					fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
					if err != nil {
						return err
					}
					defer unix.Close(fd)
					if tc.refused {
						if err := unix.Connect(fd, closed); !errors.Is(err, unix.ECONNREFUSED) {
							return fmt.Errorf("first connect: %v, want ECONNREFUSED", err)
						}
					} else {
						if err := unix.Connect(fd, srvA.sa); err != nil {
							return fmt.Errorf("first connect: %w", err)
						}
						if ports[0], err = localPort(fd); err != nil {
							return err
						}
						if err := disconnect(fd); err != nil {
							return fmt.Errorf("connect(AF_UNSPEC): %w", err)
						}
					}
					if err := unix.Connect(fd, srvB.sa); err != nil {
						return fmt.Errorf("reconnect: %w", err)
					}
					ports[1], err = localPort(fd)
					return err
				})
				if err != nil {
					t.Fatal(err)
				}
				// The first connection's entry was discarded at its CLOSE; the
				// second one's goes once both ends have closed.
				waitStat(t, s, pre, "metadata_delete_ok", 1, 5*time.Second)
				time.Sleep(100 * time.Millisecond)
				d := statDelta(pre, readStats(t, s))
				var mine, foreign []Event
				dst := make([]Event, 0, 256)
				for {
					batch, err := s.ReadBatch(dst)
					if err != nil {
						t.Fatal(err)
					}
					if len(batch) == 0 {
						break
					}
					for _, e := range batch {
						if e.Command == comm {
							mine = append(mine, e)
						} else {
							foreign = append(foreign, e)
						}
					}
				}
				if d["fentry_entered"] != 2 || len(foreign) != 0 {
					t.Logf("attempt %d: %d connects, %d foreign events (other host traffic); retrying", attempt, d["fentry_entered"], len(foreign))
					srvA.closeAll()
					srvB.closeAll()
					continue
				}

				for _, name := range zero {
					if d[name] != 0 {
						t.Errorf("%s moved by %d, want 0", name, d[name])
					}
				}
				if d["metadata_insert_ok"] != 2 || d["outcome_emitted"] != 2 {
					t.Errorf("insert_ok %d outcome_emitted %d, want 2 each", d["metadata_insert_ok"], d["outcome_emitted"])
				}
				checkOwnOutcomes(t, mine, comm, wantTGID, 2)
				var outcomes []Event
				for _, e := range mine {
					if e.Kind == "connect_outcome" {
						outcomes = append(outcomes, e)
					}
				}
				if len(outcomes) == 2 {
					first, second := outcomes[0], outcomes[1]
					if tc.refused {
						if first.Outcome != "close_error" || first.PositiveErrno != uint32(unix.ECONNREFUSED) || first.Destination.Port() != uint16(closed.Port) {
							t.Errorf("first outcome %+v, want close_error ECONNREFUSED to the closed port", first)
						}
					} else if first.Outcome != "established" || first.OldState != aggregate.TCPSynSent ||
						first.Destination.Port() != srvA.port() || first.Source.Port() != ports[0] {
						t.Errorf("first outcome %+v, want established from SYN_SENT to %d from port %d", first, srvA.port(), ports[0])
					}
					if second.Outcome != "established" || second.OldState != aggregate.TCPSynSent ||
						second.Destination.Port() != srvB.port() || second.Source.Port() != ports[1] {
						t.Errorf("second outcome %+v, want established from SYN_SENT to %d from port %d", second, srvB.port(), ports[1])
					}
				}
				srvA.closeAll()
				srvB.closeAll()
				time.Sleep(200 * time.Millisecond)
				res := acceptedCensus(t, s)
				if r := conservationResidual(res); r != 0 {
					t.Errorf("R = %d after two connects on one socket (U=%d)", r, res.Unclaimed)
				}
				return
			}
			t.Fatal("host TCP traffic never quiesced")
		})
	}
}

// Inference: ESTABLISHED_READY is cleared on a live entry through the map, as
// if the SYN_SENT to ESTABLISHED transition had been skipped. The next
// transition out of ESTABLISHED infers it. With the claim bits left, nothing
// more is emitted; with them cleared too (the outcome was never emitted), an
// established outcome follows with old_state ESTABLISHED, and the aggregator
// records no duration for it.
func TestIntegrationInferredEstablishment(t *testing.T) {
	s := openSourceWith(t, openOptions{})
	srv := newHoldServer(t)
	const comm = "ppinfer"
	var doubleEmits int64

	cases := []struct {
		name  string
		clear uint64
		emits bool
	}{
		{name: "claimed", clear: flagEstablishedReady},
		{name: "unclaimed", clear: flagEstablishedReady | flagOutcomeClaimed | flagOutcomeDone, emits: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for attempt := 1; attempt <= 10; attempt++ {
				drainAll(t, s)
				fdc := make(chan int, 1)
				closeIt := make(chan struct{})
				done := make(chan error, 1)
				go func() {
					done <- onThread(comm, func() error {
						fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
						if err != nil {
							return err
						}
						if err := unix.Connect(fd, srv.sa); err != nil {
							_ = unix.Close(fd)
							return err
						}
						fdc <- fd
						<-closeIt
						return unix.Close(fd)
					})
				}()
				var fd int
				select {
				case fd = <-fdc:
				case err := <-done:
					t.Fatal(err)
				}
				cookie, err := socketCookie(fd)
				if err != nil {
					t.Fatal(err)
				}
				port, err := localPort(fd)
				if err != nil {
					t.Fatal(err)
				}
				key, ok := keysByCookie(t, s, map[uint64]bool{cookie: true})[cookie]
				if !ok {
					t.Fatal("no entry for the connection")
				}
				var meta connectSockMetadata
				if err := s.objects.Connections.Lookup(key, &meta); err != nil {
					t.Fatal(err)
				}
				want := flagFexitReady | flagEstablishedReady | flagOutcomeClaimed | flagOutcomeDone
				if meta.StateWord != want {
					t.Fatalf("live entry flags %#x, want %#x", meta.StateWord, want)
				}
				meta.StateWord &^= tc.clear
				if err := s.objects.Connections.Update(key, meta, ebpf.UpdateExist); err != nil {
					t.Fatalf("clear flags: %v", err)
				}
				if tc.emits {
					// This connection will emit a second outcome for one
					// fentry run, retried attempt or not.
					doubleEmits++
				}
				pre := readStats(t, s)
				close(closeIt)
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				waitStat(t, s, pre, "established_inferred", 1, 5*time.Second)
				time.Sleep(100 * time.Millisecond)
				d := statDelta(pre, readStats(t, s))

				var control, inferred []Event
				var foreign int
				dst := make([]Event, 0, 256)
				for {
					batch, err := s.ReadBatch(dst)
					if err != nil {
						t.Fatal(err)
					}
					if len(batch) == 0 {
						break
					}
					for _, e := range batch {
						switch {
						case e.Command != comm:
							foreign++
						case e.Kind == "connect_outcome" && e.OldState == aggregate.TCPSynSent:
							control = append(control, e)
						case e.Kind == "connect_outcome":
							inferred = append(inferred, e)
						}
					}
				}
				if foreign != 0 || d["fentry_entered"] != 0 {
					t.Logf("attempt %d: %d foreign events, %d connects (other host traffic); retrying", attempt, foreign, d["fentry_entered"])
					srv.closeAll()
					continue
				}
				if d["established_inferred"] != 1 {
					t.Errorf("established_inferred moved by %d, want 1", d["established_inferred"])
				}
				if len(control) != 1 {
					t.Fatalf("%d SYN_SENT outcomes for the connection, want 1 (emitted at the handshake)", len(control))
				}
				if !tc.emits {
					if len(inferred) != 0 || d["outcome_emitted"] != 0 {
						t.Errorf("a claimed entry emitted again: %d events, outcome_emitted %d", len(inferred), d["outcome_emitted"])
					}
					srv.closeAll()
					return
				}
				if len(inferred) != 1 || d["outcome_emitted"] != 1 {
					t.Fatalf("%d inferred outcomes, outcome_emitted %d, want 1 each", len(inferred), d["outcome_emitted"])
				}
				e := inferred[0]
				if e.Outcome != "established" || e.OldState == aggregate.TCPSynSent || e.OldState != 1 || e.Source.Port() != port {
					t.Errorf("inferred outcome %+v, want established with old_state ESTABLISHED from port %d", e, port)
				}

				// The aggregator, fed as engine_linux.go feeds it, counts the
				// inferred outcome but records no duration; the handshake
				// outcome of the same connection does record one.
				for _, c := range []struct {
					ev       Event
					duration uint64
				}{{e, 0}, {control[0], 1}} {
					agg := aggregate.NewAggregator(time.Hour, nil, nil)
					agg.Observe(aggregateEvent(c.ev))
					var est, dur uint64
					for _, st := range agg.Current().Edges {
						est += st.Established
						dur += st.DurationCount
					}
					if est != 1 || dur != c.duration {
						t.Errorf("old_state %d: established %d, durations %d, want 1 and %d", c.ev.OldState, est, dur, c.duration)
					}
				}
				srv.closeAll()
				time.Sleep(200 * time.Millisecond)
				// Clearing OUTCOME_CLAIMED let one fentry run emit twice, once
				// per attempt; nothing else in this source moves R.
				if r := conservationResidual(acceptedCensus(t, s)); r != -doubleEmits {
					t.Errorf("R = %d, want -%d, one per connection that emitted twice", r, doubleEmits)
				}
				return
			}
			t.Fatal("host TCP traffic never quiesced")
		})
	}
}

// aggregateEvent converts an event the way engine_linux.go does before
// Observe.
func aggregateEvent(e Event) aggregate.Event {
	return aggregate.Event{
		Kind:            e.Kind,
		Outcome:         e.Outcome,
		TGID:            e.TGID,
		Command:         e.Command,
		DestinationAddr: e.Destination.Addr().String(),
		DestinationPort: e.Destination.Port(),
		AddressFamily:   aggregate.AddressFamilyIPv4,
		CgroupID:        e.CgroupID,
		ObservedAtNS:    e.ObservedAtNS,
		ConnectStartNS:  e.ConnectStartNS,
		RetransmitCount: e.RetransmitCount,
		OldState:        e.OldState,
	}
}
