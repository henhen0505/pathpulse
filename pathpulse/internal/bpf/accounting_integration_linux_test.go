//go:build integration && linux

package bpf

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// Accounting under load: a full map, generator ground truth, the shared stat
// sums, and the census with a connect held in SYN_SENT.

// connectionsMax is the connections map's max_entries (METADATA_MAX_ENTRIES).
const connectionsMax = 65536

// claimedState is an entry whose outcome was emitted: an established connect
// whose CLOSE was skipped. It is neither in U nor counted lost when discarded.
const claimedState = flagFexitReady | flagEstablishedReady | flagOutcomeClaimed | flagOutcomeDone

// fillMap inserts claimed entries with the dead identity at keys 1, 2, ... (no
// socket can have such an address) until the map is full, and returns the
// filler keys. The map is preallocated, so it is full at exactly max_entries.
func fillMap(t *testing.T, s *Source) []uint64 {
	t.Helper()
	var keys []uint64
	for k := uint64(1); ; k++ {
		err := s.objects.Connections.Update(k, deadMeta(int(k)+1<<16, claimedState), ebpf.UpdateNoExist)
		if errors.Is(err, unix.E2BIG) {
			return keys
		}
		if err != nil {
			t.Fatalf("fill key %d: %v", k, err)
		}
		keys = append(keys, k)
		if len(keys) > connectionsMax {
			t.Fatalf("inserted %d fillers without E2BIG", len(keys))
		}
	}
}

func unfillMap(t *testing.T, s *Source, keys []uint64) {
	t.Helper()
	for _, k := range keys {
		if err := s.objects.Connections.Delete(k); err != nil {
			t.Fatalf("remove filler %d: %v", k, err)
		}
	}
}

// heldSet is a set of client sockets that is closed exactly once: a second
// close could hit an fd number the process has since reused.
type heldSet struct {
	fds []int
}

// close closes every socket, with a RST if abort (see abortFD).
func (h *heldSet) close(abort bool) {
	for _, fd := range h.fds {
		if abort {
			abortFD(fd)
		} else {
			_ = unix.Close(fd)
		}
	}
	h.fds = nil
}

// heldIPv4 opens workers*hold AF_INET connections to srv, hold per thread in
// parallel, and leaves them open. They are aborted at cleanup unless the
// caller closed them first.
func heldIPv4(t *testing.T, comm string, srv *holdServer, workers, hold int) *heldSet {
	t.Helper()
	var wg sync.WaitGroup
	var mu sync.Mutex
	held := &heldSet{}
	t.Cleanup(func() { held.close(true) })
	errs := make([]error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[w] = onThread(comm, func() error {
				for i := 0; i < hold; i++ {
					fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
					if err != nil {
						return err
					}
					mu.Lock()
					held.fds = append(held.fds, fd)
					mu.Unlock()
					if err := unix.Connect(fd, srv.sa); err != nil {
						return fmt.Errorf("connect: %w", err)
					}
				}
				return nil
			})
		}()
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	return held
}

// Capacity: the map is full (filled from user space, so no loader option is
// needed), and some of the fillers sit at freed sk pointers as stale claimed
// entries. A connect that lands on one replaces it and is tracked; every other
// connect fails its insert with E2BIG. Connections are held open so the map
// stays full. The census residual is exactly 0 with the e2big bucket.
func TestIntegrationFullMapWithStaleReplacement(t *testing.T) {
	const (
		harvest = 300
		workers = 4
		hold    = 100
		comm    = "ppcap"
	)
	s := openSourceWith(t, openOptions{})
	srv := newHoldServer(t)
	keys := harvestKeys(t, s, harvest)
	injected := injectAt(t, s, keys, func(i int) connectSockMetadata { return deadMeta(i, claimedState) })
	fillers := fillMap(t, s)
	if got := len(mapEntries(t, s)); got != connectionsMax {
		t.Fatalf("map holds %d entries after filling, want %d", got, connectionsMax)
	}
	drainAll(t, s)
	dropTouched(t, s, injected)
	pre := readStats(t, s)
	tap := startTap(s)

	conns := heldIPv4(t, comm, srv, workers, hold)
	dialed := len(conns.fds)
	srv.waitAccepted(t, dialed)
	time.Sleep(100 * time.Millisecond)
	full := acceptedCensus(t, s)
	mid := readStats(t, s)
	d := statDelta(pre, mid)
	reused := reusedKeys(t, s, injected)

	t.Logf("full map (%d fillers, %d stale): %d connects, insert_ok %d, e2big %d, stale_replaced %d (keys reused %d); census total %d",
		len(fillers), len(injected), d["fentry_entered"], d["metadata_insert_ok"], d["insert_fail_e2big"], d["stale_replaced"], len(reused), full.Total)
	if d["insert_fail_e2big"] == 0 || d["stale_replaced"] == 0 {
		t.Fatalf("e2big %d stale_replaced %d: the test needs both to be nonzero", d["insert_fail_e2big"], d["stale_replaced"])
	}
	if d["metadata_insert_fail"] != d["insert_fail_e2big"] || d["insert_fail_lock"] != 0 || d["insert_fail_other"] != 0 {
		t.Errorf("insert_fail %d = e2big %d + lock %d + other %d, want only e2big",
			d["metadata_insert_fail"], d["insert_fail_e2big"], d["insert_fail_lock"], d["insert_fail_other"])
	}
	if d["fentry_entered"] != d["metadata_insert_ok"]+d["metadata_insert_fail"] {
		t.Errorf("H: fentry_entered %d != insert_ok %d + insert_fail %d", d["fentry_entered"], d["metadata_insert_ok"], d["metadata_insert_fail"])
	}
	// The map started full: each successful insert needs a delete first.
	if d["metadata_insert_ok"] > d["metadata_delete_ok"] {
		t.Errorf("insert_ok %d > delete_ok %d in a full map", d["metadata_insert_ok"], d["metadata_delete_ok"])
	}
	if d["stale_replaced"]+mismatchTotal(d) != int64(len(reused)) || d["stale_outcome_lost"] != 0 || d["fexit_skip_evidence"] != 0 {
		t.Errorf("replaced %d + mismatches %d, want %d reused keys; stale_outcome_lost %d fexit_skip_evidence %d, want 0 (claimed entries)",
			d["stale_replaced"], mismatchTotal(d), len(reused), d["stale_outcome_lost"], d["fexit_skip_evidence"])
	}
	if d["metadata_miss_fexit"] != d["insert_fail_e2big"] {
		t.Errorf("metadata_miss_fexit %d, want one per failed insert (%d)", d["metadata_miss_fexit"], d["insert_fail_e2big"])
	}
	if r := conservationResidual(full); r != 0 {
		t.Errorf("R = %d with the map full (U=%d, e2big %d)", r, full.Unclaimed, full.Counters["insert_fail_e2big"])
	}
	if full.Total > connectionsMax {
		t.Errorf("census total %d above max_entries", full.Total)
	}

	srv.closeAll()
	conns.close(false)
	waitStat(t, s, mid, "metadata_delete_ok", d["metadata_insert_ok"], 10*time.Second)
	time.Sleep(100 * time.Millisecond)
	events := tap.finish(t)
	noDeadEvents(t, events)

	// This test's connections: every one started; the tracked ones (those
	// that replaced a stale entry) have one established outcome.
	var started, outcomes int
	for _, e := range events {
		if e.Command != comm {
			continue
		}
		switch {
		case e.Kind == "connect_started":
			started++
		case e.Kind == "connect_outcome" && e.Outcome == "established":
			outcomes++
		case e.Kind == "connect_outcome":
			t.Errorf("unexpected outcome %+v", e)
		}
	}
	if started != dialed || outcomes == 0 || int64(outcomes) > d["metadata_insert_ok"] {
		t.Errorf("%d started (want %d), %d established outcomes (want 1..%d)", started, dialed, outcomes, d["metadata_insert_ok"])
	}
	if r := conservationResidual(acceptedCensus(t, s)); r != 0 {
		t.Errorf("R = %d after the held connections closed", r)
	}
	unfillMap(t, s, fillers)
}

// monoNS is raw CLOCK_MONOTONIC, the clock bpf_ktime_get_ns reads.
func monoNS() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(ts.Nano())
}

// gtDial is one generator dial as the generator saw it.
type gtDial struct {
	comm       string
	tid        uint32 // namespace-local; compared only with ground truth
	port       uint16
	start, end uint64
	outcomes   int
}

// Ground truth under multi-CPU churn. Generator threads dial loopback in
// parallel and record each dial's source port and its CLOCK_MONOTONIC window.
// Every connect_outcome event, whatever its command or destination, that
// shares a generator dial's source port and has its connect start inside that
// dial's window must carry the generator's identity. Every dial has exactly
// one outcome and every outcome exactly one connect_started. Then a census
// after the drain: R = 0 from its own counters, and U agrees with an
// independent walk of the map.
func TestIntegrationChurnGroundTruth(t *testing.T) {
	const (
		workers   = 8
		perWorker = 300
	)
	s := openSourceWith(t, openOptions{})
	srv := newHoldServer(t)
	wantTGID := groundTruthTGID(t)
	target := netip.AddrPortFrom(netip.AddrFrom4(loopback4), srv.port())

	drainAll(t, s)
	pre := readStats(t, s)
	tap := startTap(s)
	dials := make([][]*gtDial, workers)
	var wg sync.WaitGroup
	errs := make([]error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			comm := fmt.Sprintf("ppgt%d", w)
			errs[w] = onThread(comm, func() error {
				tid := uint32(unix.Gettid())
				for i := 0; i < perWorker; i++ {
					fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
					if err != nil {
						return err
					}
					start := monoNS()
					err = unix.Connect(fd, srv.sa)
					end := monoNS()
					if err != nil {
						_ = unix.Close(fd)
						return fmt.Errorf("dial %d: %w", i, err)
					}
					port, err := localPort(fd)
					_ = unix.Close(fd)
					if err != nil {
						return err
					}
					dials[w] = append(dials[w], &gtDial{comm: comm, tid: tid, port: port, start: start, end: end})
				}
				return nil
			})
		}()
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	total := workers * perWorker
	srv.closeAll()
	waitStat(t, s, pre, "outcome_emitted", int64(total), 10*time.Second)
	time.Sleep(200 * time.Millisecond)
	events := tap.finish(t)
	d := statDelta(pre, readStats(t, s))
	if d["ring_reserve_failed"] != 0 || d["outcome_dropped"] != 0 {
		t.Fatalf("ring overflowed (%d, %d): ground truth is incomplete", d["ring_reserve_failed"], d["outcome_dropped"])
	}

	byPort := make(map[uint16][]*gtDial)
	for _, ws := range dials {
		for _, g := range ws {
			byPort[g.port] = append(byPort[g.port], g)
		}
	}
	find := func(port uint16, startNS uint64) *gtDial {
		for _, g := range byPort[port] {
			if startNS >= g.start && startNS <= g.end {
				return g
			}
		}
		return nil
	}
	type startKey struct {
		tid   uint32
		start uint64
	}
	started := make(map[startKey]Event)
	joined := make(map[startKey]int)
	tgids := make(map[uint32]int)
	tidsByComm := make(map[string]map[uint32]bool)
	bad := 0
	fail := func(format string, args ...any) {
		bad++
		if bad <= 10 {
			t.Errorf(format, args...)
		}
	}
	for _, e := range events {
		gen := strings.HasPrefix(e.Command, "ppgt")
		if gen {
			tgids[e.TGID]++
			if tidsByComm[e.Command] == nil {
				tidsByComm[e.Command] = make(map[uint32]bool)
			}
			tidsByComm[e.Command][e.TID] = true
		}
		if gen && e.Kind == "connect_started" {
			started[startKey{e.TID, e.ObservedAtNS}] = e
			if e.Destination != target {
				fail("generator connect_started to %s, want %s: %+v", e.Destination, target, e)
			}
		}
	}
	matched := 0
	for _, e := range events {
		if e.Kind != "connect_outcome" {
			continue
		}
		var g *gtDial
		if e.Source.Addr() == netip.AddrFrom4(loopback4) {
			g = find(e.Source.Port(), e.ConnectStartNS)
		}
		gen := strings.HasPrefix(e.Command, "ppgt")
		switch {
		case g == nil && (gen || e.Destination == target):
			fail("outcome matches no generator dial: %+v", e)
			continue
		case g == nil:
			continue
		}
		matched++
		g.outcomes++
		if e.Command != g.comm || e.Destination != target || e.Outcome != "established" || e.OldState != 2 {
			fail("outcome on generator port %d is %+v, want %s established to %s from SYN_SENT", g.port, e, g.comm, target)
		}
		if wantTGID != 0 && (e.TGID != wantTGID || e.TID != g.tid) {
			fail("outcome tgid/tid %d/%d, generator %d/%d", e.TGID, e.TID, wantTGID, g.tid)
		}
		k := startKey{e.TID, e.ConnectStartNS}
		st, ok := started[k]
		switch {
		case !ok:
			fail("outcome %+v has no connect_started", e)
		case st.Command != e.Command || st.TGID != e.TGID || st.CgroupID != e.CgroupID:
			fail("outcome %+v and its connect_started %+v disagree", e, st)
		}
		joined[k]++
	}
	for _, ws := range dials {
		for _, g := range ws {
			if g.outcomes != 1 {
				fail("dial from port %d [%d, %d] has %d outcomes, want 1", g.port, g.start, g.end, g.outcomes)
			}
		}
	}
	for k, st := range started {
		if joined[k] != 1 {
			fail("connect_started %+v is joined by %d outcomes, want 1", st, joined[k])
		}
	}
	if len(started) != total || matched != total {
		t.Errorf("%d connect_started and %d matched outcomes for %d dials", len(started), matched, total)
	}
	if len(tgids) != 1 {
		t.Errorf("generator events carry %d tgids, want 1: %v", len(tgids), tgids)
	}
	for comm, tids := range tidsByComm {
		if len(tids) != 1 {
			t.Errorf("%s: events carry %d tids, one thread dialed", comm, len(tids))
		}
	}
	t.Logf("%d dials on %d threads: %d outcomes joined one-to-one; %d other events on the host", total, workers, matched, len(events)-2*total)

	// Census after the drain, then an independent walk of the map: the U the
	// census reports is the number of unclaimed entries in the map.
	for i := 0; ; i++ {
		res := acceptedCensus(t, s)
		if r := conservationResidual(res); r != 0 {
			t.Errorf("R = %d after the churn (U=%d)", r, res.Unclaimed)
		}
		var unclaimed, gen uint64
		for _, v := range mapEntries(t, s) {
			if v.StateWord&flagOutcomeClaimed == 0 {
				unclaimed++
			}
			if strings.HasPrefix(unix.ByteSliceToString(v.Command[:]), "ppgt") {
				gen++
			}
		}
		if gen != 0 {
			t.Errorf("%d generator entries left in the map after every connection closed", gen)
		}
		if unclaimed == res.Unclaimed {
			break
		}
		if i == 4 {
			t.Fatalf("census U %d, map walk %d unclaimed, five times", res.Unclaimed, unclaimed)
		}
	}
}

// The three stat sums hold exactly after load in which the shared stats are
// written by more than one program at once: outcome_emitted and
// outcome_dropped by fexit (setup errors) and both state-change programs,
// metadata_miss by fexit (inserts failed on a full map) and retransmit
// (untracked children), ring_reserve_failed by fentry and retransmit (the ring
// is never read, so it fills). H and R hold too.
func TestIntegrationStatSumsUnderSharedStatLoad(t *testing.T) {
	const (
		workers  = 8
		loadFor  = 3 * time.Second
		retxEach = 32
	)
	s := openSourceWith(t, openOptions{})
	srv := listenAccept(t)
	srvAddr, err := netip.ParseAddrPort(srv)
	if err != nil {
		t.Fatal(err)
	}
	target := &unix.SockaddrInet4{Port: int(srvAddr.Port()), Addr: loopback4}
	closed := closedAddr4(t)
	retxSrv := newHoldServer(t)

	// Retransmitters: tracked clients whose accepted child drops everything
	// (the client retransmits: retransmit_emitted or its reserve failure), and
	// untracked children whose v4-mapped client drops everything (the child
	// retransmits: metadata_miss_retransmit).
	tracked := heldIPv4(t, "ppretxc", retxSrv, 1, retxEach)
	retxSrv.waitAccepted(t, retxEach)
	children := retxSrv.accepted()
	for _, c := range children {
		raw, err := c.(*net.TCPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var ferr error
		if err := raw.Control(func(fd uintptr) { ferr = dropAllIngress(int(fd)) }); err != nil || ferr != nil {
			t.Fatalf("drop filter on child: %v %v", err, ferr)
		}
	}
	untracked := &heldSet{}
	t.Cleanup(func() { untracked.close(true) })
	for i := 0; i < retxEach; i++ {
		fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		untracked.fds = append(untracked.fds, fd)
		if err := unix.Connect(fd, v4MappedAddr(retxSrv.port())); err != nil {
			t.Fatal(err)
		}
		if err := dropAllIngress(fd); err != nil {
			t.Fatal(err)
		}
	}
	retxSrv.waitAccepted(t, 2*retxEach)
	untrackedChildren := retxSrv.accepted()[retxEach:]

	pre := readStats(t, s)
	var stop atomic.Bool
	var wg sync.WaitGroup
	// Writers keep the retransmitters' queues non-empty.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			for _, fd := range tracked.fds {
				_, _ = unix.Write(fd, []byte("x"))
			}
			for _, c := range untrackedChildren {
				_ = c.SetWriteDeadline(time.Now().Add(10 * time.Millisecond))
				_, _ = c.Write([]byte("x"))
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	errs := make([]error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[w] = onThread("ppsums", func() error {
				for i := 0; !stop.Load(); i++ {
					fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
					if err != nil {
						return err
					}
					switch i % 3 {
					case 0:
						err = unix.Connect(fd, target)
					case 1:
						if err = unix.Connect(fd, closed); errors.Is(err, unix.ECONNREFUSED) {
							err = nil
						}
					case 2:
						if err = connectWrongFamily(fd, loopback4, uint16(closed.Port)); errors.Is(err, unix.EAFNOSUPPORT) {
							err = nil
						}
					}
					_ = unix.Close(fd)
					if err != nil {
						return err
					}
				}
				return nil
			})
		}()
	}
	// A full map for the middle third of the load makes fexit miss.
	time.Sleep(loadFor / 3)
	fillers := fillMap(t, s)
	time.Sleep(loadFor / 3)
	unfillMap(t, s, fillers)
	time.Sleep(loadFor / 3)
	stop.Store(true)
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	// Both ends of every retransmitter drop or are dropped: abort them so
	// none goes on retransmitting into the next test's counters.
	tracked.close(true)
	untracked.close(true)
	retxSrv.abortAll()

	res := acceptedCensus(t, s)
	post := res.Counters
	d := statDelta(pre, post)
	t.Logf("fentry %d, outcome_emitted %d dropped %d, ring_reserve_failed %d (started %d retransmit %d), miss fexit %d retransmit %d, e2big %d, retransmit_emitted %d",
		d["fentry_entered"], d["outcome_emitted"], d["outcome_dropped"], d["ring_reserve_failed"], d["started_reserve_failed"],
		d["retransmit_reserve_failed"], d["metadata_miss_fexit"], d["metadata_miss_retransmit"], d["insert_fail_e2big"], d["retransmit_emitted"])
	for _, name := range []string{"outcome_dropped", "started_reserve_failed", "metadata_miss_fexit", "metadata_miss_retransmit", "insert_fail_e2big"} {
		if d[name] == 0 {
			t.Errorf("%s did not move: the shared-stat path was not exercised", name)
		}
	}
	if d["retransmit_emitted"]+d["retransmit_reserve_failed"] == 0 {
		t.Error("no tracked retransmit ran")
	}
	if err := CheckStatSums(post); err != nil {
		t.Errorf("stat sums after load: %v", err)
	}
	if res.StatSumsError != "" {
		t.Errorf("census sum check: %s", res.StatSumsError)
	}
	if d["fentry_entered"] != d["metadata_insert_ok"]+d["metadata_insert_fail"] ||
		d["fentry_entered"] != d["connect_started_emitted"]+d["started_reserve_failed"] {
		t.Errorf("H: fentry_entered %d, insert_ok+insert_fail %d, started+reserve_failed %d",
			d["fentry_entered"], d["metadata_insert_ok"]+d["metadata_insert_fail"], d["connect_started_emitted"]+d["started_reserve_failed"])
	}
	if r := conservationResidual(res); r != 0 {
		t.Errorf("R = %d after the load (U=%d)", r, res.Unclaimed)
	}
}

// A connect held in SYN_SENT (its SYN is dropped by a listener whose accept
// queue is full) has an unclaimed entry for as long as it waits. The census
// still accepts: CLAIMED without DONE does not apply to it, and it counts in U,
// so R stays 0. Once it is closed, it reports unknown_canceled from SYN_SENT.
func TestIntegrationCensusAcceptsHeldSynSent(t *testing.T) {
	s := openSourceWith(t, openOptions{})

	lfd := tcp4Socket(t)
	t.Cleanup(func() { _ = unix.Close(lfd) })
	if err := unix.Bind(lfd, &unix.SockaddrInet4{Addr: loopback4}); err != nil {
		t.Fatal(err)
	}
	// Backlog 0: one completed connection fills the accept queue, and the
	// listener then drops every new SYN. It never accepts.
	if err := unix.Listen(lfd, 0); err != nil {
		t.Fatal(err)
	}
	lsa, err := unix.Getsockname(lfd)
	if err != nil {
		t.Fatal(err)
	}
	queued := tcp4Socket(t)
	t.Cleanup(func() { _ = unix.Close(queued) })
	if err := unix.Connect(queued, lsa); err != nil {
		t.Fatalf("fill the accept queue: %v", err)
	}

	before := acceptedCensus(t, s)
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = unix.Close(fd)
		}
	})
	if err := unix.Connect(fd, lsa); !errors.Is(err, unix.EINPROGRESS) {
		t.Fatalf("nonblocking connect: %v, want EINPROGRESS", err)
	}
	cookie, err := socketCookie(fd)
	if err != nil {
		t.Fatal(err)
	}
	port, err := localPort(fd)
	if err != nil {
		t.Fatal(err)
	}
	// Past CensusOldAge, so the entry is listed; the SYN retransmits at 1 s
	// move the counters and make some attempts retry.
	time.Sleep(CensusOldAge + 300*time.Millisecond)
	if st, err := tcpState(fd); err != nil || st != 2 {
		t.Fatalf("held socket state %d (%v), want SYN_SENT (2)", st, err)
	}
	res := acceptedCensus(t, s)
	if r := conservationResidual(res); r != 0 {
		t.Errorf("R = %d with a connect held in SYN_SENT (U=%d)", r, res.Unclaimed)
	}
	var found *CensusEntry
	for i := range res.Old {
		if res.Old[i].Cookie == cookie {
			found = &res.Old[i]
		}
	}
	if found == nil || found.Flags != flagFexitReady {
		t.Fatalf("held entry in the census: %+v, want listed with FEXIT_READY only", found)
	}
	if res.Unclaimed < 1 || res.Unclaimed < before.Unclaimed {
		t.Errorf("U = %d (before the connect %d), the held entry is unclaimed", res.Unclaimed, before.Unclaimed)
	}
	t.Logf("census accepted after %d attempts with the held connect: U=%d total=%d", res.Attempts, res.Unclaimed, res.Total)

	drainAll(t, s)
	pre := readStats(t, s)
	closed = true
	if err := unix.Close(fd); err != nil {
		t.Fatal(err)
	}
	waitStat(t, s, pre, "metadata_delete_ok", 1, 5*time.Second)
	after := acceptedCensus(t, s)
	if r := conservationResidual(after); r != 0 {
		t.Errorf("R = %d after the held connect closed", r)
	}
	for _, e := range after.Old {
		if e.Cookie == cookie {
			t.Errorf("closed connect still in the map: %+v", e)
		}
	}
	var outcome *Event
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
			if e.Kind == "connect_outcome" && e.Source.Port() == port {
				outcome = &e
			}
		}
	}
	if outcome == nil || outcome.Outcome != "unknown_canceled" || outcome.OldState != 2 || outcome.NewState != 7 {
		t.Errorf("outcome of the closed SYN_SENT connect: %+v, want unknown_canceled from SYN_SENT to CLOSE", outcome)
	}
}
