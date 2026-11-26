//go:build integration && linux

package bpf

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// Helpers for the stale-entry, accounting and ground-truth tests. They work on
// real sockets and on the connections map directly: keys are copied out of
// entries the hooks created, so an injected entry sits at a real sk pointer.

// soCookie is SO_COOKIE (asm-generic/socket.h). It returns sock_gen_cookie,
// the value bpf_get_socket_cookie stores in an entry.
const soCookie = 57

// The identity of a connection that no longer exists. No real event can carry
// any of these: real tgids are below 2^22, real cgroup ids are small inode
// numbers, and a real connect_start_ns is the boot-relative time of a connect,
// far above deadStartBase+2^20.
const (
	deadComm       = "ppdead"
	deadTGID       = 0x7ffffff0
	deadCgroup     = 0xdeadbeef
	deadCookieBase = uint64(1) << 62
	deadStartBase  = 1000
)

func isDeadIdentity(e Event) bool {
	return e.Command == deadComm || e.TGID == deadTGID || e.CgroupID == deadCgroup ||
		(e.ConnectStartNS >= deadStartBase && e.ConnectStartNS < deadStartBase+1<<20)
}

// deadMeta is the i-th entry of a dead connection, with the given state word.
func deadMeta(i int, state uint64) connectSockMetadata {
	m := connectSockMetadata{
		StateWord:       state,
		ConnectStartNs:  deadStartBase + uint64(i),
		CgroupId:        deadCgroup,
		Cookie:          deadCookieBase + uint64(i),
		Tgid:            deadTGID,
		Tid:             deadTGID,
		Uid:             4242,
		DestinationAddr: be32([4]byte{192, 0, 2, 1}),
		DestinationPort: be16(9),
	}
	copy(m.Command[:], deadComm)
	return m
}

// be32 and be16 give the map's in-memory form of a network-order address and
// port, as the kernel stores __be32/__be16 fields.
func be32(a [4]byte) uint32 { return binary.NativeEndian.Uint32(a[:]) }

func be16(p uint16) uint16 {
	b := [2]byte{byte(p >> 8), byte(p)}
	return binary.NativeEndian.Uint16(b[:])
}

var loopback4 = [4]byte{127, 0, 0, 1}

func tcp4Socket(t *testing.T) int {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	return fd
}

func socketCookie(fd int) (uint64, error) {
	return unix.GetsockoptUint64(fd, unix.SOL_SOCKET, soCookie)
}

func localPort(fd int) (uint16, error) {
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return 0, err
	}
	in4, ok := sa.(*unix.SockaddrInet4)
	if !ok {
		return 0, fmt.Errorf("getsockname: %T", sa)
	}
	return uint16(in4.Port), nil
}

func tcpState(fd int) (uint8, error) {
	info, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
	if err != nil {
		return 0, err
	}
	return info.State, nil
}

// disconnect calls connect(AF_UNSPEC), which runs tcp_disconnect and leaves
// the socket able to connect again.
func disconnect(fd int) error {
	var sa unix.RawSockaddrInet4
	sa.Family = unix.AF_UNSPEC
	_, _, e := unix.Syscall(unix.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&sa)), unsafe.Sizeof(sa))
	if e != 0 {
		return e
	}
	return nil
}

// connectWrongFamily passes a sockaddr_in layout whose family is AF_INET6.
// tcp_v4_connect returns -EAFNOSUPPORT from its family check, so fexit runs
// with ret < 0 and the destination bytes it reads are addr:port. The length is
// SIN6_LEN_RFC2133 (24): with 16, the 6.6 WSL kernel fails the call with
// EINVAL before tcp_v4_connect runs.
func connectWrongFamily(fd int, addr [4]byte, port uint16) error {
	var sa struct {
		in4 unix.RawSockaddrInet4
		_   [8]byte
	}
	sa.in4.Family = unix.AF_INET6
	p := (*[2]byte)(unsafe.Pointer(&sa.in4.Port))
	p[0], p[1] = byte(port>>8), byte(port)
	sa.in4.Addr = addr
	_, _, e := unix.Syscall(unix.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&sa)), unsafe.Sizeof(sa))
	if e != 0 {
		return e
	}
	return nil
}

// dropAllIngress attaches a classic socket filter that drops every segment
// arriving for this socket. tcp_v4_rcv runs the filter before TCP sees the
// segment, so the socket never ACKs and its peer retransmits. Unlike a
// netfilter rule it affects only this socket and needs no external tool.
func dropAllIngress(fd int) error {
	filter := []unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: 0}}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog)
}

// closedAddr4 returns a loopback port nothing listens on.
func closedAddr4(t *testing.T) *unix.SockaddrInet4 {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return &unix.SockaddrInet4{Port: port, Addr: loopback4}
}

// holdServer accepts connections and keeps them open until closeAll.
type holdServer struct {
	l     net.Listener
	sa    *unix.SockaddrInet4
	mu    sync.Mutex
	conns []net.Conn
}

func newHoldServer(t *testing.T) *holdServer {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	h := &holdServer{l: l, sa: &unix.SockaddrInet4{Port: l.Addr().(*net.TCPAddr).Port, Addr: loopback4}}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			h.mu.Lock()
			h.conns = append(h.conns, c)
			h.mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = l.Close()
		h.closeAll()
	})
	return h
}

func (h *holdServer) port() uint16 { return uint16(h.sa.Port) }

func (h *holdServer) accepted() []net.Conn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]net.Conn(nil), h.conns...)
}

func (h *holdServer) waitAccepted(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for len(h.accepted()) < n {
		if time.Now().After(deadline) {
			t.Fatalf("accepted %d of %d connections", len(h.accepted()), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (h *holdServer) closeAll() {
	h.mu.Lock()
	conns := h.conns
	h.conns = nil
	h.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// abortAll closes every accepted connection with a RST (SO_LINGER 0), so a
// socket whose peer drops everything does not go on retransmitting after the
// test and disturb the next test's host-wide counters.
func (h *holdServer) abortAll() {
	h.mu.Lock()
	conns := h.conns
	h.conns = nil
	h.mu.Unlock()
	for _, c := range conns {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		_ = c.Close()
	}
}

// abortFD closes fd with a RST (SO_LINGER 0); see abortAll.
func abortFD(fd int) {
	_ = unix.SetsockoptLinger(fd, unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1, Linger: 0})
	_ = unix.Close(fd)
}

// onThread runs fn on a dedicated OS thread whose comm is comm and returns
// fn's error. The thread is never unlocked, so it exits with its goroutine and
// the name cannot leak to other goroutines. fn must not call t.Fatal.
func onThread(comm string, fn func() error) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if err := os.WriteFile("/proc/thread-self/comm", []byte(comm), 0); err != nil {
			errc <- fmt.Errorf("set comm: %w", err)
			return
		}
		errc <- fn()
	}()
	return <-errc
}

// refusedDials makes workers*rounds*hold connects to a closed loopback port,
// from workers threads named comm. Each thread opens hold sockets, connects
// each one (refused), then closes them all. Holding a batch open matters: a
// socket closed before the next is opened hands the same slab object straight
// back, so a one-at-a-time loop never reaches older freed sk pointers.
func refusedDials(comm string, to *unix.SockaddrInet4, workers, rounds, hold int) error {
	var wg sync.WaitGroup
	errs := make([]error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[w] = onThread(comm, func() error {
				fds := make([]int, 0, hold)
				defer func() {
					for _, fd := range fds {
						_ = unix.Close(fd)
					}
				}()
				for r := 0; r < rounds; r++ {
					for i := 0; i < hold; i++ {
						fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
						if err != nil {
							return err
						}
						fds = append(fds, fd)
						if err := unix.Connect(fd, to); !errors.Is(err, unix.ECONNREFUSED) {
							return fmt.Errorf("connect to closed port: %v, want ECONNREFUSED", err)
						}
					}
					for _, fd := range fds {
						_ = unix.Close(fd)
					}
					fds = fds[:0]
				}
				return nil
			})
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

// v4MappedAddr is ::ffff:127.0.0.1:port.
func v4MappedAddr(port uint16) *unix.SockaddrInet6 {
	sa := &unix.SockaddrInet6{Port: int(port)}
	copy(sa.Addr[:], []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1})
	return sa
}

// v4MappedHeld makes workers*hold connections from AF_INET6 sockets to
// ::ffff:127.0.0.1 on srv: each of workers threads named comm opens hold of
// them, srv accepts them all, then the server side closes first and the
// clients after. The clients come from the TCPv6 slab and are never tracked;
// only the AF_INET listener's accepted children come from the TCP slab, so
// every AF_INET socket this creates is inbound. Holding a batch open makes the
// children reach older freed sk pointers instead of recycling one. It returns
// the number of connections made.
func v4MappedHeld(t *testing.T, comm string, srv *holdServer, workers, hold int) int {
	t.Helper()
	var wg sync.WaitGroup
	var mu sync.Mutex
	var all []int
	defer func() {
		for _, fd := range all {
			_ = unix.Close(fd)
		}
	}()
	errs := make([]error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[w] = onThread(comm, func() error {
				for i := 0; i < hold; i++ {
					fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
					if err != nil {
						return err
					}
					mu.Lock()
					all = append(all, fd)
					mu.Unlock()
					if err := unix.Connect(fd, v4MappedAddr(srv.port())); err != nil {
						return fmt.Errorf("v4-mapped connect: %w", err)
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
	srv.waitAccepted(t, workers*hold)
	srv.closeAll()
	return workers * hold
}

// mapEntries walks the connections map with the iterator (not the census's
// batch read), so it is an independent view.
func mapEntries(t *testing.T, s *Source) map[uint64]connectSockMetadata {
	t.Helper()
	out := make(map[uint64]connectSockMetadata)
	var key uint64
	var val connectSockMetadata
	it := s.objects.Connections.Iterate()
	for it.Next(&key, &val) {
		out[key] = val
	}
	if err := it.Err(); err != nil {
		t.Fatalf("iterate connections: %v", err)
	}
	return out
}

// keysByCookie returns the map key of each entry whose cookie is in cookies.
func keysByCookie(t *testing.T, s *Source, cookies map[uint64]bool) map[uint64]uint64 {
	t.Helper()
	out := make(map[uint64]uint64)
	for k, v := range mapEntries(t, s) {
		if cookies[v.Cookie] {
			out[v.Cookie] = k
		}
	}
	return out
}

// harvestKeys holds n established AF_INET connections, copies the map key of
// each one's entry out by its socket cookie, then closes both ends and waits
// until every one of those entries is discarded. The keys are sk pointers the
// kernel has just freed, so new TCP sockets soon land on them.
func harvestKeys(t *testing.T, s *Source, n int) []uint64 {
	t.Helper()
	srv := newHoldServer(t)
	fds := make([]int, 0, n)
	defer func() {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
	}()
	cookies := make(map[uint64]bool, n)
	for i := 0; i < n; i++ {
		fd := tcp4Socket(t)
		fds = append(fds, fd)
		if err := unix.Connect(fd, srv.sa); err != nil {
			t.Fatalf("harvest connect %d: %v", i, err)
		}
		c, err := socketCookie(fd)
		if err != nil {
			t.Fatalf("SO_COOKIE: %v", err)
		}
		cookies[c] = true
	}
	srv.waitAccepted(t, n)
	byCookie := keysByCookie(t, s, cookies)
	if len(byCookie) != n {
		t.Fatalf("found entries for %d of %d harvest connections", len(byCookie), n)
	}

	srv.closeAll()
	for _, fd := range fds {
		_ = unix.Close(fd)
	}
	fds = nil
	deadline := time.Now().Add(10 * time.Second)
	for {
		left := len(keysByCookie(t, s, cookies))
		if left == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d harvest entries were never discarded", left)
		}
		time.Sleep(10 * time.Millisecond)
	}
	keys := make([]uint64, 0, n)
	for _, k := range byCookie {
		keys = append(keys, k)
	}
	return keys
}

// injectAt inserts meta(i) at keys[i] unless the key is in use again (a
// tracked socket already landed on it). It returns what was inserted.
func injectAt(t *testing.T, s *Source, keys []uint64, meta func(i int) connectSockMetadata) map[uint64]connectSockMetadata {
	t.Helper()
	out := make(map[uint64]connectSockMetadata, len(keys))
	for i, k := range keys {
		m := meta(i)
		err := s.objects.Connections.Update(k, m, ebpf.UpdateNoExist)
		if errors.Is(err, ebpf.ErrKeyExist) {
			continue
		}
		if err != nil {
			t.Fatalf("inject at key %d: %v", i, err)
		}
		out[k] = m
	}
	if len(out) == 0 {
		t.Fatal("every harvested key was reused before it could be injected")
	}
	return out
}

// reusedKeys returns the injected keys whose entry is no longer the injected
// one: a hook found it and discarded it, so a socket landed on that pointer.
func reusedKeys(t *testing.T, s *Source, injected map[uint64]connectSockMetadata) []uint64 {
	t.Helper()
	var out []uint64
	for k, m := range injected {
		var cur connectSockMetadata
		err := s.objects.Connections.Lookup(k, &cur)
		if errors.Is(err, ebpf.ErrKeyNotExist) || (err == nil && cur.Cookie != m.Cookie) {
			out = append(out, k)
			continue
		}
		if err != nil {
			t.Fatalf("lookup injected key: %v", err)
		}
	}
	return out
}

// dropTouched removes from injected every key a socket has already landed on,
// so a delta taken from now on counts only later reuse. Call it right before
// the pre-load counter read. The removed entries still count in R: each was
// discarded with stale_outcome_lost.
func dropTouched(t *testing.T, s *Source, injected map[uint64]connectSockMetadata) {
	t.Helper()
	for _, k := range reusedKeys(t, s, injected) {
		delete(injected, k)
	}
}

// eventTap reads the ring on its own goroutine while a test generates load,
// so the ring never fills.
type eventTap struct {
	s      *Source
	stop   atomic.Bool
	done   chan error
	mu     sync.Mutex
	events []Event
}

func startTap(s *Source) *eventTap {
	tap := &eventTap{s: s, done: make(chan error, 1)}
	go func() {
		dst := make([]Event, 0, 1024)
		for !tap.stop.Load() {
			if err := s.WaitReady(); err != nil {
				tap.done <- err
				return
			}
			batch, err := s.ReadBatch(dst)
			if err != nil {
				tap.done <- err
				return
			}
			tap.mu.Lock()
			tap.events = append(tap.events, batch...)
			tap.mu.Unlock()
		}
		tap.done <- nil
	}()
	return tap
}

// finish stops the reader, drains what is left in the ring and returns every
// event read. Call it only once the events of interest are committed.
func (tap *eventTap) finish(t *testing.T) []Event {
	t.Helper()
	tap.stop.Store(true)
	if err := tap.s.Wake(); err != nil {
		t.Fatalf("wake tap: %v", err)
	}
	if err := <-tap.done; err != nil {
		t.Fatalf("tap: %v", err)
	}
	dst := make([]Event, 0, 1024)
	for {
		batch, err := tap.s.ReadBatch(dst)
		if err != nil {
			t.Fatalf("final drain: %v", err)
		}
		if len(batch) == 0 {
			break
		}
		tap.events = append(tap.events, batch...)
	}
	return tap.events
}

// initPIDNamespace is the inode of the kernel's init_pid_ns
// (PROC_PID_INIT_INO, include/linux/proc_ns.h).
const initPIDNamespace = "pid:[4026531836]"

// groundTruthTGID returns os.Getpid() when this process is in the kernel's
// initial PID namespace, the only case where it equals the tgid the kernel
// helpers report. Otherwise it returns 0 and callers fall back to checking
// that events agree with each other.
//
// A single-level NSpid line is not enough: under WSL2 a distro's /proc is
// mounted inside its own PID namespace, so NSpid shows one id while the
// kernel reports another.
func groundTruthTGID(t *testing.T) uint32 {
	t.Helper()
	ns, err := os.Readlink("/proc/self/ns/pid")
	if err != nil {
		t.Logf("read pid namespace: %v; tgid ground truth unavailable", err)
		return 0
	}
	if ns != initPIDNamespace {
		t.Logf("PID namespace %s is not the initial one: tgid ground truth unavailable", ns)
		return 0
	}
	return uint32(os.Getpid())
}

// acceptedCensus retries until a census is accepted.
func acceptedCensus(t *testing.T, s *Source) CensusResult {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		res, err := s.Census(context.Background())
		if err != nil {
			t.Fatalf("Census: %v", err)
		}
		if res.Status == CensusOK {
			if res.StatSumsError != "" {
				t.Errorf("census stat sums: %s", res.StatSumsError)
			}
			return res
		}
		if time.Now().After(deadline) {
			t.Fatalf("census still %s (%s)", res.Status, res.Reason)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// staleCounters are the counters that can move only when an entry outlived
// the connect that created it.
var staleCounters = []string{
	"stale_replaced", "stale_replaced_same_socket",
	"stale_mismatch_fexit", "stale_mismatch_state_change", "stale_mismatch_retransmit",
	"stale_outcome_lost", "fexit_stale_same_socket", "fexit_skip_evidence",
}

// mismatchTotal is the number of stale entries found by a hook other than
// fentry.
func mismatchTotal(d map[string]int64) int64 {
	return d["stale_mismatch_fexit"] + d["stale_mismatch_state_change"] + d["stale_mismatch_retransmit"]
}

// detachProgram closes the link that runs prog and drops it from s.links, so
// later connects run without that hook, as if it were skipped.
func detachProgram(t *testing.T, s *Source, prog *ebpf.Program) {
	t.Helper()
	pi, err := prog.Info()
	if err != nil {
		t.Fatalf("program info: %v", err)
	}
	id, ok := pi.ID()
	if !ok {
		t.Fatal("program has no ID")
	}
	for i, l := range s.links {
		li, err := l.Info()
		if err != nil {
			t.Fatalf("link info: %v", err)
		}
		if li.Program != id {
			continue
		}
		if err := l.Close(); err != nil {
			t.Fatalf("detach program %d: %v", id, err)
		}
		s.links = append(s.links[:i], s.links[i+1:]...)
		return
	}
	t.Fatalf("no link runs program %d", id)
}

// waitStat polls until name has moved by at least want since pre, or fails.
func waitStat(t *testing.T, s *Source, pre map[string]uint64, name string, want int64, timeout time.Duration) map[string]uint64 {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		post := readStats(t, s)
		if int64(post[name])-int64(pre[name]) >= want {
			return post
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s moved by %d in %v, want %d", name, int64(post[name])-int64(pre[name]), timeout, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
