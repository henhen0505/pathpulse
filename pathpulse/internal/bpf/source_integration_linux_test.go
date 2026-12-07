//go:build integration && linux

package bpf

import (
	"errors"
	"net"
	"os"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func openSource(t *testing.T) *Source {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Fatal("integration tests must run as root")
	}
	s, err := Open()
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func listenAccept(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return l.Addr().String()
}

// dialAs makes n connections from a thread whose comm is name, so the events
// carry a known Command.
func dialAs(t *testing.T, name, addr string, n int) {
	t.Helper()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		runtime.LockOSThread() // never unlocked: the renamed thread dies with the goroutine
		if err := os.WriteFile("/proc/thread-self/comm", []byte(name), 0); err != nil {
			t.Errorf("set comm: %v", err)
			return
		}
		for i := 0; i < n; i++ {
			c, err := net.Dial("tcp4", addr)
			if err != nil {
				t.Errorf("dial: %v", err)
				return
			}
			_ = c.Close()
		}
	}()
	wg.Wait()
}

func drainAll(t *testing.T, s *Source) {
	t.Helper()
	dst := make([]Event, 0, 512)
	for {
		batch, err := s.ReadBatch(dst)
		if err != nil {
			t.Fatalf("drainAll: %v", err)
		}
		if len(batch) == 0 {
			return
		}
	}
}

func pollRing(t *testing.T, s *Source, timeout time.Duration) (bool, time.Duration) {
	t.Helper()
	fds := []unix.PollFd{{Fd: int32(s.objects.Events.FD()), Events: unix.POLLIN}}
	start := time.Now()
	for {
		n, err := unix.Poll(fds, int(timeout.Milliseconds()))
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			t.Fatalf("poll: %v", err)
		}
		return n > 0 && fds[0].Revents&unix.POLLIN != 0, time.Since(start)
	}
}

func TestIntegrationPollGate(t *testing.T) {
	s := openSource(t)
	addr := listenAccept(t)
	drainAll(t, s)

	// Case 1: data arrives while poll is blocked.
	go func() {
		time.Sleep(100 * time.Millisecond)
		c, err := net.Dial("tcp4", addr)
		if err == nil {
			_ = c.Close()
		}
	}()
	ready, took := pollRing(t, s, 2*time.Second)
	if !ready {
		t.Fatalf("poll did not wake for new data within 2s")
	}
	t.Logf("case 1 (arrives during poll): ready after %v", took)

	// Case 2: data already pending before the call.
	drainAll(t, s)
	dialAs(t, "ppgate", addr, 3)
	ready, took = pollRing(t, s, 2*time.Second)
	if !ready || took > 20*time.Millisecond {
		t.Fatalf("pending data: ready=%v after %v, want immediate", ready, took)
	}
	t.Logf("case 2 (already pending): ready after %v", took)
}

func TestIntegrationReadBatchEmptyIsFast(t *testing.T) {
	s := openSource(t)
	drainAll(t, s)
	dst := make([]Event, 0, 64)
	start := time.Now()
	if _, err := s.ReadBatch(dst); err != nil {
		t.Fatalf("ReadBatch: %v", err)
	}
	if took := time.Since(start); took > 10*time.Millisecond {
		t.Fatalf("empty ReadBatch took %v, want < 10ms", took)
	}
}

func emittedTotal(t *testing.T, s *Source) uint64 {
	t.Helper()
	stats, err := s.ReadStats()
	if err != nil {
		t.Fatalf("ReadStats: %v", err)
	}
	if stats["ring_reserve_failed"] != 0 {
		t.Fatalf("ring_reserve_failed = %d; ring overflowed, comparison invalid", stats["ring_reserve_failed"])
	}
	return stats["connect_started_emitted"] + stats["outcome_emitted"] + stats["retransmit_emitted"]
}

func drainAfterStop(t *testing.T, s *Source, capacity int) (total int) {
	t.Helper()
	dst := make([]Event, 0, capacity)
	for {
		batch, err := s.ReadBatch(dst)
		if errors.Is(err, ErrDrained) {
			if len(batch) != 0 {
				t.Fatalf("ErrDrained with %d records", len(batch))
			}
			break
		}
		if err != nil {
			t.Fatalf("ReadBatch: %v", err)
		}
		if len(batch) > capacity {
			t.Fatalf("batch len %d > cap %d", len(batch), capacity)
		}
		if capacity == 1 && len(batch) != 1 {
			t.Fatalf("cap-1 batch len = %d, want 1 (empty batch without ErrDrained after Stop)", len(batch))
		}
		total += len(batch)
	}
	for i := 0; i < 3; i++ {
		if batch, err := s.ReadBatch(dst); !errors.Is(err, ErrDrained) || len(batch) != 0 {
			t.Fatalf("later call: len=%d err=%v, want empty, ErrDrained", len(batch), err)
		}
	}
	return total
}

func TestIntegrationStopThenDrainMatchesCounters(t *testing.T) {
	for _, capacity := range []int{256, 1} {
		s := openSource(t)
		addr := listenAccept(t)
		dialAs(t, "ppdrain", addr, 50)
		if err := s.Stop(); err != nil {
			t.Fatalf("Stop: %v", err)
		}
		total := drainAfterStop(t, s, capacity)
		want := emittedTotal(t, s)
		if uint64(total) != want || total < 100 {
			t.Fatalf("cap %d: drained %d, counters %d (want equal, >= 100)", capacity, total, want)
		}
		if s.DecodeErrors() != 0 {
			t.Fatalf("DecodeErrors = %d", s.DecodeErrors())
		}
		if err := s.Close(); err != nil {
			t.Fatalf("cap %d: Close: %v", capacity, err)
		}
	}
}

func TestIntegrationStopUnblocksWaitReady(t *testing.T) {
	s := openSource(t)
	done := make(chan error, 1)
	go func() {
		dst := make([]Event, 0, 256)
		for {
			if err := s.WaitReady(); err != nil {
				done <- err
				return
			}
			if _, err := s.ReadBatch(dst); errors.Is(err, ErrDrained) {
				done <- nil
				return
			} else if err != nil {
				done <- err
				return
			}
		}
	}()
	time.Sleep(100 * time.Millisecond)
	if err := s.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	// Detach takes a while; the bound is on the wake that Stop ends with.
	start := time.Now()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("reader: %v", err)
		}
		if took := time.Since(start); took > 100*time.Millisecond {
			t.Fatalf("reader exited %v after Stop, want < 100ms", took)
		}
	case <-time.After(time.Second):
		t.Fatal("WaitReady loop did not exit after Stop")
	}
}

func TestIntegrationWaitReadyDoesNotConsume(t *testing.T) {
	s := openSource(t)
	addr := listenAccept(t)
	drainAll(t, s)
	dialAs(t, "ppnoconsume", addr, 2)
	if err := s.WaitReady(); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}
	if err := s.WaitReady(); err != nil {
		t.Fatalf("second WaitReady: %v", err)
	}
	batch, err := s.ReadBatch(make([]Event, 0, 256))
	if err != nil || len(batch) < 4 {
		t.Fatalf("len=%d err=%v, want >= 4 records still in ring", len(batch), err)
	}
}

// TestIntegrationReadAfterFullBatchHonorsDeadline fills a batch exactly to
// capacity, then checks Read waits for the caller deadline instead of
// returning the reader latched DeadlineExceeded early.
func TestIntegrationReadAfterFullBatchHonorsDeadline(t *testing.T) {
	s := openSource(t)
	addr := listenAccept(t)
	drainAll(t, s)
	dialAs(t, "ppfullbatch", addr, 5)
	dst := make([]Event, 0, 4)
	batch, err := s.ReadBatch(dst)
	if err != nil || len(batch) != 4 {
		t.Fatalf("len=%d err=%v, want a full batch of 4", len(batch), err)
	}

	deadline := time.Now().Add(150 * time.Millisecond)
	s.SetDeadline(deadline)
	for {
		_, err := s.Read()
		if err == nil {
			continue
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Read: %v", err)
		}
		if remaining := time.Until(deadline); remaining > 5*time.Millisecond {
			t.Fatalf("Read returned DeadlineExceeded %v before the caller deadline", remaining)
		}
		return
	}
}

func TestIntegrationBatchesDoNotAlias(t *testing.T) {
	s := openSource(t)
	addr := listenAccept(t)
	drainAll(t, s)
	dialAs(t, "ppalias-a", addr, 3)
	time.Sleep(50 * time.Millisecond)
	batch1, err := s.ReadBatch(make([]Event, 0, 256))
	if err != nil {
		t.Fatalf("ReadBatch 1: %v", err)
	}
	snapshot := slices.Clone(batch1)

	dialAs(t, "ppalias-b", addr, 3)
	time.Sleep(50 * time.Millisecond)
	batch2, err := s.ReadBatch(make([]Event, 0, 256))
	if err != nil {
		t.Fatalf("ReadBatch 2: %v", err)
	}
	if !slices.Equal(batch1, snapshot) {
		t.Fatal("batch 1 changed after batch 2 was read")
	}
	count := func(b []Event, cmd string) (n int) {
		for _, e := range b {
			if e.Command == cmd {
				n++
			}
		}
		return n
	}
	if count(batch1, "ppalias-a") == 0 || count(batch1, "ppalias-b") != 0 {
		t.Fatalf("batch 1 commands wrong: a=%d b=%d", count(batch1, "ppalias-a"), count(batch1, "ppalias-b"))
	}
	if count(batch2, "ppalias-b") == 0 || count(batch2, "ppalias-a") != 0 {
		t.Fatalf("batch 2 commands wrong: a=%d b=%d", count(batch2, "ppalias-a"), count(batch2, "ppalias-b"))
	}
}
