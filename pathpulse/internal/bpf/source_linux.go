//go:build linux

package bpf

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

var ErrDrained = errors.New("event source drained")

// Source owns the loaded programs, tracing/tracepoint links, and ring-buffer
// reader. Call Stop to detach and begin a loss-minimizing drain, then keep
// reading until Read returns ErrDrained. Close also performs that sequence
// defensively.
type Source struct {
	objects connectObjects
	links   []link.Link
	reader  *ringbuf.Reader

	stopOnce  sync.Once
	closeOnce sync.Once
	stopErr   error
	closeErr  error
	drained   atomic.Bool
}

// attachSpec pairs a program with the description used in error messages.
// fentry, fexit, and tp_btf programs are all BPF_PROG_TYPE_TRACING and
// attach uniformly through link.AttachTracing.
type attachSpec struct {
	name    string
	program *ebpf.Program
}

// attachSpecs returns the programs in the order Open attaches them.
//
// The fentry program must be last. It is the only hook that creates a
// metadata entry for a socket, and the fexit, state-change, and retransmit
// hooks are what complete and delete those entries. If fentry went live first,
// a connect already in flight could get an entry before the hooks that clean
// it up existed; that entry would never be deleted. When the kernel later
// reuses the same socket struct for another connection, the insert would
// collide with the leftover entry and the new connection would be reported
// under the dead connection's process identity.
func attachSpecs(objects *connectObjects) []attachSpec {
	return []attachSpec{
		{name: "fexit/tcp_v4_connect", program: objects.PathpulseConnectExit},
		{name: "tp_btf/inet_sock_set_state", program: objects.PathpulseStateChange},
		{name: "tp_btf/tcp_retransmit_skb", program: objects.PathpulseRetransmit},
		{name: "fentry/tcp_v4_connect", program: objects.PathpulseConnectEntry},
	}
}

func Open() (*Source, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("raise memlock limit: %w", err)
	}

	var objects connectObjects
	if err := loadConnectObjects(&objects, nil); err != nil {
		return nil, fmt.Errorf("load eBPF objects: %w", err)
	}

	reader, err := ringbuf.NewReader(objects.Events)
	if err != nil {
		_ = objects.Close()
		return nil, fmt.Errorf("open event ring buffer: %w", err)
	}

	specs := attachSpecs(&objects)

	links := make([]link.Link, 0, len(specs))
	for _, spec := range specs {
		attached, err := link.AttachTracing(link.TracingOptions{Program: spec.program})
		if err != nil {
			for _, l := range links {
				_ = l.Close()
			}
			_ = reader.Close()
			_ = objects.Close()
			return nil, fmt.Errorf("attach %s: %w", spec.name, err)
		}
		links = append(links, attached)
	}

	return &Source{
		objects: objects,
		links:   links,
		reader:  reader,
	}, nil
}

// Read waits for and decodes one record. After Stop, it drains records that
// were committed before the detach and eventually returns ErrDrained.
func (s *Source) Read() (Event, error) {
	record, err := s.reader.Read()
	if errors.Is(err, ringbuf.ErrFlushed) {
		s.drained.Store(true)
		return Event{}, ErrDrained
	}
	if err != nil {
		return Event{}, fmt.Errorf("read event ring buffer: %w", err)
	}

	event, err := DecodeEvent(record.RawSample)
	if err != nil {
		return Event{}, fmt.Errorf("decode kernel event: %w", err)
	}
	return event, nil
}

// SetDeadline bounds the next Read. It is mainly useful for integration tests.
func (s *Source) SetDeadline(deadline time.Time) {
	s.reader.SetDeadline(deadline)
}

// Stop prevents new events by detaching first, then asks the reader to return
// all already-committed records followed by ErrDrained.
//
// Links are closed in the reverse of attach order, so the fentry hook (attached
// last) stops creating metadata entries before the hooks that complete them
// are removed. Closing in attach order would leave a window where new entries
// are still created but their outcomes can no longer be emitted.
func (s *Source) Stop() error {
	s.stopOnce.Do(func() {
		var errs []error
		for i := len(s.links) - 1; i >= 0; i-- {
			if err := s.links[i].Close(); err != nil {
				errs = append(errs, fmt.Errorf("detach tracing link: %w", err))
			}
		}
		s.links = nil
		if s.reader != nil {
			if err := s.reader.Flush(); err != nil {
				errs = append(errs, fmt.Errorf("flush event ring buffer: %w", err))
			}
		}
		s.stopErr = errors.Join(errs...)
	})
	return s.stopErr
}

// ReadStats reads the per-CPU stats array and returns named counters,
// summed across CPUs. Safe to call at any point after Open() succeeds,
// including after Stop() (the map is only released by Close()).
//
// Per-CPU values are independent counters, one per possible CPU, because
// the kernel side never contends a shared cache line across CPUs; summing
// them yields the true total, matching cilium/ebpf's slice-per-CPU Lookup
// convention for BPF_MAP_TYPE_PERCPU_ARRAY.
func (s *Source) ReadStats() (map[string]uint64, error) {
	result := make(map[string]uint64, statCount)
	for index, name := range statNames {
		var perCPU []uint64
		if err := s.objects.Stats.Lookup(uint32(index), &perCPU); err != nil {
			return nil, fmt.Errorf("read stat %q: %w", name, err)
		}
		var sum uint64
		for _, v := range perCPU {
			sum += v
		}
		result[name] = sum
	}
	return result, nil
}

// ReadRecursionMisses returns, per attached program, how many times the kernel
// skipped running it because the same program was already active on that CPU
// (for example an interrupt nesting inside it, or, under full preemption,
// another task preempted inside it). A skipped fentry
// loses that connect entirely; a skipped fexit or set_state hook can leave a
// metadata entry behind. Keys are unprefixed, like ReadStats. The kernel counts
// these skips even when bpf_stats_enabled is 0.
func (s *Source) ReadRecursionMisses() (map[string]uint64, error) {
	programs := []struct {
		name    string
		program *ebpf.Program
	}{
		{"recursion_misses_connect_entry", s.objects.PathpulseConnectEntry},
		{"recursion_misses_connect_exit", s.objects.PathpulseConnectExit},
		{"recursion_misses_state_change", s.objects.PathpulseStateChange},
		{"recursion_misses_retransmit", s.objects.PathpulseRetransmit},
	}
	result := make(map[string]uint64, len(programs))
	for _, p := range programs {
		stats, err := p.program.Stats()
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", p.name, err)
		}
		result[p.name] = stats.RecursionMisses
	}
	return result, nil
}

// Close is idempotent. Call it only after no other goroutine can be in Read.
func (s *Source) Close() error {
	s.closeOnce.Do(func() {
		var errs []error
		if err := s.Stop(); err != nil {
			errs = append(errs, err)
		}

		if s.reader != nil && !s.drained.Load() {
			for {
				_, err := s.Read()
				if errors.Is(err, ErrDrained) {
					break
				}
				if err != nil {
					errs = append(errs, err)
					break
				}
			}
		}

		if s.reader != nil {
			if err := s.reader.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
				errs = append(errs, fmt.Errorf("close event ring buffer: %w", err))
			}
			s.reader = nil
		}
		if err := s.objects.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close eBPF objects: %w", err))
		}
		s.closeErr = errors.Join(errs...)
	})
	return s.closeErr
}
