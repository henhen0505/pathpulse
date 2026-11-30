//go:build linux

package bpf

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

var ErrDrained = errors.New("event source drained")

// ringReader is the subset of *ringbuf.Reader that Source uses. It exists so
// the batch logic can be tested against a fake.
type ringReader interface {
	ReadInto(rec *ringbuf.Record) error
	SetDeadline(t time.Time)
	Flush() error
	Close() error
}

// pastDeadline makes the cilium reader's epoll_wait use timeout 0.
var pastDeadline = time.Unix(1, 0)

// Source owns the loaded programs, tracing/tracepoint links, and ring-buffer
// reader. Call Stop to detach and begin a loss-minimizing drain, then keep
// reading until Read or ReadBatch returns ErrDrained. Close also performs that
// sequence defensively.
//
// Read and ReadBatch must not be interleaved on one Source outside tests.
type Source struct {
	objects connectObjects
	// retransmit is the retransmit program variant Open selected from the
	// running kernel's BTF: retransmitV6 or retransmitV7.
	retransmit string
	links      []link.Link
	reader     ringReader
	wakeFD     int

	rec          ringbuf.Record
	decodeErrors atomic.Uint64

	deadlineMu     sync.Mutex
	callerDeadline time.Time

	censusOnce sync.Once
	censusCh   chan struct{}
	censusSt   censusState

	stopOnce  sync.Once
	closeOnce sync.Once
	stopErr   error
	// flushFailed is set by Stop when Flush returned an error; Close then
	// skips its drain, which would otherwise never see ErrFlushed.
	flushFailed bool
	closeErr    error
	drained     atomic.Bool
}

// attachSpec pairs a program with the description used in error messages.
// fentry, fexit, and tp_btf programs are all BPF_PROG_TYPE_TRACING and
// attach uniformly through link.AttachTracing.
type attachSpec struct {
	name    string
	program *ebpf.Program
}

// Retransmit program variants. The tcp_retransmit_skb tracepoint passes
// (sk, skb) up to v6.16 and (sk, skb, err) from upstream v6.17. v7 names the
// three-argument form, which every 7.0 kernel has.
const (
	retransmitV6 = "v6"
	retransmitV7 = "v7"
)

// attachSpecs returns the programs in the order Open attaches them. Only the
// retransmit program that was loaded is included.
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
	specs := []attachSpec{
		{name: "fexit/tcp_v4_connect", program: objects.PathpulseConnectExit},
		{name: "tp_btf/inet_sock_set_state", program: objects.PathpulseStateChange},
		{name: "tp_btf/inet_sock_set_state (second)", program: objects.PathpulseStateChangeB},
	}
	if objects.PathpulseRetransmit != nil {
		specs = append(specs, attachSpec{name: "tp_btf/tcp_retransmit_skb", program: objects.PathpulseRetransmit})
	}
	if objects.PathpulseRetransmitV7 != nil {
		specs = append(specs, attachSpec{name: "tp_btf/tcp_retransmit_skb (err)", program: objects.PathpulseRetransmitV7})
	}
	return append(specs,
		attachSpec{name: "fentry/tcp_v4_connect", program: objects.PathpulseConnectEntry})
}

// retransmitVariantForParams maps the parameter count of the kernel's
// btf_trace_tcp_retransmit_skb function prototype (which includes the leading
// void *) to a program variant.
func retransmitVariantForParams(n int) (string, error) {
	switch n {
	case 3:
		return retransmitV6, nil
	case 4:
		return retransmitV7, nil
	default:
		return "", fmt.Errorf("unsupported tcp_retransmit_skb tracepoint: %d parameters, want 3 or 4", n)
	}
}

// kernelRetransmitVariant reads the running kernel's BTF to pick the
// retransmit program. It deliberately does not rely on CO-RE type matching.
func kernelRetransmitVariant() (string, error) {
	kspec, err := btf.LoadKernelSpec()
	if err != nil {
		return "", fmt.Errorf("load kernel BTF: %w", err)
	}
	var td *btf.Typedef
	if err := kspec.TypeByName("btf_trace_tcp_retransmit_skb", &td); err != nil {
		return "", fmt.Errorf("find btf_trace_tcp_retransmit_skb: %w", err)
	}
	ptr, ok := td.Type.(*btf.Pointer)
	if !ok {
		return "", fmt.Errorf("btf_trace_tcp_retransmit_skb is %T, want a pointer", td.Type)
	}
	proto, ok := ptr.Target.(*btf.FuncProto)
	if !ok {
		return "", fmt.Errorf("btf_trace_tcp_retransmit_skb points to %T, want a function prototype", ptr.Target)
	}
	return retransmitVariantForParams(len(proto.Params))
}

// openOptions are for tests only; Open uses the zero value.
type openOptions struct {
	// faultDropOutcomeEveryN, when non-zero, makes the BPF program drop every
	// Nth emitted outcome without moving any counter.
	faultDropOutcomeEveryN uint32
	// onlyFirstStateChange attaches one of the two identical state-change
	// programs, to give the dual-program test a single-program baseline.
	onlyFirstStateChange bool
}

func Open() (*Source, error) {
	return open(openOptions{})
}

// loadObjects loads the collection with exactly one retransmit program. The
// generated loader cannot skip a program, so the collection is built from the
// spec directly and the loaded pieces are moved into the generated struct.
func loadObjects(opts openOptions) (connectObjects, string, error) {
	var objects connectObjects

	variant, err := kernelRetransmitVariant()
	if err != nil {
		return objects, "", err
	}

	spec, err := loadConnect()
	if err != nil {
		return objects, "", fmt.Errorf("load eBPF spec: %w", err)
	}
	if opts.faultDropOutcomeEveryN != 0 {
		v := spec.Variables[connectVarFaultDropOutcomeEveryN]
		if v == nil {
			return objects, "", errors.New("fault knob variable missing from eBPF object")
		}
		if err := v.Set(opts.faultDropOutcomeEveryN); err != nil {
			return objects, "", fmt.Errorf("set fault knob: %w", err)
		}
	}
	if variant == retransmitV7 {
		delete(spec.Programs, connectProgPathpulseRetransmit)
	} else {
		delete(spec.Programs, connectProgPathpulseRetransmitV7)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return objects, "", fmt.Errorf("load eBPF objects: %w", err)
	}
	defer coll.Close()

	prog := func(name string) *ebpf.Program {
		p := coll.Programs[name]
		delete(coll.Programs, name)
		return p
	}
	m := func(name string) *ebpf.Map {
		x := coll.Maps[name]
		delete(coll.Maps, name)
		return x
	}
	objects.Connections = m(connectMapConnections)
	objects.Events = m(connectMapEvents)
	objects.Stats = m(connectMapStats)
	objects.PathpulseConnectEntry = prog(connectProgPathpulseConnectEntry)
	objects.PathpulseConnectExit = prog(connectProgPathpulseConnectExit)
	objects.PathpulseStateChange = prog(connectProgPathpulseStateChange)
	objects.PathpulseStateChangeB = prog(connectProgPathpulseStateChangeB)
	objects.PathpulseRetransmit = prog(connectProgPathpulseRetransmit)
	objects.PathpulseRetransmitV7 = prog(connectProgPathpulseRetransmitV7)
	return objects, variant, nil
}

func open(opts openOptions) (*Source, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("raise memlock limit: %w", err)
	}

	objects, variant, err := loadObjects(opts)
	if err != nil {
		return nil, err
	}

	reader, err := ringbuf.NewReader(objects.Events)
	if err != nil {
		_ = objects.Close()
		return nil, fmt.Errorf("open event ring buffer: %w", err)
	}

	// Created before any program attaches so fentry stays the last thing to
	// go live and no error path has to detach because of it.
	wakeFD, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		_ = reader.Close()
		_ = objects.Close()
		return nil, fmt.Errorf("create wake eventfd: %w", err)
	}

	specs := attachSpecs(&objects)
	if opts.onlyFirstStateChange {
		specs = slices.DeleteFunc(specs, func(a attachSpec) bool {
			return a.program == objects.PathpulseStateChangeB
		})
	}

	links := make([]link.Link, 0, len(specs))
	for _, spec := range specs {
		attached, err := link.AttachTracing(link.TracingOptions{Program: spec.program})
		if err != nil {
			for i := len(links) - 1; i >= 0; i-- {
				_ = links[i].Close()
			}
			_ = unix.Close(wakeFD)
			_ = reader.Close()
			_ = objects.Close()
			return nil, fmt.Errorf("attach %s: %w", spec.name, err)
		}
		links = append(links, attached)
	}

	return &Source{
		objects:    objects,
		retransmit: variant,
		links:      links,
		reader:     reader,
		wakeFD:     wakeFD,
	}, nil
}

// RetransmitVariant reports which tcp_retransmit_skb program Open loaded:
// "v6" for the (sk, skb) tracepoint or "v7" for the one with a trailing err.
func (s *Source) RetransmitVariant() string {
	return s.retransmit
}

// MaxRecords is a conservative upper bound on the number of records the ring
// can hold, used to size drain batches. It uses the smaller of the two event
// sizes plus the 8-byte ring record header, each record rounded up to 8.
//
// Every reserve site in connect.bpf.c uses struct event_v2 (80 bytes, so the
// real capacity is BufferSize/88). A smaller record type added later would
// break this bound.
func (s *Source) MaxRecords() int {
	return maxRecords(ringBufferSize)
}

// ringBufferSize matches max_entries of the events map in connect.bpf.c.
const ringBufferSize = 1 << 20

func maxRecords(bufferSize int) int {
	minEvent := min(EventV1Size, EventV2Size)
	return bufferSize / ((minEvent+7)&^7 + 8)
}

// Read waits for and decodes one record. After Stop, it drains records that
// were committed before the detach and eventually returns ErrDrained.
//
// Read honors the deadline last passed to SetDeadline. Do not interleave Read
// with ReadBatch outside tests.
func (s *Source) Read() (Event, error) {
	if s.drained.Load() {
		return Event{}, ErrDrained
	}
	for {
		deadline := s.getDeadline()
		s.reader.SetDeadline(deadline)
		var rec ringbuf.Record
		err := s.reader.ReadInto(&rec)
		if errors.Is(err, ringbuf.ErrFlushed) {
			s.drained.Store(true)
			return Event{}, ErrDrained
		}
		if errors.Is(err, os.ErrDeadlineExceeded) && (deadline.IsZero() || time.Now().Before(deadline)) {
			// The cilium reader latches DeadlineExceeded when a past-deadline
			// ReadBatch wait saw nothing and records arrived afterwards. It
			// is not ours: the latch is consumed by this return, so retrying
			// waits on the caller's real deadline.
			continue
		}
		if err != nil {
			return Event{}, fmt.Errorf("read event ring buffer: %w", err)
		}

		event, err := DecodeEvent(rec.RawSample)
		if err != nil {
			return Event{}, fmt.Errorf("decode kernel event: %w", err)
		}
		return event, nil
	}
}

func (s *Source) getDeadline() time.Time {
	s.deadlineMu.Lock()
	defer s.deadlineMu.Unlock()
	return s.callerDeadline
}

// SetDeadline bounds the next Read. It is mainly useful for integration tests.
func (s *Source) SetDeadline(deadline time.Time) {
	s.deadlineMu.Lock()
	s.callerDeadline = deadline
	s.deadlineMu.Unlock()
	s.reader.SetDeadline(deadline)
}

// DecodeErrors returns how many ring records ReadBatch skipped because they
// did not decode.
func (s *Source) DecodeErrors() uint64 {
	return s.decodeErrors.Load()
}

// ReadBatch appends decoded events to dst[:0] without ever blocking, until the
// ring is empty or the batch reaches cap(dst). It returns an empty non-nil
// batch and a nil error when the ring is empty. dst must have nonzero capacity.
//
// ErrDrained is returned only together with an empty batch, after Stop has
// flushed the ring and every committed record was returned. If records were
// consumed in the same call, they are returned with a nil error and the next
// call reports ErrDrained without touching the reader.
//
// On any other error after some records were already consumed, ReadBatch
// returns those records together with the error; consumed records are never
// dropped. Records that fail to decode are skipped and counted in DecodeErrors.
//
// Each Event is fully copied out of the ring record, so reusing the record
// and the returned batch's backing array between calls is safe only if the
// caller is done with the previous batch.
func (s *Source) ReadBatch(dst []Event) ([]Event, error) {
	if cap(dst) == 0 {
		return nil, errors.New("read event batch: dst has zero capacity")
	}
	if s.drained.Load() {
		return nil, ErrDrained
	}
	batch := dst[:0]
	s.reader.SetDeadline(pastDeadline)
	for len(batch) < cap(batch) {
		err := s.reader.ReadInto(&s.rec)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
		if errors.Is(err, ringbuf.ErrFlushed) {
			s.drained.Store(true)
			if len(batch) == 0 {
				return nil, ErrDrained
			}
			break
		}
		if err != nil {
			err = fmt.Errorf("read event ring buffer: %w", err)
			if len(batch) == 0 {
				return nil, err
			}
			return batch, err
		}
		event, err := DecodeEvent(s.rec.RawSample)
		if err != nil {
			s.decodeErrors.Add(1)
			continue
		}
		batch = append(batch, event)
	}
	return batch, nil
}

// WaitReady blocks until the ring buffer has data or Wake is called. It never
// consumes a ring record. A pending wake is cleared before returning.
//
// The ring fd is level-triggered for poll, so data that arrived before the
// call returns immediately.
func (s *Source) WaitReady() error {
	fds := []unix.PollFd{
		{Fd: int32(s.objects.Events.FD()), Events: unix.POLLIN},
		{Fd: int32(s.wakeFD), Events: unix.POLLIN},
	}
	for {
		_, err := unix.Poll(fds, -1)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("poll event ring buffer: %w", err)
		}
		break
	}
	if fds[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
		return fmt.Errorf("poll event ring buffer: revents 0x%x", fds[0].Revents)
	}
	if fds[1].Revents&unix.POLLNVAL != 0 {
		return errors.New("poll wake eventfd: invalid fd")
	}
	if fds[1].Revents&unix.POLLIN != 0 {
		var buf [8]byte
		if _, err := unix.Read(s.wakeFD, buf[:]); err != nil && !errors.Is(err, unix.EAGAIN) {
			return fmt.Errorf("reset wake eventfd: %w", err)
		}
	}
	return nil
}

// Wake unblocks a WaitReady. Do not call it after Close.
func (s *Source) Wake() error {
	one := [8]byte{1}
	if _, err := unix.Write(s.wakeFD, one[:]); err != nil && !errors.Is(err, unix.EAGAIN) {
		return fmt.Errorf("write wake eventfd: %w", err)
	}
	return nil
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
				s.flushFailed = true
				errs = append(errs, fmt.Errorf("flush event ring buffer: %w", err))
			}
		}
		if err := s.Wake(); err != nil {
			errs = append(errs, err)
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

// loadedPrograms lists the loaded programs under the short names the stats
// keys use. Only one retransmit program is loaded; it reports as "retransmit".
func (s *Source) loadedPrograms() []namedProgram {
	return []namedProgram{
		{"connect_entry", s.objects.PathpulseConnectEntry},
		{"connect_exit", s.objects.PathpulseConnectExit},
		{"state_change", s.objects.PathpulseStateChange},
		{"state_change_b", s.objects.PathpulseStateChangeB},
		{"retransmit", cmpOr(s.objects.PathpulseRetransmit, s.objects.PathpulseRetransmitV7)},
	}
}

type namedProgram struct {
	name    string
	program *ebpf.Program
}

// ReadRecursionMisses returns, per attached program, how many times the kernel
// skipped running it because the same program was already active on that CPU
// (for example an interrupt nesting inside it, or, under full preemption,
// another task preempted inside it). A skipped fentry
// loses that connect entirely; a skipped fexit or set_state hook can leave a
// metadata entry behind. There are two identical state-change programs
// (state_change and state_change_b); a close is lost only if both are skipped.
// Keys are unprefixed, like ReadStats. The kernel counts
// these skips even when bpf_stats_enabled is 0.
func (s *Source) ReadRecursionMisses() (map[string]uint64, error) {
	programs := s.loadedPrograms()
	result := make(map[string]uint64, len(programs))
	for _, p := range programs {
		if p.program == nil {
			continue
		}
		stats, err := p.program.Stats()
		if err != nil {
			return nil, fmt.Errorf("read recursion misses of %s: %w", p.name, err)
		}
		result["recursion_misses_"+p.name] = stats.RecursionMisses
	}
	return result, nil
}

const bpfStatsEnabledPath = "/proc/sys/kernel/bpf_stats_enabled"

// ReadRunStats returns each program's cumulative run time and run count, keyed
// run_time_ns_<program> and run_cnt_<program>, and whether the kernel is
// collecting them. The kernel keeps these only while
// kernel.bpf_stats_enabled is 1; with it off both stay 0, which is not the
// same as the program never having run.
func (s *Source) ReadRunStats() (map[string]uint64, bool, error) {
	raw, err := os.ReadFile(bpfStatsEnabledPath)
	if err != nil {
		return nil, false, fmt.Errorf("read %s: %w", bpfStatsEnabledPath, err)
	}
	enabled := len(raw) > 0 && raw[0] != '0'

	programs := s.loadedPrograms()
	result := make(map[string]uint64, 2*len(programs))
	for _, p := range programs {
		if p.program == nil {
			continue
		}
		stats, err := p.program.Stats()
		if err != nil {
			return nil, false, fmt.Errorf("read run stats of %s: %w", p.name, err)
		}
		result["run_time_ns_"+p.name] = uint64(stats.Runtime.Nanoseconds())
		result["run_cnt_"+p.name] = stats.RunCount
	}
	return result, enabled, nil
}

// KernelRetransmitVariant reports which retransmit program Open would load on
// this kernel ("v6" or "v7"), from the kernel's BTF alone.
func KernelRetransmitVariant() (string, error) {
	return kernelRetransmitVariant()
}

// cmpOr returns a if it is non-nil, otherwise b.
func cmpOr(a, b *ebpf.Program) *ebpf.Program {
	if a != nil {
		return a
	}
	return b
}

// Close is idempotent. Call it only after no other goroutine can be in Read,
// ReadBatch, or WaitReady.
//
// Close calls Stop first; stopOnce makes it wait for an in-flight Stop,
// including its Wake, so the eventfd is closed only after the last write to it.
// The defensive drain uses ReadBatch so a latched DeadlineExceeded in the
// cilium reader cannot leak into a later Read.
func (s *Source) Close() error {
	s.closeOnce.Do(func() {
		var errs []error
		if err := s.Stop(); err != nil {
			errs = append(errs, err)
		}

		if s.reader != nil && !s.drained.Load() && !s.flushFailed {
			dst := make([]Event, 0, 256)
			for {
				_, err := s.ReadBatch(dst)
				if errors.Is(err, ErrDrained) {
					break
				}
				if err != nil {
					errs = append(errs, err)
					break
				}
			}
		}
		if s.wakeFD >= 0 {
			if err := unix.Close(s.wakeFD); err != nil {
				errs = append(errs, fmt.Errorf("close wake eventfd: %w", err))
			}
			s.wakeFD = -1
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

// censusSem returns the one-slot semaphore that serializes Census calls.
func (s *Source) censusSem() chan struct{} {
	s.censusOnce.Do(func() { s.censusCh = make(chan struct{}, 1) })
	return s.censusCh
}
