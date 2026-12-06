package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeLoad advances its counters on a fast ticker while started. Each tick
// is 10 attempts; errEach of them fail, preEach of those before connect.
//
// A fixed-rate fakeLoad (rate > 0) is paced by the host's virtual clock
// instead: its counters are rate x virtual time since Start, so a window of
// Steady virtual time holds exactly rate x Steady attempts whatever the real
// scheduling did. With errors it counts whole 10-attempt ticks.
type fakeLoad struct {
	h        *fakeHost
	rate     int
	vstart   time.Time
	attempts atomic.Uint64
	errs     atomic.Uint64
	pre      atomic.Uint64
	errEach  uint64
	step     uint64 // attempts per tick; 0 means 10
	preEach  uint64
	wg       sync.WaitGroup
	// stopped freezes a fixed-rate load's counters at its stop, as a real
	// generator's are once it has stopped.
	stopped atomic.Bool
}

// vsync sets the counters to the fixed rate's count at the virtual now.
func (l *fakeLoad) vsync() {
	ns := uint64(l.h.vNow().Sub(l.vstart).Nanoseconds())
	att := uint64(l.rate) * ns / 1e9
	if l.errEach > 0 || l.preEach > 0 {
		att -= att % 10
	}
	l.attempts.Store(att)
	l.errs.Store(att / 10 * l.errEach)
	l.pre.Store(att / 10 * l.preEach)
}

func (l *fakeLoad) Start(ctx context.Context) func() {
	runCtx, cancel := context.WithCancel(ctx)
	if l.rate > 0 {
		l.vstart = l.h.vNow()
		var once sync.Once
		return func() {
			once.Do(func() {
				l.vsync()
				l.stopped.Store(true)
				cancel()
				l.h.logf("stop-load")
			})
		}
	}
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		t := time.NewTicker(time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-t.C:
				l.attempts.Add(l.tick())
				l.errs.Add(l.errEach)
				l.pre.Add(l.preEach)
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			l.wg.Wait()
			l.h.logf("stop-load")
		})
	}
}

func (l *fakeLoad) Wait(time.Duration) bool { return true }

func (l *fakeLoad) Snapshot() loadCounts {
	l.h.logf("load")
	if l.rate > 0 && !l.stopped.Load() {
		l.vsync()
	}
	return loadCounts{Attempts: l.attempts.Load(), Errors: l.errs.Load(), Preconnect: l.pre.Load(), ConnectCalls: l.attempts.Load() - l.pre.Load()}
}

type fakeHandle struct {
	h      *fakeHost
	srv    *httptest.Server
	exited chan struct{}
	once   sync.Once
}

func (f *fakeHandle) PID() int                { return 4242 }
func (f *fakeHandle) Exited() <-chan struct{} { return f.exited }

func (f *fakeHandle) end() { f.once.Do(func() { close(f.exited); f.srv.Close() }) }

func (f *fakeHandle) Stop(time.Duration) error {
	f.h.logf("sigterm")
	f.end()
	return f.h.stopErr
}

func (f *fakeHandle) Kill() {
	f.h.mu.Lock()
	f.h.killed++
	f.h.mu.Unlock()
	f.end()
}

// fakeHost is the host the arm sequence runs against.
type fakeHost struct {
	t  *testing.T
	mu sync.Mutex

	log []string

	tw           []uint64
	sockstatRead int
	onSockstat   func(n int)

	// overflow is the TCPTimeWaitOverflow counter served by /proc/net/netstat,
	// one value per read (the last repeats); empty serves no netstat file.
	overflow []uint64
	// twRecycled and twKilled are the TWRecycled and TWKilled counters, indexed by
	// the same read; a missing entry serves 0.
	twRecycled, twKilled []uint64
	overflowRead         int
	// bootID is served at the boot id path; empty serves no file.
	bootID string
	// files are extra files served by path (the sysctls); newFakeHost sets
	// tcp_max_tw_buckets high enough for a 1000/s fixed load.
	files map[string]string

	bpfStats  string
	procs     []int
	progs     []string
	root      bool
	attached  bool
	notReady  bool
	startErr  error
	stopErr   error
	sysScript []cpuTimes
	sysI      int
	sysAuto   cpuTimes
	loadErr   uint64
	preErr    uint64

	vclock  time.Time
	pending *httptest.Server
	load    *fakeLoad
	started int
	killed  int
	spec    daemonSpec
}

func newFakeHost(t *testing.T) *fakeHost {
	t.Helper()
	return &fakeHost{
		t: t, tw: []uint64{0}, overflow: []uint64{0}, bpfStats: "0\n", root: true, attached: true,
		files: map[string]string{tcpMaxTWBucketsPath: "131072\n", clocksourcePath: "tsc\n"},
	}
}

func (h *fakeHost) logf(format string, args ...any) {
	h.mu.Lock()
	h.log = append(h.log, fmt.Sprintf(format, args...))
	h.mu.Unlock()
}

// vNow is the host's virtual clock: it moves only when a sleep is taken.
func (h *fakeHost) vNow() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.vclock.IsZero() {
		h.vclock = time.Unix(1_700_000_000, 0)
	}
	return h.vclock
}

func (h *fakeHost) vSleep(ctx context.Context, d time.Duration) error {
	h.vNow()
	h.mu.Lock()
	h.vclock = h.vclock.Add(d)
	h.mu.Unlock()
	return sleepCtx(ctx, d)
}

// vMono is the virtual clock as CLOCK_MONOTONIC ns.
func (h *fakeHost) vMono() uint64 { return uint64(h.vNow().UnixNano()) }

// vSleepOnly advances the virtual clock without waiting, and logs the sleep.
func (h *fakeHost) vSleepOnly(ctx context.Context, d time.Duration) error {
	h.vNow()
	h.mu.Lock()
	h.vclock = h.vclock.Add(d)
	h.mu.Unlock()
	h.logf("sleep %v", d)
	return ctx.Err()
}

func (h *fakeHost) logCopy() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.log...)
}

func (h *fakeHost) metrics() map[string]uint64 {
	var att uint64
	h.mu.Lock()
	l := h.load
	h.mu.Unlock()
	if l != nil && h.attached {
		att = l.attempts.Load() - l.pre.Load()
	}
	return map[string]uint64{
		"bpf_connect_started_emitted": att, "bpf_outcome_emitted": att, "bpf_retransmit_emitted": 0,
		"bpf_ring_reserve_failed": 0, "bpf_started_reserve_failed": 0, "bpf_outcome_dropped": 0, "go_queue_overflow": 0,
		"go_events_processed": 2 * att, "bpf_metadata_insert_ok": att, "bpf_metadata_insert_fail": 0,
		"go_decode_errors": 0, "go_ring_read_errors": 0, "go_edge_cardinality_overflow": 0,
		"bpf_recursion_misses_connect_entry": 0, "bpf_recursion_misses_connect_exit": 0,
		"bpf_recursion_misses_state_change": 0, "bpf_recursion_misses_state_change_b": 0, "bpf_recursion_misses_retransmit": 0,
		"go_recursion_read_errors": 0, "uptime_seconds": 100, "ring_poll_interval_ms": 1,
	}
}

func (h *fakeHost) env() *overheadEnv {
	h.t.Helper()
	return &overheadEnv{
		client: &http.Client{Timeout: 2 * time.Second},
		clkTck: 100,
		freeAddr: func() (string, error) {
			mux := http.NewServeMux()
			mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
				if h.notReady {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				_, _ = w.Write([]byte("ok\n"))
			})
			mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set(syncedHeader, "1")
				_ = json.NewEncoder(w).Encode(h.metrics())
			})
			srv := httptest.NewServer(mux)
			h.mu.Lock()
			h.pending = srv
			h.mu.Unlock()
			return strings.TrimPrefix(srv.URL, "http://"), nil
		},
		start: func(spec daemonSpec) (daemonHandle, error) {
			h.logf("start")
			h.mu.Lock()
			defer h.mu.Unlock()
			h.started++
			h.spec = spec
			if h.startErr != nil {
				h.pending.Close()
				return nil, h.startErr
			}
			return &fakeHandle{h: h, srv: h.pending, exited: make(chan struct{})}, nil
		},
		identityOK: func(c *http.Client, base string, _ int, _ int64) (map[string]uint64, error) {
			return fetchMetrics(c, base)
		},
		readFile: func(path string) ([]byte, error) {
			switch path {
			case bpfStatsEnabledAt:
				return []byte(h.bpfStats), nil
			case netstatPath:
				h.mu.Lock()
				defer h.mu.Unlock()
				if len(h.overflow) == 0 {
					return nil, fmt.Errorf("open %s: %w", path, os.ErrNotExist)
				}
				i := min(h.overflowRead, len(h.overflow)-1)
				at := func(s []uint64) uint64 {
					if i < len(s) {
						return s[i]
					}
					return 0
				}
				h.overflowRead++
				return []byte(fmt.Sprintf("TcpExt: SyncookiesSent %s ListenDrops %s %s\nTcpExt: 0 %d 7 %d %d\n",
					counterTWOverflow, counterTWRecycled, counterTWKilled, h.overflow[i], at(h.twRecycled), at(h.twKilled))), nil
			case bootIDPath:
				h.mu.Lock()
				defer h.mu.Unlock()
				if h.bootID == "" {
					return nil, fmt.Errorf("open %s: %w", path, os.ErrNotExist)
				}
				return []byte(h.bootID + "\n"), nil
			case sockstatPath:
				h.mu.Lock()
				h.sockstatRead++
				n := h.sockstatRead
				i := n - 1
				if i >= len(h.tw) {
					i = len(h.tw) - 1
				}
				tw := h.tw[i]
				hook := h.onSockstat
				h.mu.Unlock()
				if hook != nil {
					hook(n)
				}
				return []byte(fmt.Sprintf("sockets: used 10\nTCP: inuse 3 orphan 0 tw %d alloc 4 mem 1\n", tw)), nil
			}
			h.mu.Lock()
			v, ok := h.files[path]
			h.mu.Unlock()
			if ok {
				return []byte(v), nil
			}
			return nil, fmt.Errorf("unexpected read %s", path)
		},
		procs:    func() ([]int, error) { return h.procs, nil },
		bpfProgs: func() ([]string, error) { return h.progs, nil },
		isRoot:   func() bool { return h.root },
		sysStat: func() (cpuTimes, error) {
			h.logf("sys")
			h.mu.Lock()
			defer h.mu.Unlock()
			if h.sysScript != nil {
				if h.sysI >= len(h.sysScript) {
					return cpuTimes{}, errors.New("sys script exhausted")
				}
				h.sysI++
				return h.sysScript[h.sysI-1], nil
			}
			h.sysAuto = addCPU(h.sysAuto, cpuTimes{User: 10, System: 5, Idle: 100})
			return h.sysAuto, nil
		},
		selfStat: func() (procStat, error) {
			h.logf("self")
			return procStat{Comm: "pathpulse-bench", UtimeTicks: int64(h.nextTick()) * 3, StartTimeTicks: 7}, nil
		},
		pidStat: func(int) (procStat, error) {
			h.logf("agent")
			return procStat{Comm: "pathpulse", UtimeTicks: int64(h.nextTick()) * 2, StartTimeTicks: 9}, nil
		},
		status: func(int) (statusMem, error) {
			h.logf("status")
			return statusMem{VmRSSBytes: 1 << 20, VmHWMBytes: 2 << 20}, nil
		},
		bpfMem: func(int) (uint64, string, string) { return 4096, "fdinfo", "" },
		buildInfo: func(string) (*debug.BuildInfo, error) {
			return &debug.BuildInfo{GoVersion: "go-test", Settings: []debug.BuildSetting{
				{Key: "vcs.revision", Value: "abc123"}, {Key: "vcs.modified", Value: "false"},
			}}, nil
		},
		newLoad: func(spec loadSpec, _ string) (loadGen, error) {
			l := &fakeLoad{h: h, errEach: h.loadErr, preEach: h.preErr}
			if spec.Kind != loadClosed {
				l.rate = spec.Rate
			}
			h.mu.Lock()
			h.load = l
			h.mu.Unlock()
			return l, nil
		},
		sleep:   h.vSleep,
		now:     h.vNow,
		tempDir: func() (string, error) { return h.t.TempDir(), nil },
	}
}

var tickCounter atomic.Int64

func (h *fakeHost) nextTick() int64 { return tickCounter.Add(1) }

func addCPU(a, b cpuTimes) cpuTimes {
	a.User += b.User
	a.System += b.System
	a.Idle += b.Idle
	a.Steal += b.Steal
	a.Total = a.User + a.Nice + a.System + a.Idle + a.Iowait + a.Irq + a.Softirq + a.Steal
	return a
}

func cpuWith(user, system, idle, steal uint64) cpuTimes {
	return addCPU(cpuTimes{}, cpuTimes{User: user, System: system, Idle: idle, Steal: steal})
}

// fastWaits shortens every wait the arm sequence has.
func fastWaits(t *testing.T) {
	t.Helper()
	save := []any{settlePoll, preCheckGrace, preCheckPoll, readyLimit, readyPoll, daemonStopLimit, dialWaitLimit, drainInterval, drainLimit}
	settlePoll, preCheckGrace, preCheckPoll = 5*time.Millisecond, 20*time.Millisecond, 5*time.Millisecond
	readyLimit, readyPoll, daemonStopLimit, dialWaitLimit = 100*time.Millisecond, 5*time.Millisecond, time.Second, time.Second
	drainInterval, drainLimit = 20*time.Millisecond, time.Second
	t.Cleanup(func() {
		settlePoll, preCheckGrace, preCheckPoll = save[0].(time.Duration), save[1].(time.Duration), save[2].(time.Duration)
		readyLimit, readyPoll, daemonStopLimit, dialWaitLimit = save[3].(time.Duration), save[4].(time.Duration), save[5].(time.Duration), save[6].(time.Duration)
		drainInterval, drainLimit = save[7].(time.Duration), save[8].(time.Duration)
	})
}

func testOverheadConfig(t *testing.T, mode string) overheadConfig {
	t.Helper()
	return overheadConfig{
		AgentBin:      "/x/pathpulse",
		Mode:          mode,
		Load:          loadSpec{Kind: "fixed", Rate: 1000},
		Blocks:        2,
		Seed:          1,
		SeedSource:    seedExplicit,
		Warmup:        5 * time.Millisecond,
		Steady:        30 * time.Millisecond,
		SettleTW:      10,
		SettleMax:     50 * time.Millisecond,
		StealLimitPct: 5,
		Out:           t.TempDir() + "/overhead.json",
		LedgerPath:    t.TempDir() + "/ledger.jsonl",
		ClkTck:        100,
		Provenance:    provenance{Host: hostInfo{MachineID: "test-machine"}},
	}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func fakeHostBuildInfo(string) (*debug.BuildInfo, error) {
	return &debug.BuildInfo{GoVersion: "go-test", Settings: []debug.BuildSetting{
		{Key: "vcs.revision", Value: "abc123"}, {Key: "vcs.modified", Value: "false"},
	}}, nil
}

func (l *fakeLoad) tick() uint64 {
	if l.step == 0 {
		return 10
	}
	return l.step
}

// withTSC serves tsc as the clocksource and read for every other path.
func withTSC(read func(string) ([]byte, error)) func(string) ([]byte, error) {
	return func(name string) ([]byte, error) {
		if name == clocksourcePath {
			return []byte("tsc\n"), nil
		}
		return read(name)
	}
}
