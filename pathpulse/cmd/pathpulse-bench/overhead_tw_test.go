package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestProtocolMinTWBuckets(t *testing.T) {
	for _, tt := range []struct {
		rate int
		want uint64
	}{{1000, 120000}, {200, 24000}, {1, 120}} {
		if got := protocolMinTWBuckets(tt.rate); got != tt.want {
			t.Errorf("protocolMinTWBuckets(%d) = %d, want %d", tt.rate, got, tt.want)
		}
	}
	p := protocolGateConstants()
	if p.SettleTW != 100 || p.SettleMaxSeconds != 90 {
		t.Errorf("protocol settle constants = %d, %v", p.SettleTW, p.SettleMaxSeconds)
	}
}

func TestRequireTWBuckets(t *testing.T) {
	read := func(content string, err error) func(string) ([]byte, error) {
		return func(path string) ([]byte, error) {
			if path != tcpMaxTWBucketsPath {
				t.Errorf("read %s", path)
			}
			return []byte(content), err
		}
	}
	tests := []struct {
		name    string
		read    func(string) ([]byte, error)
		settle  uint64
		wantErr string
	}{
		{"exactly the minimum", read("120000\n", nil), 100, ""},
		{"above the minimum", read("131072\n", nil), 100, ""},
		{"one below the minimum", read("119999\n", nil), 100, "is 119999, below the 120000"},
		{"the WSL default", read("32768\n", nil), 100, "below the 120000"},
		{"unreadable", read("", errors.New("no such file")), 100, "unreadable"},
		{"not a number", read("lots\n", nil), 100, "unreadable"},
		{"empty", read("\n", nil), 100, "unreadable"},
		{"negative", read("-1\n", nil), 100, "unreadable"},
		{"settle equals the cap", read("120000\n", nil), 120000, "is not below net.ipv4.tcp_max_tw_buckets 120000"},
		{"settle above the cap", read("120000\n", nil), 130000, "never wait"},
		{"settle just below the cap", read("120000\n", nil), 119999, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := requireTWBuckets(tt.read, 1000, tt.settle)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want containing %q", err, tt.wantErr)
			}
			if tt.wantErr != "never wait" && !strings.Contains(err.Error(), "net.ipv4.tcp_max_tw_buckets") {
				t.Errorf("err %q does not name the sysctl", err)
			}
		})
	}
	// The message names the required value.
	if err := requireTWBuckets(read("1000\n", nil), 1000, 100); err == nil || !strings.Contains(err.Error(), "sysctl -w net.ipv4.tcp_max_tw_buckets=120000") {
		t.Errorf("err = %v, want the sysctl command with the required value", err)
	}
}

// A refused TIME_WAIT precondition stops the run before the ledger start line
// and before any arm, so the refused run spends nothing.
func TestRunOverheadRefusesBadTWBucketsBeforeLedgerAndArms(t *testing.T) {
	fastWaits(t)
	cases := []struct {
		name    string
		setup   func(h *fakeHost, cfg *overheadConfig)
		wantErr string
	}{
		{"low cap", func(h *fakeHost, _ *overheadConfig) { h.files[tcpMaxTWBucketsPath] = "32768\n" }, "below the 120000"},
		{"unreadable", func(h *fakeHost, _ *overheadConfig) { delete(h.files, tcpMaxTWBucketsPath) }, "unreadable"},
		{"settle at the cap", func(h *fakeHost, cfg *overheadConfig) { cfg.SettleTW = 131072 }, "is not below"},
		{"settle above the cap", func(h *fakeHost, cfg *overheadConfig) { cfg.SettleTW = 200000 }, "is not below"},
	}
	for _, mode := range []string{overheadOnOff, overheadAA} {
		for _, tc := range cases {
			t.Run(mode+" "+tc.name, func(t *testing.T) {
				h := newFakeHost(t)
				cfg := testOverheadConfig(t, mode)
				tc.setup(h, &cfg)
				_, err := runOverhead(context.Background(), h.env(), cfg)
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), "tcp_max_tw_buckets") {
					t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
				}
				if fileExists(cfg.LedgerPath) {
					t.Error("the ledger was created: the refused run spent a role")
				}
				if len(h.logCopy()) != 0 || h.started != 0 {
					t.Errorf("an arm ran: %v", h.logCopy())
				}
				if fileExists(cfg.Out) || fileExists(partialPath(cfg.Out)) {
					t.Error("a report was written")
				}
			})
		}
	}
}

// A closed load is not subject to the precondition: it overflows by design.
func TestClosedLoadIgnoresTWBucketsPrecondition(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.files[tcpMaxTWBucketsPath] = "32768\n"
	for range 4 {
		h.sysScript = append(h.sysScript, armScript(20)...)
	}
	cfg := closedCfg(t)
	cfg.SettleTW = 100000
	if _, err := runOverhead(context.Background(), h.env(), cfg); err != nil {
		t.Fatalf("closed load refused: %v", err)
	}
}

func TestTWOverflowCodeIsSideDependent(t *testing.T) {
	if reasonCause(codeTWOverflow, true) != causeAgent || reasonCause(codeTWOverflow, false) != causeEnvironment {
		t.Error("tw_overflow must be agent on an arm with the agent, environment otherwise")
	}
}

func deltaPtr(v uint64) *uint64 { return &v }

func TestFixedGatesTWOverflow(t *testing.T) {
	g := protocolGateConstants()
	on, off := gateArm("on", true, 1000), gateArm("off", false, 1000)
	on.TWOverflowDelta, off.TWOverflowDelta = deltaPtr(3), deltaPtr(1)
	got := blockGates([]armResult{on, off}, fixed1000, g)
	requireReason(t, got, codeTWOverflow, causeAgent)
	requireReason(t, got, codeTWOverflow, causeEnvironment)
	if len(got) != 2 {
		t.Errorf("reasons = %+v, want only the two tw_overflow reasons", got)
	}
	if status, _ := classifyReasons(got, []armResult{on, off}, 5); status != blockInvalid {
		t.Errorf("on-arm overflow: status = %s, want invalid", status)
	}

	// An off arm that overflowed alone is an environmental exclusion.
	on.TWOverflowDelta, off.TWOverflowDelta = deltaPtr(0), deltaPtr(2)
	got = blockGates([]armResult{on, off}, fixed1000, g)
	if len(got) != 1 {
		t.Fatalf("reasons = %+v", got)
	}
	requireReason(t, got, codeTWOverflow, causeEnvironment)
	if status, _ := classifyReasons(got, []armResult{on, off}, 5); status != blockExcludedEnvironment {
		t.Errorf("off-arm overflow: status = %s, want excluded_environment", status)
	}

	// An A/A arm has no agent either way.
	a, b := gateArm("a", false, 1000), gateArm("b", false, 1000)
	b.TWOverflowDelta = deltaPtr(1)
	requireReason(t, blockGates([]armResult{a, b}, fixed1000, g), codeTWOverflow, causeEnvironment)

	// No overflow, no reason.
	on.TWOverflowDelta, off.TWOverflowDelta = deltaPtr(0), deltaPtr(0)
	if got := blockGates([]armResult{on, off}, fixed1000, g); len(got) != 0 {
		t.Errorf("clean arms: %+v", got)
	}
}

func TestFixedGatesNilTWOverflowIsMissingInput(t *testing.T) {
	g := protocolGateConstants()
	for _, agent := range []bool{true, false} {
		a := gateArm("x", agent, 1000)
		a.TWOverflowDelta = nil
		a.TWOverflowNote = "unavailable: read /proc/net/netstat: gone"
		got := blockGates([]armResult{a}, fixed1000, g)
		if len(got) != 1 {
			t.Fatalf("agent %v: reasons = %+v", agent, got)
		}
		requireReason(t, got, codeGateInputsMissing, causeHarness)
		if !strings.Contains(got[0].Detail, "gone") {
			t.Errorf("detail %q does not carry the read failure", got[0].Detail)
		}
		if status, _ := classifyReasons(got, []armResult{a}, 5); status != blockInvalid {
			t.Errorf("status = %s, want invalid (harness)", status)
		}
	}
	// An arm that failed before its window is not gated at all.
	failed := armResult{Label: "off", InvalidReasons: []invalidReason{}}
	failed.invalidate(codeSettleLimit, "tw high")
	if got := blockGates([]armResult{failed}, fixed1000, g); len(got) != 0 {
		t.Errorf("arm without a window: %+v", got)
	}
}

func TestClosedLoadTWOverflowIsRecordedNotGated(t *testing.T) {
	g := protocolGateConstants()
	g.ClosedMaxIdlePct = 5
	closed := loadSpec{Kind: loadClosed, Workers: 4}
	for _, agent := range []bool{true, false} {
		a := gateArm("x", agent, 500)
		a.System.IdlePctOfTotal = 1
		a.TWOverflowDelta = deltaPtr(240000)
		if got := blockGates([]armResult{a}, closed, g); len(got) != 0 {
			t.Errorf("agent %v: closed load overflow gated: %+v", agent, got)
		}
		a.TWOverflowDelta = nil
		if got := blockGates([]armResult{a}, closed, g); len(got) != 0 {
			t.Errorf("agent %v: closed load nil delta gated: %+v", agent, got)
		}
	}
}

// Through runBlock: the on arm overflows, the off arm does not.
func TestRunBlockTWOverflowOnArmInvalidatesBlock(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.overflow = []uint64{0, 5}
	cfg := testOverheadConfig(t, overheadOnOff)
	cfg.RingPoll = "20ms"
	b, err := runBlock(context.Background(), h.env(), cfg, 0, [2]string{"on", "off"})
	if err != nil {
		t.Fatal(err)
	}
	if b.Status != blockInvalid {
		t.Fatalf("status = %s (%s), want invalid", b.Status, b.Reason)
	}
	requireReason(t, b.InvalidReasons, codeTWOverflow, causeAgent)
	if on := b.Arms[0]; on.TWOverflowDelta == nil || *on.TWOverflowDelta != 5 {
		t.Errorf("on delta = %v", on.TWOverflowDelta)
	}
}

func TestRunBlockUnreadableNetstatIsGateInputsMissing(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.overflow = nil
	b, err := runBlock(context.Background(), h.env(), testOverheadConfig(t, overheadAA), 0, [2]string{"a", "b"})
	if err != nil {
		t.Fatal(err)
	}
	if b.Status != blockInvalid {
		t.Fatalf("status = %s (%s), want invalid", b.Status, b.Reason)
	}
	requireReason(t, b.InvalidReasons, codeGateInputsMissing, causeHarness)
}

func TestParseTWRecycledAndKilled(t *testing.T) {
	in := "TcpExt: SyncookiesSent TWRecycled TWKilled TCPTimeWaitOverflow\nTcpExt: 1 11 22 33\n"
	for name, want := range map[string]uint64{counterTWRecycled: 11, counterTWKilled: 22, counterTWOverflow: 33} {
		if got, err := parseNetstatCounter(in, name); err != nil || got != want {
			t.Errorf("%s = %d, %v; want %d", name, got, err, want)
		}
	}
	if _, err := parseNetstatCounter("TcpExt: A\nTcpExt: 1\n", counterTWRecycled); err == nil {
		t.Error("a missing TWRecycled column parsed")
	}
}

func TestReadTWCountersIndependentFailures(t *testing.T) {
	// A kernel without TWRecycled still gives the other two counters.
	file := "TcpExt: TWKilled TCPTimeWaitOverflow\nTcpExt: 4 6\n"
	c := readTWCounters(func(string) ([]byte, error) { return []byte(file), nil })
	if c.overflow.err != nil || c.overflow.v != 6 || c.killed.err != nil || c.killed.v != 4 || c.recycled.err == nil {
		t.Errorf("counters = %+v", c)
	}
	gone := readTWCounters(func(string) ([]byte, error) { return nil, os.ErrNotExist })
	if gone.overflow.err == nil || gone.recycled.err == nil || gone.killed.err == nil {
		t.Errorf("unreadable file: %+v", gone)
	}
}

func TestTWDeltasRecord(t *testing.T) {
	serve := func(over, rec, kill uint64) func(string) ([]byte, error) {
		return func(string) ([]byte, error) {
			return []byte("TcpExt: TCPTimeWaitOverflow TWRecycled TWKilled\nTcpExt: " +
				strconv.FormatUint(over, 10) + " " + strconv.FormatUint(rec, 10) + " " + strconv.FormatUint(kill, 10) + "\n"), nil
		}
	}
	start := readTWCounters(serve(10, 100, 1000))
	var d twDeltas
	d.recordTWDeltas(serve(15, 130, 1000), start)
	if d.TWOverflowDelta == nil || *d.TWOverflowDelta != 5 || d.TWRecycledDelta == nil || *d.TWRecycledDelta != 30 ||
		d.TWKilledDelta == nil || *d.TWKilledDelta != 0 || d.TWOverflowNote != "" || d.TWRecycledNote != "" || d.TWKilledNote != "" {
		t.Errorf("deltas = %+v", d)
	}

	// One counter going backwards fails only that delta.
	d = twDeltas{}
	d.recordTWDeltas(serve(15, 50, 2000), start)
	if d.TWRecycledDelta != nil || !strings.HasPrefix(d.TWRecycledNote, "unavailable: ") || d.TWOverflowDelta == nil || d.TWKilledDelta == nil {
		t.Errorf("backwards recycled: %+v", d)
	}

	// An unreadable start fails all three, with notes.
	bad := readTWCounters(func(string) ([]byte, error) { return nil, os.ErrNotExist })
	d = twDeltas{}
	d.recordTWDeltas(serve(1, 1, 1), bad)
	if d.TWOverflowDelta != nil || d.TWRecycledDelta != nil || d.TWKilledDelta != nil ||
		d.TWOverflowNote == "" || d.TWRecycledNote == "" || d.TWKilledNote == "" {
		t.Errorf("unreadable start: %+v", d)
	}

	// The JSON carries null, not a missing field or zero, for a failed delta.
	data, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"tcp_tw_overflow_delta", "tcp_tw_recycled_delta", "tcp_tw_killed_delta"} {
		if v, ok := m[k]; !ok || v != nil {
			t.Errorf("%s = %v (present %v), want null", k, v, ok)
		}
	}
}

func TestArmRecordsRecycledAndKilledDeltas(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.overflow = []uint64{100, 100}
	h.twRecycled = []uint64{7, 19}
	h.twKilled = []uint64{2, 5}
	arm, err := runArm(context.Background(), h.env(), testOverheadConfig(t, overheadAA), 0, 0, "a")
	if err != nil || len(arm.InvalidReasons) != 0 {
		t.Fatalf("arm = %+v, %v", arm.InvalidReasons, err)
	}
	if arm.TWRecycledDelta == nil || *arm.TWRecycledDelta != 12 || arm.TWKilledDelta == nil || *arm.TWKilledDelta != 3 {
		t.Errorf("recycled %v killed %v, want 12 and 3", arm.TWRecycledDelta, arm.TWKilledDelta)
	}
	data, err := json.Marshal(arm)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if m["tcp_tw_recycled_delta"] != float64(12) || m["tcp_tw_killed_delta"] != float64(3) || m["tcp_tw_overflow_delta"] != float64(0) {
		t.Errorf("arm JSON = %v", m)
	}
}

// The recycled and killed deltas are diagnostics: a failed read neither gates
// nor invalidates.
func TestRecycledKilledFailuresAreNotGated(t *testing.T) {
	g := protocolGateConstants()
	a := gateArm("on", true, 1000)
	a.TWRecycledDelta, a.TWKilledDelta = nil, nil
	a.TWRecycledNote, a.TWKilledNote = "unavailable: x", "unavailable: y"
	if got := blockGates([]armResult{a}, fixed1000, g); len(got) != 0 {
		t.Errorf("reasons = %+v", got)
	}
	a.TWRecycledDelta, a.TWKilledDelta = deltaPtr(1<<40), deltaPtr(1<<40)
	if got := blockGates([]armResult{a}, fixed1000, g); len(got) != 0 {
		t.Errorf("large recycled/killed gated: %+v", got)
	}
}

func TestGatesRecordSettleConstants(t *testing.T) {
	cfg := overheadConfig{SettleTW: 50, SettleMax: 45 * time.Second}
	g := cfg.gates()
	if g.SettleTW != 50 || g.SettleMaxSeconds != 45 {
		t.Errorf("gates = %+v, want the used settle values", g)
	}
	if p := protocolGateConstants(); p.SettleTW != protocolSettleTW || p.SettleMaxSeconds != protocolMinSettleMax.Seconds() {
		t.Errorf("protocol gates = %+v", p)
	}
	// Collection does not refuse a short settle-max: a plumbing run may use one.
	if protocolMinSettleMax != 90*time.Second || protocolSettleTW != 100 {
		t.Errorf("protocol settle = %v / %d", protocolMinSettleMax, protocolSettleTW)
	}
}

func TestReportRecordsSettleGates(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	cfg := testOverheadConfig(t, overheadAA)
	if _, err := runOverhead(context.Background(), h.env(), cfg); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(cfg.Out)
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Gates         map[string]any `json:"gates"`
		ProtocolGates map[string]any `json:"protocol_gates"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if raw.Gates["settle_tw"] != float64(10) || raw.Gates["settle_max_seconds"] != cfg.SettleMax.Seconds() {
		t.Errorf("gates = %v, want the settle values the run used", raw.Gates)
	}
	if raw.ProtocolGates["settle_tw"] != float64(100) || raw.ProtocolGates["settle_max_seconds"] != float64(90) {
		t.Errorf("protocol_gates = %v", raw.ProtocolGates)
	}
}

func TestFinishProvenanceRereadsTCPSysctls(t *testing.T) {
	files := map[string]string{
		tcpMaxTWBucketsPath:  "131072\n",
		tcpTWReusePath:       "2\n",
		ipLocalPortRangePath: "32768\t60999\n",
		bootIDPath:           "boot-1\n",
	}
	src := provenanceSources{
		readFile: func(p string) ([]byte, error) {
			if v, ok := files[p]; ok {
				return []byte(v), nil
			}
			return nil, os.ErrNotExist
		},
		now: func() time.Time { return time.Unix(1_700_000_000, 0) },
	}
	p := provenance{Host: hostInfo{TCPMaxTWBuckets: "131072", TCPTWReuse: "2", IPLocalPortRange: "32768\t60999"}}
	finishProvenance(&p, src)
	h := p.Host
	if h.TCPMaxTWBucketsEnd != "131072" || h.TCPTWReuseEnd != "2" || h.IPLocalPortRangeEnd != "32768\t60999" {
		t.Errorf("end sysctls = %q %q %q", h.TCPMaxTWBucketsEnd, h.TCPTWReuseEnd, h.IPLocalPortRangeEnd)
	}

	// A sysctl changed during the run shows as a different end value.
	files[tcpMaxTWBucketsPath] = "1000\n"
	delete(files, tcpTWReusePath)
	finishProvenance(&p, src)
	if p.Host.TCPMaxTWBucketsEnd != "1000" || p.Host.TCPMaxTWBuckets != "131072" {
		t.Errorf("changed sysctl: start %q end %q", p.Host.TCPMaxTWBuckets, p.Host.TCPMaxTWBucketsEnd)
	}
	if !strings.HasPrefix(p.Host.TCPTWReuseEnd, "unavailable: ") {
		t.Errorf("unreadable end sysctl = %q, want unavailable", p.Host.TCPTWReuseEnd)
	}

	data, err := json.Marshal(p.Host)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"tcp_max_tw_buckets_end", "tcp_tw_reuse_end", "ip_local_port_range_end"} {
		if _, ok := m[k]; !ok {
			t.Errorf("host JSON lacks %s", k)
		}
	}
}

func TestRunOverheadRecordsSysctlsAtEnd(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.files[tcpTWReusePath] = "2\n"
	h.files[ipLocalPortRangePath] = "32768\t60999\n"
	cfg := testOverheadConfig(t, overheadAA)
	cfg.Provenance.Host.TCPMaxTWBuckets = "131072"
	// The cap changes after the precondition was checked, during the first arm.
	h.onSockstat = func(n int) {
		if n == 2 {
			h.mu.Lock()
			h.files[tcpMaxTWBucketsPath] = "131072\n"
			h.files[tcpTWReusePath] = "0\n"
			h.mu.Unlock()
		}
	}
	report, err := runOverhead(context.Background(), h.env(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	host := report.Provenance.Host
	if host.TCPMaxTWBucketsEnd != "131072" || host.TCPTWReuseEnd != "0" || host.IPLocalPortRangeEnd != "32768\t60999" {
		t.Errorf("end sysctls = %q %q %q", host.TCPMaxTWBucketsEnd, host.TCPTWReuseEnd, host.IPLocalPortRangeEnd)
	}
}

// --ledger is gone: every run appends to the machine ledger, so a peek run
// cannot leave no trace there.
func TestLedgerFlagIsRejected(t *testing.T) {
	useTempCommandLedger(t)
	for _, tt := range []struct {
		name string
		args []string
	}{
		{"overhead", []string{"overhead", "--agent-bin", "/x/pathpulse", "--steal-limit-pct", "5", "--ledger", "/var/tmp/x.jsonl"}},
		{"overhead = form", []string{"overhead", "--agent-bin", "/x/pathpulse", "--steal-limit-pct", "5", "--ledger=/var/tmp/x.jsonl"}},
		{"rate-sweep", []string{"rate-sweep", "--agent-pid", "1", "--ledger", "/var/tmp/x.jsonl"}},
		{"rate-sweep = form", []string{"rate-sweep", "--agent-pid", "1", "--ledger=/var/tmp/x.jsonl"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := run(context.Background(), tt.args)
			if err == nil || !strings.Contains(err.Error(), "flag provided but not defined: -ledger") {
				t.Fatalf("err = %v, want an unknown-flag error", err)
			}
			if fileExists(commandLedgerPath) {
				t.Error("a ledger was written")
			}
		})
	}
}

func TestCommandsLedgerToTheDefaultPath(t *testing.T) {
	if commandLedgerPath != defaultLedgerPath {
		t.Errorf("commandLedgerPath = %q, want %q", commandLedgerPath, defaultLedgerPath)
	}
}
