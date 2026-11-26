package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseLoadSpec(t *testing.T) {
	got, err := parseLoadSpec("fixed:1000")
	if err != nil || got != (loadSpec{Kind: "fixed", Rate: 1000}) || got.String() != "fixed:1000" {
		t.Fatalf("fixed:1000 = %+v, %v", got, err)
	}
	for in, want := range map[string]string{
		"closed:0":   "workers must be",
		"closed:1,2": "calibrate",
		"fixed:0":    "at least 1",
		"fixed:abc":  "at least 1",
		"fixed":      "want fixed:RATE or closed:W",
		"burst:5":    "unknown kind",
		"":           "want fixed:RATE or closed:W",
	} {
		if _, err := parseLoadSpec(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("parseLoadSpec(%q) err = %v, want containing %q", in, err, want)
		}
	}
}

func TestParseSockstatTW(t *testing.T) {
	ok := "sockets: used 5\nTCP: inuse 3 orphan 0 tw 17 alloc 4 mem 1\nUDP: inuse 1\n"
	if v, err := parseSockstatTW(ok); err != nil || v != 17 {
		t.Errorf("tw = %d, %v", v, err)
	}
	for _, in := range []string{"", "UDP: inuse 1\n", "TCP: inuse 3 orphan 0\n", "TCP: inuse 3 tw x\n"} {
		if _, err := parseSockstatTW(in); err == nil {
			t.Errorf("parseSockstatTW(%q) did not fail", in)
		}
	}
}

func TestComputeSysCPUAndProcSplit(t *testing.T) {
	pre, err := parseCPUStat("cpu 100 10 50 800 20 5 15 7 0 0\n")
	if err != nil {
		t.Fatal(err)
	}
	post, err := parseCPUStat("cpu 300 20 150 1500 40 15 35 17 0 0\n")
	if err != nil {
		t.Fatal(err)
	}
	sys, err := computeSysCPU(pre, post, 10*time.Second, 100)
	if err != nil {
		t.Fatal(err)
	}
	// busy = 200+10+100+10+20 = 340 ticks over 10 s x 100 Hz.
	if sys.BusyJiffies != 340 || sys.StealJiffies != 10 || sys.IowaitJiffies != 20 || sys.TotalJiffies != 1070 {
		t.Fatalf("jiffies = %+v", sys)
	}
	near := func(name string, got, want float64) {
		if math.Abs(got-want) > 1e-9 {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	near("busy pct", sys.BusyPct, 34)
	near("steal pct", sys.StealPct, 1)
	near("iowait pct", sys.IowaitPct, 2)
	near("steal of total", sys.StealPctOfTotal, 1000.0/1070)

	selfPre, selfPost := procStat{UtimeTicks: 10, StimeTicks: 5, StartTimeTicks: 1}, procStat{UtimeTicks: 90, StimeTicks: 45, StartTimeTicks: 1}
	agPre, agPost := procStat{UtimeTicks: 0, StimeTicks: 0, StartTimeTicks: 2}, procStat{UtimeTicks: 40, StimeTicks: 20, StartTimeTicks: 2}
	// The fixture's workload delta is 120 ticks, the agent's 60.
	p, err := computeProcCPU(sys, selfPre, selfPost, &agPre, &agPost, 100)
	if err != nil {
		t.Fatal(err)
	}
	if p.WorkloadTicks != 120 || p.AgentTicks != 60 || p.RemainderTicks != 160 || !p.AgentPresent {
		t.Fatalf("proc = %+v", p)
	}
	near("workload pct", p.WorkloadPct, 12)
	near("agent pct", p.AgentPct, 6)
	near("remainder pct", p.RemainderPct, 16)

	off, err := computeProcCPU(sys, selfPre, selfPost, nil, nil, 100)
	if err != nil || off.AgentPresent || off.AgentTicks != 0 || off.RemainderTicks != 220 {
		t.Fatalf("off proc = %+v, %v", off, err)
	}
	if _, err := computeProcCPU(sys, selfPre, selfPost, &agPre, nil, 100); err == nil {
		t.Error("agent stat at one edge only did not fail")
	}
	restarted := agPost
	restarted.StartTimeTicks = 3
	if _, err := computeProcCPU(sys, selfPre, selfPost, &agPre, &restarted, 100); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Errorf("agent restart err = %v", err)
	}

	us, err := computeUS(sys)
	if err != nil {
		t.Fatal(err)
	}
	near("us per success", us, 3400)

	if _, err := computeSysCPU(post, pre, time.Second, 100); err == nil {
		t.Error("counters going down did not fail")
	}
	if _, err := computeSysCPU(pre, pre, time.Second, 100); err == nil || !strings.Contains(err.Error(), "no CPU time") {
		t.Errorf("no elapsed time err = %v", err)
	}
	if _, err := computeSysCPU(pre, post, 0, 100); err == nil {
		t.Error("zero window did not fail")
	}
	if _, err := cpuMicrosPerSuccess(10, 100, 0); err == nil {
		t.Error("zero successes did not fail")
	}
}

func computeUS(sys sysCPU) (float64, error) { return cpuMicrosPerSuccess(sys.BusyJiffies, 100, 1000) }

func TestComputeTreatment(t *testing.T) {
	m := func(ok, fail uint64) map[string]uint64 {
		return map[string]uint64{"bpf_metadata_insert_ok": ok, "bpf_metadata_insert_fail": fail,
			"bpf_connect_started_emitted": ok + fail, "bpf_started_reserve_failed": 0}
	}
	// runs builds a bracket by fentry run counts alone, with no inserts.
	runs := func(started, reserveFailed uint64) map[string]uint64 {
		return map[string]uint64{"bpf_metadata_insert_ok": 0, "bpf_metadata_insert_fail": 0,
			"bpf_connect_started_emitted": started, "bpf_started_reserve_failed": reserveFailed}
	}
	tests := []struct {
		name               string
		pre, post          map[string]uint64
		attempts, preconn  uint64
		wantPass, wantWarn bool
		wantErr            bool
	}{
		{name: "pass", pre: m(5, 0), post: m(1005, 0), attempts: 1000, wantPass: true},
		{name: "pass net of preconnect", pre: m(0, 0), post: m(990, 0), attempts: 1000, preconn: 10, wantPass: true},
		{name: "fail short", pre: m(0, 0), post: m(900, 0), attempts: 1000},
		{name: "detached agent saw nothing", pre: m(0, 0), post: m(0, 0), attempts: 1000},
		{name: "insert_fail counts and warns", pre: m(0, 0), post: m(990, 10), attempts: 1000, wantPass: true, wantWarn: true},
		{name: "no dial reached connect", pre: m(0, 0), post: m(0, 0), attempts: 5, preconn: 5},
		{name: "reserve failures are fentry runs", pre: runs(0, 0), post: runs(600, 400), attempts: 1000, wantPass: true},
		{name: "inserts without fentry runs do not pass", pre: runs(0, 0), post: map[string]uint64{"bpf_metadata_insert_ok": 1000, "bpf_metadata_insert_fail": 0, "bpf_connect_started_emitted": 0, "bpf_started_reserve_failed": 0}, attempts: 1000},
		{name: "missing started_reserve_failed", pre: map[string]uint64{"bpf_metadata_insert_ok": 0, "bpf_metadata_insert_fail": 0, "bpf_connect_started_emitted": 0}, post: m(1, 0), attempts: 1, wantErr: true},
		{name: "preconnect above attempts", pre: m(0, 0), post: m(0, 0), attempts: 5, preconn: 6, wantErr: true},
		{name: "counter went down", pre: m(10, 0), post: m(5, 0), attempts: 1, wantErr: true},
		{name: "missing key", pre: map[string]uint64{}, post: m(1, 0), attempts: 1, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := computeTreatment(tt.pre, tt.post, tt.attempts, tt.preconn)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v", err)
			}
			if err != nil {
				return
			}
			if got.Pass != tt.wantPass || got.InsertFailWarning != tt.wantWarn {
				t.Errorf("treatment = %+v", got)
			}
			if !got.Pass && got.Reason == "" {
				t.Error("failed check has no reason")
			}
		})
	}
}

func TestPreChecks(t *testing.T) {
	fastWaits(t)
	tests := []struct {
		name string
		set  func(h *fakeHost)
		want string
	}{
		{"bpf_stats enabled", func(h *fakeHost) { h.bpfStats = "1\n" }, "bpf_stats_enabled"},
		{"pathpulse process present", func(h *fakeHost) { h.procs = []int{99} }, "comm \"pathpulse\""},
		{"pathpulse program loaded", func(h *fakeHost) { h.progs = []string{"other", "pathpulse_connect_e"} }, "pathpulse_"},
		{"not root", func(h *fakeHost) { h.root = false }, "needs root"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newFakeHost(t)
			tt.set(h)
			_, err := runArm(context.Background(), h.env(), testOverheadConfig(t, overheadOnOff), 0, 0, "off")
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want containing %q", err, tt.want)
			}
			if h.started != 0 {
				t.Error("a daemon was started after a refused pre-check")
			}
		})
	}
}

func TestPreCheckWaitsForLeftoverToVanish(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	env := h.env()
	calls := 0
	env.procs = func() ([]int, error) {
		calls++
		if calls < 3 {
			return []int{5}, nil
		}
		return nil, nil
	}
	if err := preCheck(context.Background(), env); err != nil {
		t.Fatalf("preCheck = %v, want a leftover that exits within the grace to pass", err)
	}
}

func TestOffArmSequenceAndAbsence(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	cfg := testOverheadConfig(t, overheadOnOff)
	arm, err := runArm(context.Background(), h.env(), cfg, 0, 1, "off")
	if err != nil || len(arm.InvalidReasons) != 0 {
		t.Fatalf("arm = %+v, %v", arm.InvalidReasons, err)
	}
	if h.started != 0 || arm.Agent != nil || arm.AgentProvenance != "agent absent" || !arm.AgentAbsentVerified {
		t.Errorf("off arm touched an agent: started %d agent %v provenance %q", h.started, arm.Agent, arm.AgentProvenance)
	}
	if arm.System == nil || arm.Process == nil || arm.Process.AgentPresent || arm.CPUMicrosPerSuccess == nil || arm.TWEnd == nil {
		t.Fatalf("off arm is missing measurements: %+v", arm)
	}
	// Window edges read /proc/stat, self, then the load, with no agent read.
	log := h.logCopy()
	want := []string{"sys", "self", "load", "sys", "self", "load", "stop-load", "load"}
	if !slices.Equal(log[indexOf(log, "sys"):], want) {
		t.Errorf("off arm read order = %v, want ...%v", log, want)
	}
	if arm.TotalAttempts == 0 || arm.WindowAttempts == 0 || arm.WindowAttempts > arm.TotalAttempts {
		t.Errorf("attempts window %d total %d", arm.WindowAttempts, arm.TotalAttempts)
	}
}

func indexOf(s []string, v string) int {
	i := slices.Index(s, v)
	if i < 0 {
		return len(s)
	}
	return i
}

func TestOnArmSequence(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	cfg := testOverheadConfig(t, overheadOnOff)
	cfg.RingPoll = "20ms"
	arm, err := runArm(context.Background(), h.env(), cfg, 3, 0, "on")
	if err != nil || len(arm.InvalidReasons) != 0 {
		t.Fatalf("arm = %v, %v", arm.InvalidReasons, err)
	}
	a := arm.Agent
	if a == nil || a.Treatment == nil || !a.Treatment.Pass || !a.ExitClean || a.Loss == nil || !a.Recursion.Available || !a.DrainStable {
		t.Fatalf("agent record = %+v", a)
	}
	if a.Build.VCS.Revision != "abc123" || a.Build.VCS.Modified != "false" || a.Build.Race != raceFalse {
		t.Errorf("daemon build = %+v", a.Build)
	}
	if a.VmRSSBytes != 1<<20 || a.VmHWMBytes != 2<<20 || a.BPFMemBytes != 4096 || a.BPFMemSource != "fdinfo" {
		t.Errorf("memory = %+v", a)
	}
	if a.Config.CollectorEnabled || a.Config.RingPollIntervalMS == nil || *a.Config.RingPollIntervalMS != 1 {
		t.Errorf("daemon config = %+v", a.Config)
	}
	if !strings.HasSuffix(h.spec.LogPath, ".block3-on.daemon.log") || h.spec.CollectorURL != "" ||
		h.spec.RingPoll != "20ms" || !strings.HasPrefix(h.spec.HTTPAddr, "127.0.0.1:") || !strings.HasSuffix(h.spec.SocketPath, "/pathpulse.sock") {
		t.Errorf("daemon spec = %+v", h.spec)
	}
	if h.killed != 1 {
		t.Errorf("deferred kill ran %d times; it must be a harmless no-op after Stop", h.killed)
	}

	log := h.logCopy()
	if !slices.Equal(log[:1], []string{"start"}) {
		t.Errorf("first event = %v, want the daemon start", log)
	}
	edge := []string{"sys", "self", "agent", "load"}
	first := indexOf(log, "sys")
	if !slices.Equal(log[first:first+4], edge) {
		t.Errorf("window start read order = %v", log[first:first+4])
	}
	second := first + 4 + indexOf(log[first+4:], "sys")
	if !slices.Equal(log[second:second+4], edge) {
		t.Errorf("window end read order = %v", log[second:second+4])
	}
	stop, status, term := indexOf(log, "stop-load"), indexOf(log, "status"), indexOf(log, "sigterm")
	if !(second < stop && stop < status && status < term) {
		t.Errorf("order: window end %d, stop-load %d, status %d, sigterm %d in %v", second, stop, status, term, log)
	}
}

func TestOnArmCollectorFlagRecorded(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	cfg := testOverheadConfig(t, overheadOnOff)
	cfg.CollectorURL = "http://127.0.0.1:9/ingest"
	arm, err := runArm(context.Background(), h.env(), cfg, 0, 0, "on")
	if err != nil || arm.Agent == nil || !arm.Agent.Config.CollectorEnabled || !slices.Contains(arm.Agent.Config.Flags, "--collector-url") {
		t.Fatalf("arm = %+v, %v", arm.Agent, err)
	}
}

func TestDialErrorClasses(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.loadErr, h.preErr = 3, 1
	arm, err := runArm(context.Background(), h.env(), testOverheadConfig(t, overheadOnOff), 0, 0, "on")
	if err != nil || len(arm.InvalidReasons) != 0 {
		t.Fatalf("arm = %v, %v", arm.InvalidReasons, err)
	}
	if arm.PreconnectErrors == 0 || arm.ConnectErrors != 2*arm.PreconnectErrors {
		t.Errorf("pre-connect %d connect %d, want connect = 2 x pre-connect", arm.PreconnectErrors, arm.ConnectErrors)
	}
	if arm.WindowAttempts != arm.WindowSuccesses+arm.PreconnectErrors+arm.ConnectErrors {
		t.Errorf("attempts %d != successes %d + errors", arm.WindowAttempts, arm.WindowSuccesses)
	}
	if arm.Agent.Treatment.Required != arm.TotalAttempts-arm.TotalPreconnectErrors || !arm.Agent.Treatment.Pass {
		t.Errorf("treatment = %+v", arm.Agent.Treatment)
	}
}

func TestDetachedAgentFailsTreatment(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.attached = false
	arm, err := runArm(context.Background(), h.env(), testOverheadConfig(t, overheadOnOff), 0, 0, "on")
	if err != nil {
		t.Fatal(err)
	}
	if arm.Agent == nil || arm.Agent.Treatment == nil || arm.Agent.Treatment.Pass || arm.Agent.Treatment.ObservedInserts != 0 {
		t.Fatalf("treatment = %+v", arm.Agent)
	}
	requireReason(t, arm.InvalidReasons, codeTreatmentCheckFailed, causeAgent)
	block, _ := classifyBlock([]armResult{arm}, 5)
	if block != blockInvalid {
		t.Errorf("block status = %s", block)
	}
}

func TestDaemonFailuresInvalidateBlock(t *testing.T) {
	fastWaits(t)
	tests := []struct {
		name string
		set  func(h *fakeHost)
		want string
	}{
		{"start fails", func(h *fakeHost) { h.startErr = errors.New("exec: no such file") }, codeDaemonStart},
		{"never ready", func(h *fakeHost) { h.notReady = true }, codeDaemonStart},
		{"unclean exit", func(h *fakeHost) { h.stopErr = errors.New("exit status 2") }, codeDaemonUncleanExit},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newFakeHost(t)
			tt.set(h)
			b, err := runBlock(context.Background(), h.env(), testOverheadConfig(t, overheadOnOff), 0, [2]string{"on", "off"})
			if err != nil {
				t.Fatal(err)
			}
			if b.Status != blockInvalid || !hasCoded(b.InvalidReasons, tt.want, causeAgent) {
				t.Fatalf("block = %s %q reasons %+v, want invalid with agent reason %q", b.Status, b.Reason, b.InvalidReasons, tt.want)
			}
			if len(b.Arms) != 1 || !strings.Contains(b.Reason, "arm off not run") {
				t.Errorf("arms %d, reason %q: the second arm must be recorded as not run", len(b.Arms), b.Reason)
			}
			if h.killed == 0 && tt.name != "start fails" {
				t.Error("the daemon was not cleaned up")
			}
		})
	}
}

func TestSettleLimitExcludesBlockAsEnvironment(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.tw = []uint64{500}
	b, err := runBlock(context.Background(), h.env(), testOverheadConfig(t, overheadOnOff), 0, [2]string{"off", "on"})
	if err != nil {
		t.Fatal(err)
	}
	if b.Status != blockExcludedEnvironment || !hasCoded(b.InvalidReasons, codeSettleLimit, causeEnvironment) || len(b.Arms) != 1 {
		t.Fatalf("block = %+v", b)
	}
	if !b.Arms[0].Settle.TimedOut || b.Arms[0].Settle.TWStart != 500 || b.Arms[0].Settle.TWBefore != 500 {
		t.Errorf("settle = %+v", b.Arms[0].Settle)
	}
}

func TestSettleRecordsTWAndWaits(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.tw = []uint64{500, 400, 8, 3}
	arm, err := runArm(context.Background(), h.env(), testOverheadConfig(t, overheadOnOff), 0, 0, "off")
	if err != nil || len(arm.InvalidReasons) != 0 {
		t.Fatalf("arm = %v, %v", arm.InvalidReasons, err)
	}
	if arm.Settle.TWBefore != 500 || arm.Settle.TWStart != 8 || arm.Settle.TimedOut {
		t.Errorf("settle = %+v", arm.Settle)
	}
	if arm.TWEnd == nil || *arm.TWEnd != 3 {
		t.Errorf("tw end = %v", arm.TWEnd)
	}
}

func TestStealExclusion(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	// Arm 1 steals 0.5%, arm 2 steals 20% of total over the window.
	h.sysScript = []cpuTimes{
		cpuWith(100, 50, 800, 0), cpuWith(150, 75, 1700, 5),
		cpuWith(1000, 500, 8000, 10), cpuWith(1100, 550, 8600, 210),
	}
	b, err := runBlock(context.Background(), h.env(), testOverheadConfig(t, overheadAA), 0, [2]string{"a", "b"})
	if err != nil {
		t.Fatal(err)
	}
	if b.Status != blockExcludedSteal || !strings.Contains(b.Reason, "arm b") || strings.Contains(b.Reason, "arm a ") || !strings.Contains(b.Reason, "both arms excluded") {
		t.Fatalf("block = %s %q", b.Status, b.Reason)
	}
	if len(b.InvalidReasons) != 0 {
		t.Errorf("a steal exclusion carries no reasons: %+v", b.InvalidReasons)
	}
	if len(b.Arms) != 2 {
		t.Errorf("arms = %d, both must still be recorded", len(b.Arms))
	}
}

func TestStealUnderLimitIsValid(t *testing.T) {
	arms := []armResult{{Label: "a", System: &sysCPU{StealPctOfTotal: 4.9}}, {Label: "b", System: &sysCPU{StealPctOfTotal: 5}}}
	if s, r := classifyBlock(arms, 5); s != blockValid || r != "" {
		t.Errorf("at the limit = %s %q, want valid (only above excludes)", s, r)
	}
}

func TestAAUsesIdenticalPath(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	b, err := runBlock(context.Background(), h.env(), testOverheadConfig(t, overheadAA), 0, [2]string{"b", "a"})
	if err != nil {
		t.Fatal(err)
	}
	if b.Status != blockValid || h.started != 0 || len(b.Arms) != 2 {
		t.Fatalf("block = %s %q started %d", b.Status, b.Reason, h.started)
	}
	if b.Arms[0].Label != "b" || b.Arms[1].Label != "a" {
		t.Errorf("labels = %s, %s", b.Arms[0].Label, b.Arms[1].Label)
	}
	for _, a := range b.Arms {
		if a.AgentPresent || a.Agent != nil || a.AgentProvenance != "agent absent" || !a.AgentAbsentVerified || a.System == nil || a.CPUMicrosPerSuccess == nil {
			t.Errorf("arm %s = %+v", a.Label, a)
		}
	}
	if !slices.Equal(b.Order, []string{"b", "a"}) {
		t.Errorf("order = %v", b.Order)
	}
}

func TestOffArmFailsIfAgentAppears(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	env := h.env()
	calls := 0
	env.procs = func() ([]int, error) {
		calls++
		if calls > 1 {
			return []int{77}, nil
		}
		return nil, nil
	}
	arm, err := runArm(context.Background(), env, testOverheadConfig(t, overheadOnOff), 0, 0, "off")
	if err != nil || arm.AgentAbsentVerified || !hasCoded(arm.InvalidReasons, codeAgentAppeared, causeAgent) {
		t.Fatalf("arm = %v verified %v err %v", arm.InvalidReasons, arm.AgentAbsentVerified, err)
	}
}

func TestRunOverheadPartialsCountsAndFinal(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	cfg := testOverheadConfig(t, overheadAA)
	cfg.Blocks = 4
	cfg.Seed = 5
	// Block 1 settles forever; blocks 0, 2 and 3 run. Each aa arm reads
	// sockstat twice (settle, tw end), so block 1's first read is #5.
	h.tw = []uint64{0, 0, 0, 0, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 999, 0}
	sawPartial := false
	h.onSockstat = func(n int) {
		if n == 5 {
			var r overheadReport
			data, err := os.ReadFile(partialPath(cfg.Out))
			if err != nil || json.Unmarshal(data, &r) != nil || r.Complete || len(r.Blocks) != 1 || r.Blocks[0].Status != blockValid {
				t.Errorf("partial after block 0 = %v, %v", string(data), err)
			}
			if fileExists(cfg.Out) {
				t.Error("final report exists before completion")
			}
			sawPartial = true
		}
	}
	report, err := runOverhead(context.Background(), h.env(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !sawPartial {
		t.Fatal("partial was never inspected")
	}
	if !report.Complete || len(report.Blocks) != 4 || report.Requested != 4 {
		t.Fatalf("report = complete %v blocks %d", report.Complete, len(report.Blocks))
	}
	if report.BlocksExclEnv == 0 || report.BlocksValid+report.BlocksExcluded+report.BlocksExclEnv+report.BlocksInvalid != 4 {
		t.Errorf("tally valid %d steal %d environment %d invalid %d", report.BlocksValid, report.BlocksExcluded, report.BlocksExclEnv, report.BlocksInvalid)
	}
	if !fileExists(cfg.Out) || fileExists(partialPath(cfg.Out)) {
		t.Error("final written wrongly: want out present and partial removed")
	}
	data, _ := os.ReadFile(cfg.Out)
	var back overheadReport
	if err := json.Unmarshal(data, &back); err != nil || !back.Complete || back.Seed != 5 || len(back.BlockOrder) != 4 || back.OverheadMode != overheadAA || back.Load != "fixed:1000" {
		t.Fatalf("round trip = %+v, %v", back.reportHeader, err)
	}
}

func TestRunOverheadRefusesExistingOutput(t *testing.T) {
	cfg := testOverheadConfig(t, overheadAA)
	for _, path := range []string{cfg.Out, partialPath(cfg.Out)} {
		if err := os.WriteFile(path, []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
		h := newFakeHost(t)
		if _, err := runOverhead(context.Background(), h.env(), cfg); err == nil || !strings.Contains(err.Error(), "already exists") {
			t.Errorf("existing %s: err = %v", path, err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRunOverheadFatalPreCheckWritesPartial(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.bpfStats = "1\n"
	cfg := testOverheadConfig(t, overheadAA)
	report, err := runOverhead(context.Background(), h.env(), cfg)
	if err == nil || !strings.Contains(err.Error(), "bpf_stats_enabled") {
		t.Fatalf("err = %v", err)
	}
	if report.Complete || report.FailedAt == nil || !fileExists(partialPath(cfg.Out)) || fileExists(cfg.Out) {
		t.Errorf("failed run: complete %v failed_at %v", report.Complete, report.FailedAt)
	}
	if _, err := loadReport(partialPath(cfg.Out)); err == nil {
		t.Error("a partial loaded as a report")
	}
}

func TestOverheadProvenance(t *testing.T) {
	src := liveProvenance
	src.readFile = func(string) ([]byte, error) { return nil, fmt.Errorf("no") }
	src.daemonBuildInfo = fakeHostBuildInfo
	aa := overheadProvenance(src, overheadConfig{Mode: overheadAA}, map[string]any{"mode": "aa"}, "t")
	if aa.DaemonBinary.Unavailable != "agent absent" || len(aa.DaemonConfig.Flags) != 0 {
		t.Errorf("aa provenance = %+v", aa.DaemonBinary)
	}
	on := overheadProvenance(src, overheadConfig{Mode: overheadOnOff, AgentBin: "/x/pathpulse", RingPoll: "10ms"}, nil, "t")
	if on.DaemonBinary.VCS.Revision != "abc123" || on.DaemonBinary.Unavailable != "" || !slices.Contains(on.DaemonConfig.Flags, "10ms") || on.DaemonConfig.CollectorEnabled {
		t.Errorf("on provenance = %+v %+v", on.DaemonBinary, on.DaemonConfig)
	}
}

func TestContextCancelIsFatalNotInvalid(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	ctx, cancel := context.WithCancel(context.Background())
	env := h.env()
	env.sleep = func(c context.Context, d time.Duration) error {
		cancel()
		return sleepCtx(c, d)
	}
	cfg := testOverheadConfig(t, overheadAA)
	cfg.Warmup = time.Second
	if _, err := runBlock(ctx, env, cfg, 0, [2]string{"a", "b"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}
