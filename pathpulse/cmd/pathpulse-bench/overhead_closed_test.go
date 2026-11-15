package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// countingTarget accepts and closes connections on ln, counting them.
func countingTarget(t *testing.T, ln net.Listener, n *atomic.Uint64) {
	t.Helper()
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			_ = c.Close()
		}
	}()
}

func TestParseClosedLoadSpec(t *testing.T) {
	got, err := parseLoadSpec("closed:8")
	if err != nil || got != (loadSpec{Kind: "closed", Workers: 8}) || got.String() != "closed:8" {
		t.Fatalf("closed:8 = %+v, %v", got, err)
	}
	for _, in := range []string{"closed:", "closed:0", "closed:-1", "closed:x", "closed:65537"} {
		if _, err := parseLoadSpec(in); err == nil || !strings.Contains(err.Error(), "workers must be") {
			t.Errorf("parseLoadSpec(%q) err = %v", in, err)
		}
	}
	if ws, err := parseWorkerList("closed:1,2, 4"); err != nil || len(ws) != 3 || ws[2] != 4 {
		t.Errorf("worker list = %v, %v", ws, err)
	}
	for _, in := range []string{"fixed:100", "closed:1,1", "closed:1,0", "closed:", "1,2"} {
		if _, err := parseWorkerList(in); err == nil {
			t.Errorf("parseWorkerList(%q) did not fail", in)
		}
	}
}

func TestClosedLoopExactCounting(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Uint64
	countingTarget(t, ln, &accepted)

	d := newClosedLoopDialer([]string{ln.Addr().String()}, 4)
	stop := d.Start(context.Background())
	time.Sleep(100 * time.Millisecond)
	if mid := d.Snapshot(); mid.Attempts == 0 {
		t.Error("no attempts while running")
	}
	stop()
	if !d.Wait(time.Second) {
		t.Fatal("Wait after stop did not drain")
	}
	final := d.Snapshot()
	if final.Errors != 0 || final.Preconnect != 0 || final.Attempts == 0 {
		t.Fatalf("counts = %+v, want attempts above 0 and no errors", final)
	}
	deadline := time.Now().Add(2 * time.Second)
	for accepted.Load() != final.Attempts && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if accepted.Load() != final.Attempts {
		t.Errorf("accepted %d connections for %d attempts", accepted.Load(), final.Attempts)
	}
	again := d.Snapshot()
	if again != final {
		t.Errorf("counts moved after stop: %+v -> %+v", final, again)
	}
}

func TestClosedLoopRunsExactlyWWorkers(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var n atomic.Uint64
	countingTarget(t, ln, &n)
	time.Sleep(20 * time.Millisecond)
	base := runtime.NumGoroutine()
	d := newClosedLoopDialer([]string{ln.Addr().String()}, 8)
	stop := d.Start(context.Background())
	if got := runtime.NumGoroutine() - base; got < 8 {
		t.Errorf("goroutines added = %d, want at least 8 workers", got)
	}
	stop()
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > base && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > base {
		t.Errorf("goroutines after stop = %d, base %d: workers leaked", got, base)
	}
}

// Stop then Wait, with concurrent stops and snapshots, over many short runs:
// the race detector flags any WaitGroup Add after Wait started.
func TestClosedLoopStopWaitStress(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var n atomic.Uint64
	countingTarget(t, ln, &n)
	for i := 0; i < 100; i++ {
		d := newClosedLoopDialer([]string{ln.Addr().String()}, 1+i%9)
		stop := d.Start(context.Background())
		if i%3 == 0 {
			time.Sleep(time.Duration(i%4) * time.Millisecond)
		}
		var wg sync.WaitGroup
		for g := 0; g < 3; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = d.Snapshot()
				stop()
			}()
		}
		wg.Wait()
		if !d.Wait(2 * time.Second) {
			t.Fatalf("iteration %d: Wait did not drain after stop", i)
		}
	}
}

func TestClosedLoopStopsWithParentContext(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var n atomic.Uint64
	countingTarget(t, ln, &n)
	ctx, cancel := context.WithCancel(context.Background())
	d := newClosedLoopDialer([]string{ln.Addr().String()}, 2)
	stop := d.Start(ctx)
	cancel()
	if !d.Wait(2 * time.Second) {
		t.Fatal("workers did not end when the parent context ended")
	}
	stop()
}

func TestClosedLoopCountsConnectErrors(t *testing.T) {
	d := newClosedLoopDialer([]string{closedAddr(t)}, 3)
	stop := d.Start(context.Background())
	time.Sleep(50 * time.Millisecond)
	stop()
	c := d.Snapshot()
	if c.Attempts == 0 || c.Errors != c.Attempts || c.Preconnect != 0 {
		t.Errorf("counts = %+v, want every dial a connect error and none pre-connect", c)
	}
}

func TestClosedTargetsAndValidation(t *testing.T) {
	one, err := closedTargets("127.0.0.1:9000", 0)
	if err != nil || len(one) != 1 || one[0] != "127.0.0.1:9000" {
		t.Errorf("n=0: %v, %v", one, err)
	}
	three, err := closedTargets("127.0.0.1:9000", 3)
	want := []string{"127.0.0.1:9000", "127.0.0.2:9000", "127.0.0.3:9000"}
	if err != nil || strings.Join(three, ",") != strings.Join(want, ",") {
		t.Errorf("n=3: %v, %v", three, err)
	}
	if all, err := closedTargets("127.0.0.1:9000", 255); err != nil || all[254] != "127.0.0.255:9000" {
		t.Errorf("n=255: err %v", err)
	}
	if _, err := closedTargets("127.0.0.1:9000", 256); err == nil {
		t.Error("n=256 accepted")
	}
	if _, err := closedTargets("127.0.0.1:9000", -1); err == nil {
		t.Error("n=-1 accepted")
	}
	if _, err := closedTargets("10.0.0.1:9000", 2); err == nil || !strings.Contains(err.Error(), "127.0.0.1") {
		t.Errorf("non-loopback target with spreading: %v", err)
	}
	if _, _, err := startSelfTargetIPs(0); err == nil {
		t.Error("startSelfTargetIPs(0) accepted")
	}
	if _, _, err := startSelfTargetIPs(256); err == nil {
		t.Error("startSelfTargetIPs(256) accepted")
	}
	if _, err := (loadSpec{Kind: loadClosed, Workers: 2, NumIPs: 300}).New("127.0.0.1:9"); err == nil {
		t.Error("loadSpec.New with 300 IPs accepted")
	}
}

func TestOverheadCmdClosedFlagValidation(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"idle required", []string{"--mode", "aa", "--load", "closed:2", "--steal-limit-pct", "5"}, "--max-idle-pct is required"},
		{"idle zero", []string{"--mode", "aa", "--load", "closed:2", "--max-idle-pct", "0", "--steal-limit-pct", "5"}, "--max-idle-pct"},
		{"idle over 100", []string{"--mode", "aa", "--load", "closed:2", "--max-idle-pct", "101", "--steal-limit-pct", "5"}, "--max-idle-pct"},
		{"num-ips 0", []string{"--mode", "aa", "--load", "closed:2", "--max-idle-pct", "5", "--num-ips", "0", "--steal-limit-pct", "5"}, "--num-ips"},
		{"num-ips 256", []string{"--mode", "aa", "--load", "closed:2", "--max-idle-pct", "5", "--num-ips", "256", "--steal-limit-pct", "5"}, "--num-ips"},
		{"error frac", []string{"--mode", "aa", "--load", "closed:2", "--max-idle-pct", "5", "--max-connect-error-frac", "1.5", "--steal-limit-pct", "5"}, "--max-connect-error-frac"},
		{"num-ips with fixed", []string{"--mode", "aa", "--load", "fixed:100", "--num-ips", "2", "--steal-limit-pct", "5"}, "applies only to a closed load"},
		{"idle with fixed", []string{"--mode", "aa", "--load", "fixed:100", "--max-idle-pct", "5", "--steal-limit-pct", "5"}, "applies only to a closed load"},
		{"calibrate needs list form", []string{"--mode", "calibrate", "--load", "fixed:100", "--steal-limit-pct", "5"}, "calibrate wants closed"},
		{"list outside calibrate", []string{"--mode", "aa", "--load", "closed:1,2", "--max-idle-pct", "5", "--steal-limit-pct", "5"}, "calibrate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := runOverheadCmd(context.Background(), tt.args)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want containing %q", err, tt.want)
			}
		})
	}
}

// closedCfg is a closed-loop aa config over the fake host.
func closedCfg(t *testing.T) overheadConfig {
	cfg := testOverheadConfig(t, overheadAA)
	cfg.Load = loadSpec{Kind: loadClosed, Workers: 4}
	cfg.MaxIdlePct = 5
	return cfg
}

// armScript is two /proc/stat readings that give a window with the given
// idle percent of 1000 jiffies.
func armScript(idle uint64) []cpuTimes {
	return []cpuTimes{cpuWith(100, 50, 100, 0), cpuWith(100+(1000-idle)*2/3, 50+(1000-idle)/3, 100+idle, 0)}
}

func TestSaturationIdleInvalidatesBlock(t *testing.T) {
	fastWaits(t)
	run := func(idleA, idleB uint64, cfg overheadConfig) overheadBlock {
		h := newFakeHost(t)
		h.sysScript = append(armScript(idleA), armScript(idleB)...)
		b, err := runBlock(context.Background(), h.env(), cfg, 0, [2]string{"a", "b"})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	cfg := closedCfg(t)
	if b := run(20, 20, cfg); b.Status != blockValid {
		t.Errorf("idle 2%% both arms = %s %q, want valid", b.Status, b.Reason)
	}
	b := run(20, 120, cfg)
	if b.Status != blockExcludedEnvironment || !hasCoded(b.InvalidReasons, codeNotSaturated, causeEnvironment) || b.InvalidReasons[0].Arm != "b" {
		t.Errorf("idle 12%% in arm b = %s %q", b.Status, b.Reason)
	}
	if len(b.Arms) != 2 {
		t.Errorf("arms = %d, both must be recorded", len(b.Arms))
	}
	if b := run(50, 20, cfg); b.Status != blockExcludedEnvironment {
		t.Errorf("idle exactly at the limit = %s, want excluded_environment (must be below)", b.Status)
	}
	if arm := b.Arms[1]; arm.System == nil || arm.System.IdlePctOfTotal < 11.9 || arm.System.IdlePctOfTotal > 12.1 {
		t.Errorf("recorded idle = %+v", arm.System)
	}
}

func TestSaturationOnArmIdleIsNotChecked(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.sysScript = append(armScript(900), armScript(10)...)
	cfg := closedCfg(t)
	cfg.Mode = overheadOnOff
	b, err := runBlock(context.Background(), h.env(), cfg, 0, [2]string{"on", "off"})
	if err != nil {
		t.Fatal(err)
	}
	if b.Status != blockValid {
		t.Errorf("on arm idle 90%% with off arm idle 1%% = %s %q, want valid", b.Status, b.Reason)
	}
}

func TestSaturationConnectErrorsInvalidateBlock(t *testing.T) {
	fastWaits(t)
	run := func(errEach, preEach uint64, frac float64) overheadBlock {
		h := newFakeHost(t)
		h.loadErr, h.preErr = errEach, preEach
		h.sysScript = append(armScript(10), armScript(10)...)
		cfg := closedCfg(t)
		cfg.MaxConnectErrFrac = frac
		b, err := runBlock(context.Background(), h.env(), cfg, 0, [2]string{"a", "b"})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// 1 error in each 10 attempts is 10%.
	b := run(1, 0, 0)
	if b.Status != blockExcludedEnvironment || !hasCoded(b.InvalidReasons, codeDialErrors, causeEnvironment) || !strings.Contains(b.Reason, "connect errors 10.0%") {
		t.Errorf("10%% errors at frac 0 = %s %q", b.Status, b.Reason)
	}
	if b := run(1, 0, 0.2); b.Status != blockValid {
		t.Errorf("10%% errors at frac 0.2 = %s %q, want valid", b.Status, b.Reason)
	}
	if b := run(1, 0, 0.05); b.Status != blockExcludedEnvironment {
		t.Errorf("10%% errors at frac 0.05 = %s, want excluded_environment", b.Status)
	}
	if b := run(0, 0, 0); b.Status != blockValid {
		t.Errorf("no errors = %s %q, want valid", b.Status, b.Reason)
	}
}

func TestFixedLoadIgnoresSaturation(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.sysScript = append(armScript(900), armScript(900)...)
	b, err := runBlock(context.Background(), h.env(), testOverheadConfig(t, overheadAA), 0, [2]string{"a", "b"})
	if err != nil || b.Status != blockValid {
		t.Fatalf("fixed load at 90%% idle = %v %q, %v", b.Status, b.Reason, err)
	}
}

func TestClosedReportRecordsSettings(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	cfg := closedCfg(t)
	cfg.Load.NumIPs = 3
	cfg.MaxConnectErrFrac = 0.01
	_, err := runOverhead(context.Background(), h.env(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(cfg.Out)
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if raw["load"] != "closed:4" || raw["num_ips"] != float64(3) || raw["max_idle_pct"] != float64(5) || raw["max_connect_error_frac"] != 0.01 {
		t.Errorf("report settings = load %v ips %v idle %v frac %v", raw["load"], raw["num_ips"], raw["max_idle_pct"], raw["max_connect_error_frac"])
	}
	sys := raw["blocks"].([]any)[0].(map[string]any)["arms"].([]any)[0].(map[string]any)["system_cpu"].(map[string]any)
	if _, ok := sys["idle_pct_of_total"]; !ok {
		t.Errorf("system_cpu lacks idle_pct_of_total: %v", sys)
	}

}

func TestCancelIsNotAnInvalidBlock(t *testing.T) {
	fastWaits(t)
	for _, tt := range []struct {
		name     string
		cancelAt int // the newLoad call that cancels the run
		wantArms int
	}{
		{"during first arm", 1, 0},
		{"during second arm", 2, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newFakeHost(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			env := h.env()
			inner := env.newLoad
			var calls int
			env.newLoad = func(spec loadSpec, target string) (loadGen, error) {
				calls++
				if calls == tt.cancelAt {
					cancel()
				}
				return inner(spec, target)
			}
			cfg := testOverheadConfig(t, overheadAA)
			cfg.Blocks = 2
			cfg.Warmup = 20 * time.Millisecond
			report, err := runOverhead(ctx, env, cfg)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v, want context.Canceled", err)
			}
			if report.BlocksInvalid != 0 || len(report.Blocks) != 0 {
				t.Errorf("cancel counted: invalid %d, blocks %d", report.BlocksInvalid, len(report.Blocks))
			}
			ib := report.IncompleteBlock
			if ib == nil || ib.Index != 0 || len(ib.Arms) != tt.wantArms || len(ib.Order) != 2 {
				t.Fatalf("incomplete_block = %+v", ib)
			}
			if report.Complete || report.FailedAt == nil || report.Error == "" {
				t.Errorf("complete %v failed_at %v error %q", report.Complete, report.FailedAt, report.Error)
			}
			var back overheadReport
			data, rerr := os.ReadFile(partialPath(cfg.Out))
			if rerr != nil || json.Unmarshal(data, &back) != nil || back.IncompleteBlock == nil || back.BlocksInvalid != 0 {
				t.Errorf("partial = %v, %v", string(data), rerr)
			}
			if !strings.Contains(string(data), `"incomplete_block"`) {
				t.Error("partial lacks incomplete_block")
			}
		})
	}
}

func TestRecommendWorkers(t *testing.T) {
	w := func(n int, succ, idle, errs float64) calibrateWorker {
		return calibrateWorker{Workers: n, RunsValid: minCalibrationPasses, SuccessesPerSec: f64(succ), IdlePct: f64(idle), ConnectErrFrac: f64(errs)}
	}
	tests := []struct {
		name   string
		in     []calibrateWorker
		want   int // 0 means nil
		reason string
	}{
		{"smallest within 2 percent", []calibrateWorker{w(1, 1000, 80, 0), w(2, 9850, 2, 0), w(4, 10000, 1, 0), w(8, 9900, 1, 0)}, 2, "smallest W"},
		{"exactly 2 percent below qualifies", []calibrateWorker{w(1, 9800, 1, 0), w(2, 10000, 1, 0)}, 1, ""},
		{"just over 2 percent below does not", []calibrateWorker{w(1, 9799, 1, 0), w(2, 10000, 1, 0)}, 2, ""},
		{"idle too high skips to larger", []calibrateWorker{w(1, 10000, 30, 0), w(2, 10000, 3, 0)}, 2, ""},
		{"errors disqualify", []calibrateWorker{w(1, 10000, 1, 0.001), w(2, 9990, 1, 0)}, 2, ""},
		{"none idle", []calibrateWorker{w(1, 10000, 30, 0), w(2, 10000, 20, 0)}, 0, "not below the idle limit"},
		{"none errors", []calibrateWorker{w(1, 10000, 1, 0.5), w(2, 10000, 1, 0.5)}, 0, "dial errors"},
		{"no valid runs", []calibrateWorker{{Workers: 1}, {Workers: 2}}, 0, "no worker count had at least 3 valid runs"},
		{"one without a valid run", []calibrateWorker{{Workers: 1, RunsInvalid: 1}, w(2, 10000, 1, 0)}, 2, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, reason, _ := recommendWorkers(tt.in, recommendLimits{MaxIdlePct: 5})
			if tt.want == 0 {
				if got != nil {
					t.Fatalf("recommended %d, want none", *got)
				}
			} else if got == nil || *got != tt.want {
				t.Fatalf("recommended %v, want %d (%s)", got, tt.want, reason)
			}
			if reason == "" || !strings.Contains(reason, tt.reason) {
				t.Errorf("reason = %q, want containing %q", reason, tt.reason)
			}
		})
	}
}

// calibrateEnv is a fake host whose load throughput depends on W.
func calibrateEnv(h *fakeHost, steps map[int]uint64) *overheadEnv {
	env := h.env()
	env.newLoad = func(spec loadSpec, _ string) (loadGen, error) {
		l := &fakeLoad{h: h, step: steps[spec.Workers]}
		h.mu.Lock()
		h.load = l
		h.mu.Unlock()
		return l, nil
	}
	return env
}

func calibrateCfg(t *testing.T, workers ...int) overheadConfig {
	cfg := testOverheadConfig(t, overheadCalibrate)
	cfg.Load = loadSpec{Kind: loadClosed, Workers: workers[0], NumIPs: 2}
	cfg.Workers = workers
	cfg.MaxIdlePct = 5
	cfg.Blocks = minCalibrationPasses
	return cfg
}

func TestCalibrateRecommendsAgainstFake(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	// W=1 and 2 leave the CPU idle; 4 saturates; 8 is no faster.
	for range minCalibrationPasses {
		h.sysScript = append(append(append(append(h.sysScript, armScript(600)...), armScript(200)...), armScript(20)...), armScript(10)...)
	}
	env := calibrateEnv(h, map[int]uint64{1: 1, 2: 10, 4: 200, 8: 20})
	cfg := calibrateCfg(t, 1, 2, 4, 8)
	report, err := runCalibrate(context.Background(), env, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Complete || len(report.Runs) != 4*minCalibrationPasses || len(report.PerWorker) != 4 || h.started != 0 {
		t.Fatalf("report complete %v runs %d per_worker %d daemons started %d", report.Complete, len(report.Runs), len(report.PerWorker), h.started)
	}
	if report.RecommendedW == nil || *report.RecommendedW != 4 {
		t.Fatalf("recommended = %v (%s)", report.RecommendedW, report.RecommendedReason)
	}
	for i, w := range []int{1, 2, 4, 8} {
		r := report.Runs[i]
		if r.Workers != w || r.Status != blockValid || r.Arm.Label != "off" || r.Arm.AgentPresent {
			t.Errorf("run %d = %+v", i, r)
		}
		s := report.PerWorker[i]
		if s.RunsValid != minCalibrationPasses {
			t.Errorf("W=%d valid runs = %d", w, s.RunsValid)
		}
		if s.Workers != w || s.SuccessesPerSec == nil || s.IdlePct == nil || s.ConnectErrFrac == nil || s.StealPct == nil {
			t.Errorf("per_worker %d = %+v", i, s)
		}
	}
	if !fileExists(cfg.Out) || fileExists(partialPath(cfg.Out)) {
		t.Error("final written wrongly: want out present and partial removed")
	}
	data, _ := os.ReadFile(cfg.Out)
	var back map[string]any
	if err := json.Unmarshal(data, &back); err != nil || back["recommended_w"] != float64(4) || back["overhead_mode"] != "calibrate" || back["num_ips"] != float64(2) {
		t.Errorf("round trip = %v, %v", back["recommended_w"], err)
	}
}

func TestCalibrateNoQualifierIsNull(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	for range minCalibrationPasses {
		h.sysScript = append(append(h.sysScript, armScript(300)...), armScript(250)...)
	}
	env := calibrateEnv(h, map[int]uint64{1: 10, 2: 10})
	report, err := runCalibrate(context.Background(), env, calibrateCfg(t, 1, 2))
	if err != nil {
		t.Fatal(err)
	}
	if report.RecommendedW != nil || !strings.Contains(report.RecommendedReason, "no W qualifies") {
		t.Errorf("recommended = %v (%s)", report.RecommendedW, report.RecommendedReason)
	}
	data, _ := json.Marshal(report)
	if !strings.Contains(string(data), `"recommended_w":null`) {
		t.Errorf("recommended_w is not an explicit null: %s", data)
	}
}

func TestCalibrateRepeatsAndExcludesSteal(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	steal := func(idle uint64) []cpuTimes {
		s := armScript(idle)
		s[1].Steal += 500
		s[1].Total += 500
		return s
	}
	// Pass 0: W=1 stolen, W=2 fine. Pass 1: both fine.
	h.sysScript = append(append(append(steal(20), armScript(20)...), armScript(20)...), armScript(20)...)
	env := calibrateEnv(h, map[int]uint64{1: 50, 2: 50})
	cfg := calibrateCfg(t, 1, 2)
	cfg.Blocks = 2
	report, err := runCalibrate(context.Background(), env, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Runs) != 4 || report.Runs[0].Status != blockExcludedSteal {
		t.Fatalf("runs = %d, first %q", len(report.Runs), report.Runs[0].Status)
	}
	w1 := report.PerWorker[0]
	if w1.RunsValid != 1 || w1.RunsExcluded != 1 || w1.StealPct == nil || *w1.StealPct < 10 {
		t.Errorf("W=1 summary = %+v", w1)
	}
	if report.Runs[2].Workers != 1 || report.Runs[2].Block != 1 {
		t.Errorf("repeat order = %+v", report.Runs[2])
	}
}

func TestCalibrateCancelWritesFailedPartial(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := calibrateEnv(h, map[int]uint64{1: 10, 2: 10, 4: 10})
	inner := env.newLoad
	calls := 0
	env.newLoad = func(spec loadSpec, target string) (loadGen, error) {
		calls++
		if calls == 2 {
			cancel()
		}
		return inner(spec, target)
	}
	h.sysScript = armScript(20)
	cfg := calibrateCfg(t, 1, 2, 4)
	cfg.Warmup = time.Second
	// The first arm must also finish quickly: only the second cancels.
	first := true
	envSleep := env.sleep
	env.sleep = func(c context.Context, d time.Duration) error {
		if first && d == cfg.Warmup {
			first = false
			return envSleep(c, 5*time.Millisecond)
		}
		return envSleep(c, d)
	}
	report, err := runCalibrate(ctx, env, cfg)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if report.Complete || report.FailedAt == nil || len(report.Runs) != 1 || report.IncompleteRun == nil || report.IncompleteRun.Workers != 2 {
		t.Errorf("report: complete %v runs %d incomplete %+v", report.Complete, len(report.Runs), report.IncompleteRun)
	}
	if !fileExists(partialPath(cfg.Out)) || fileExists(cfg.Out) {
		t.Error("want a partial and no final")
	}
}

// A W with fewer than minCalibrationPasses valid runs is skipped, however good
// its numbers are, and cannot set the best throughput.
func TestRecommendWorkersSkipsThinW(t *testing.T) {
	thin := calibrateWorker{Workers: 1, RunsValid: minCalibrationPasses - 1, SuccessesPerSec: f64(20000), IdlePct: f64(0.5), ConnectErrFrac: f64(0)}
	ok := calibrateWorker{Workers: 2, RunsValid: minCalibrationPasses, SuccessesPerSec: f64(10000), IdlePct: f64(0.5), ConnectErrFrac: f64(0)}
	got, reason, _ := recommendWorkers([]calibrateWorker{thin, ok}, recommendLimits{MaxIdlePct: 5})
	if got == nil || *got != 2 || !strings.Contains(reason, "(W=2)") {
		t.Fatalf("recommended %v (%s), want W=2 judged against its own best", got, reason)
	}
	got, reason, _ = recommendWorkers([]calibrateWorker{thin}, recommendLimits{MaxIdlePct: 5})
	if got != nil || !strings.Contains(reason, "at least 3 valid runs") {
		t.Errorf("only a thin W: recommended %v (%s)", got, reason)
	}
	if minCalibrationPasses != 3 || recommendThroughputTol != 0.02 {
		t.Errorf("constants = %d, %v", minCalibrationPasses, recommendThroughputTol)
	}
}

func TestCalibrateBlocksDefaultsToThree(t *testing.T) {
	if got := effectiveBlocks(overheadCalibrate, false, 10); got != 3 {
		t.Errorf("calibrate default = %d, want 3", got)
	}
	if got := effectiveBlocks(overheadCalibrate, true, 5); got != 5 {
		t.Errorf("calibrate explicit = %d, want 5", got)
	}
	if got := effectiveBlocks(overheadOnOff, false, 10); got != 10 {
		t.Errorf("on-off default = %d, want 10", got)
	}
}

// The recommendation's limits are parameters: a looser dial-error limit lets a
// W with a small error fraction qualify, and every W gets a note.
func TestRecommendWorkersLimitsAndNotes(t *testing.T) {
	w := func(n int, succ, idle, errs float64) calibrateWorker {
		return calibrateWorker{Workers: n, RunsValid: minCalibrationPasses, SuccessesPerSec: f64(succ), IdlePct: f64(idle), ConnectErrFrac: f64(errs)}
	}
	in := []calibrateWorker{w(1, 10000, 0.5, 0.001), w(2, 10000, 3, 0)}
	if got, _, _ := recommendWorkers(in, recommendLimits{MaxIdlePct: 5, MaxConnectErrFrac: 0}); got == nil || *got != 2 {
		t.Errorf("limit 0 recommended %v, want W=2", got)
	}
	got, _, notes := recommendWorkers(in, recommendLimits{MaxIdlePct: 5, MaxConnectErrFrac: 0.01})
	if got == nil || *got != 1 {
		t.Errorf("limit 0.01 recommended %v, want W=1", got)
	}
	if len(notes) != 2 || !strings.Contains(notes[0], "W=1: qualifies") || !strings.Contains(notes[1], "W=2: qualifies") {
		t.Errorf("notes %q", notes)
	}
	_, _, notes = recommendWorkers(in, protocolRecommendLimits())
	if len(notes) != 2 || !strings.Contains(notes[0], "dial errors") || !strings.Contains(notes[1], "idle 3.0%") {
		t.Errorf("protocol notes %q", notes)
	}
}
