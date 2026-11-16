package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestFailCodeClassifier(t *testing.T) {
	pre := &preCheckError{errors.New("pre-check: a program is loaded")}

	root, interrupt, cancel := newRootContext(context.Background())
	defer cancel()
	child, cancelChild := context.WithCancel(root)
	defer cancelChild()

	// Nothing is done yet: a pre-check error is precheck_failed, any other error,
	// including one that wraps a context error, is run_error.
	for _, c := range []struct {
		name string
		err  error
		want string
	}{
		{"precheck", pre, failPrecheckFailed},
		{"wrapped precheck", fmt.Errorf("block 3: %w", pre), failPrecheckFailed},
		{"plain", errors.New("boom"), failRunError},
		{"deadline with the root not done", fmt.Errorf("fetch: %w", context.DeadlineExceeded), failRunError},
		{"canceled error with the root not done", fmt.Errorf("fetch: %w", context.Canceled), failRunError},
	} {
		if got, sig := failCodeFor(child, c.err); got != c.want || sig != "" {
			t.Errorf("%s: %q signal %q, want %q", c.name, got, sig, c.want)
		}
	}

	// A context under the root that is canceled by itself is not an interrupt.
	cancelChild()
	if got, _ := failCodeFor(child, context.Canceled); got != failRunError {
		t.Errorf("a derived context canceled alone: %q, want %q", got, failRunError)
	}

	// With the root done it is an interrupt whatever the error says, and the
	// signal is named.
	interrupt("terminated")
	for _, err := range []error{context.Canceled, pre, errors.New("boom"), context.DeadlineExceeded, nil} {
		if got, sig := failCodeFor(root, err); got != failInterrupted || sig != "terminated" {
			t.Errorf("root done, err %v: %q signal %q", err, got, sig)
		}
	}
	// The first signal is kept.
	interrupt("interrupt")
	if _, sig := failCodeFor(root, nil); sig != "terminated" {
		t.Errorf("signal %q after a second interrupt", sig)
	}

	// A context with no root handle is never interrupted, canceled or not.
	plain, cancelPlain := context.WithCancel(context.Background())
	cancelPlain()
	if got, _ := failCodeFor(plain, context.Canceled); got != failRunError {
		t.Errorf("plain canceled context: %q", got)
	}
}

func TestRootCanceledWithoutSignalHasNoName(t *testing.T) {
	root, _, cancel := newRootContext(context.Background())
	cancel()
	if got, sig := failCodeFor(root, nil); got != failInterrupted || sig != "" {
		t.Errorf("%q signal %q", got, sig)
	}
}

// interruptEnv is a fake host whose first Steady sleep taken while an agent
// is running interrupts the root context, and the root context itself.
func interruptEnv(t *testing.T, mode string) (*fakeHost, *overheadEnv, overheadConfig, context.Context) {
	t.Helper()
	fastWaits(t)
	h := newFakeHost(t)
	root, interrupt, cancel := newRootContext(context.Background())
	t.Cleanup(cancel)
	env := h.env()
	cfg := testOverheadConfig(t, mode)
	cfg.Blocks = 2
	inner := env.sleep
	fired := false
	env.sleep = func(ctx context.Context, d time.Duration) error {
		h.mu.Lock()
		running := h.started > 0
		h.mu.Unlock()
		if d == cfg.Steady && running && !fired {
			fired = true
			interrupt("terminated")
		}
		return inner(ctx, d)
	}
	return h, env, cfg, root
}

func TestInterruptDuringOnArmWindowRecordsTheArm(t *testing.T) {
	h, env, cfg, root := interruptEnv(t, overheadOnOff)
	report, err := runOverhead(root, env, cfg)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if report.FailCode != failInterrupted || report.FailSignal != "terminated" {
		t.Errorf("fail_code %q signal %q", report.FailCode, report.FailSignal)
	}
	ib := report.IncompleteBlock
	if ib == nil || ib.InFlight == nil {
		t.Fatalf("incomplete_block = %+v", ib)
	}
	a := ib.InFlight
	if a.Label != "on" || !a.AgentPresent {
		t.Errorf("in-flight arm %q agent %v, want the on arm", a.Label, a.AgentPresent)
	}
	if a.Incomplete == nil || a.Incomplete.Phase != phaseWindow || a.Incomplete.Error == "" {
		t.Errorf("incomplete = %+v, want phase %s", a.Incomplete, phaseWindow)
	}
	if a.InvalidReasons == nil || len(a.InvalidReasons) != 0 {
		t.Errorf("reasons collected so far = %v, want none and not nil", a.InvalidReasons)
	}
	// The block's earlier arm, if any, is kept apart from the in-flight one.
	for _, done := range ib.Arms {
		if done.Incomplete != nil || done.Label == a.Label {
			t.Errorf("completed arm %+v", done)
		}
	}
	// The absent check ran after the daemon was cleaned up and passed.
	if report.FailAbsent == nil || !report.FailAbsent.OK {
		t.Errorf("absent check = %+v", report.FailAbsent)
	}
	if h.killed == 0 && h.started == 0 {
		t.Error("the daemon was never started")
	}

	// The partial on disk carries all of it.
	data, rerr := os.ReadFile(partialPath(cfg.Out))
	if rerr != nil {
		t.Fatal(rerr)
	}
	var back overheadReport
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if back.FailCode != failInterrupted || back.IncompleteBlock == nil || back.IncompleteBlock.InFlight == nil ||
		back.IncompleteBlock.InFlight.Incomplete.Phase != phaseWindow || back.FailAbsent == nil {
		t.Errorf("partial lacks the evidence: %s", string(data))
	}
	for _, key := range []string{`"fail_code": "interrupted"`, `"fail_signal": "terminated"`, `"in_flight_arm"`, `"fail_absent_check"`} {
		if !strings.Contains(string(data), key) {
			t.Errorf("partial lacks %s", key)
		}
	}
}

func TestInterruptAbsentCheckReportsWhatRemains(t *testing.T) {
	_, env, cfg, root := interruptEnv(t, overheadOnOff)
	inner := env.procs
	env.procs = func() ([]int, error) {
		// The daemon the interrupted arm started is still there afterwards.
		select {
		case <-root.Done():
			return []int{4242}, nil
		default:
			return inner()
		}
	}
	report, err := runOverhead(root, env, cfg)
	if err == nil {
		t.Fatal("no error")
	}
	if report.FailCode != failInterrupted {
		t.Errorf("fail_code %q", report.FailCode)
	}
	fa := report.FailAbsent
	if fa == nil || fa.OK || !strings.Contains(fa.Remaining, "4242") {
		t.Errorf("absent check = %+v, want the leftover process", fa)
	}
}

func TestCtxFailKeepsTheArmsOwnFailure(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	root, interrupt, cancel := newRootContext(context.Background())
	defer cancel()
	env := h.env()
	inner := env.freeAddr
	env.freeAddr = func() (string, error) {
		// The run is stopped, and the step it was in fails on its own.
		interrupt("interrupt")
		if _, err := inner(); err != nil {
			return "", err
		}
		return "", errors.New("no free address")
	}
	cfg := testOverheadConfig(t, overheadOnOff)
	report, err := runOverhead(root, env, cfg)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	a := report.IncompleteBlock.InFlight
	if a == nil || !a.AgentPresent {
		t.Fatalf("in-flight arm = %+v", a)
	}
	if len(a.InvalidReasons) != 1 || a.InvalidReasons[0].Code != codeFreeAddr || !strings.Contains(a.InvalidReasons[0].Detail, "no free address") {
		t.Errorf("reasons = %+v, want the free_addr failure kept", a.InvalidReasons)
	}
	if a.Incomplete == nil || a.Incomplete.Phase != phaseDaemonStart {
		t.Errorf("incomplete = %+v, want phase %s", a.Incomplete, phaseDaemonStart)
	}
	if report.FailCode != failInterrupted || report.FailSignal != "interrupt" {
		t.Errorf("fail_code %q signal %q", report.FailCode, report.FailSignal)
	}
	if len(report.Blocks) != 0 || report.BlocksInvalid != 0 {
		t.Errorf("an interrupted arm counted: blocks %d invalid %d", len(report.Blocks), report.BlocksInvalid)
	}
}

func TestInterruptInPrecheckIsInterruptedNotPrecheckFailed(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	root, interrupt, cancel := newRootContext(context.Background())
	defer cancel()
	env := h.env()
	calls := 0
	env.procs = func() ([]int, error) {
		calls++
		if calls == 1 {
			interrupt("interrupt") // a leftover is being waited out when the stop arrives
		}
		select {
		case <-root.Done():
			if calls == 1 {
				return []int{77}, nil
			}
			return nil, nil
		default:
			return nil, nil
		}
	}
	report, err := runOverhead(root, env, testOverheadConfig(t, overheadAA))
	if err == nil {
		t.Fatal("no error")
	}
	if report.FailCode != failInterrupted {
		t.Errorf("fail_code %q, want %q: the root was done", report.FailCode, failInterrupted)
	}
	a := report.IncompleteBlock.InFlight
	if a == nil || a.Incomplete == nil || a.Incomplete.Phase != phasePrecheck {
		t.Errorf("in-flight arm = %+v, want phase %s", a, phasePrecheck)
	}
	if report.FailAbsent == nil || !report.FailAbsent.OK {
		t.Errorf("absent check = %+v", report.FailAbsent)
	}
}

func TestPrecheckFailureWithoutInterruptIsPrecheckFailed(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.procs = []int{77} // a leftover that never goes away
	report, err := runOverhead(context.Background(), h.env(), testOverheadConfig(t, overheadAA))
	if err == nil {
		t.Fatal("no error")
	}
	if report.FailCode != failPrecheckFailed || report.FailSignal != "" {
		t.Errorf("fail_code %q signal %q, want %q", report.FailCode, report.FailSignal, failPrecheckFailed)
	}
	if report.FailAbsent == nil || report.FailAbsent.OK || report.FailAbsent.Remaining == "" {
		t.Errorf("absent check = %+v, want the leftover", report.FailAbsent)
	}
}

func TestCanceledWithoutTheRootIsRunError(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	// A context canceled by anything but the root signal is a run error, even
	// though the error is context.Canceled.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := h.env()
	inner := env.newLoad
	env.newLoad = func(spec loadSpec, target string) (loadGen, error) {
		cancel()
		return inner(spec, target)
	}
	report, err := runOverhead(ctx, env, testOverheadConfig(t, overheadAA))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if report.FailCode != failRunError || report.FailSignal != "" {
		t.Errorf("fail_code %q signal %q, want %q", report.FailCode, report.FailSignal, failRunError)
	}
}

func TestIncompleteBlockKeepsTheInFlightArm(t *testing.T) {
	// The in-flight arm is written beside the arms that completed, not in them.
	ib := incompleteBlock{
		Index: 2, Order: []string{"off", "on"},
		Arms:     []armResult{{Label: "off"}},
		InFlight: &armResult{Label: "on", AgentPresent: true, Incomplete: &armIncomplete{Phase: phasePost, Error: "context canceled"}},
	}
	data, err := json.Marshal(ib)
	if err != nil {
		t.Fatal(err)
	}
	var back incompleteBlock
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if len(back.Arms) != 1 || back.InFlight == nil || back.InFlight.Label != "on" || back.InFlight.Incomplete.Phase != phasePost {
		t.Errorf("round trip = %+v", back)
	}
}

func TestRateSweepFailEvidence(t *testing.T) {
	healthy := func() error { return nil }
	for _, c := range []struct {
		name       string
		run        func(interrupt func(string), call int) (runResult, error)
		health     func() error
		wantCode   string
		wantSignal string
		inFlight   bool
		healthOK   bool
	}{
		{
			name: "between repeats", wantCode: failInterrupted, wantSignal: "terminated", inFlight: false, healthOK: true, health: healthy,
			run: func(interrupt func(string), call int) (runResult, error) {
				if call == 1 {
					interrupt("terminated") // the repeat finishes; the stop is seen before the next
				}
				return fakeRun(1), nil
			},
		},
		{
			name: "mid repeat", wantCode: failInterrupted, wantSignal: "terminated", inFlight: true, healthOK: true, health: healthy,
			run: func(interrupt func(string), call int) (runResult, error) {
				if call == 2 {
					interrupt("terminated")
					return runResult{}, context.Canceled
				}
				return fakeRun(1), nil
			},
		},
		{
			name: "daemon gone", wantCode: failInterrupted, wantSignal: "interrupt", inFlight: true, healthOK: false,
			health: func() error { return errors.New("connection refused") },
			run: func(interrupt func(string), call int) (runResult, error) {
				interrupt("interrupt")
				return runResult{}, context.Canceled
			},
		},
		{
			name: "error, not interrupted", wantCode: failRunError, inFlight: true, healthOK: true, health: healthy,
			run: func(_ func(string), call int) (runResult, error) {
				return runResult{}, fmt.Errorf("fetch: %w", context.DeadlineExceeded)
			},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			root, interrupt, cancel := newRootContext(context.Background())
			defer cancel()
			call := 0
			cfg := rateCfg(t.TempDir()+"/r.json", func(context.Context, rateSweepConfig, int, int, string) (runResult, error) {
				call++
				return c.run(interrupt, call)
			})
			cfg.healthRead = c.health
			report, err := runRateSweep(root, cfg)
			if err == nil {
				t.Fatal("no error")
			}
			if report.FailCode != c.wantCode || report.FailSignal != c.wantSignal {
				t.Errorf("fail_code %q signal %q, want %q %q", report.FailCode, report.FailSignal, c.wantCode, c.wantSignal)
			}
			if report.FailRepeatInFlight == nil || *report.FailRepeatInFlight != c.inFlight {
				t.Errorf("repeat in flight = %v, want %v", report.FailRepeatInFlight, c.inFlight)
			}
			if report.FailDaemonHealth == nil || report.FailDaemonHealth.OK != c.healthOK {
				t.Errorf("daemon health = %+v, want ok %v", report.FailDaemonHealth, c.healthOK)
			}
			data, rerr := os.ReadFile(partialPath(cfg.Out))
			if rerr != nil || !strings.Contains(string(data), `"fail_repeat_in_flight"`) || !strings.Contains(string(data), `"fail_daemon_health"`) || !strings.Contains(string(data), `"fail_code"`) {
				t.Errorf("partial lacks the fields: %v %s", rerr, string(data))
			}
		})
	}
}

func TestCalibrateFailEvidence(t *testing.T) {
	fastWaits(t)
	root, interrupt, cancel := newRootContext(context.Background())
	defer cancel()
	env := calibrateEnv(newFakeHost(t), map[int]uint64{1: 10, 2: 10})
	inner := env.newLoad
	env.newLoad = func(spec loadSpec, target string) (loadGen, error) {
		interrupt("terminated")
		return inner(spec, target)
	}
	report, err := runCalibrate(root, env, calibrateCfg(t, 1, 2))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if report.FailCode != failInterrupted || report.FailSignal != "terminated" {
		t.Errorf("fail_code %q signal %q", report.FailCode, report.FailSignal)
	}
	if report.FailAbsent == nil || !report.FailAbsent.OK {
		t.Errorf("absent check = %+v", report.FailAbsent)
	}
	ir := report.IncompleteRun
	if ir == nil || ir.Arm.Incomplete == nil || ir.Arm.Incomplete.Phase != phaseWarmup {
		t.Errorf("incomplete run = %+v, want the arm kept with phase %s", ir, phaseWarmup)
	}
}
