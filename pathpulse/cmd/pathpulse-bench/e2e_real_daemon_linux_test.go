//go:build integration && linux

package main

// End to end against a real `pathpulse run` daemon. These live here, not in
// test/integration, because they drive the bench's own functions (runGroundTruth,
// runRatePoint, runArm), which are in package main. They need root (eBPF) and
// the daemon binary: PATHPULSE_BIN names a prebuilt one, otherwise it is built
// from this tree once per run.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pathpulse/internal/agent"
	"pathpulse/internal/bpf"
)

// e2eBinEnv overrides where the pathpulse binary is found.
const e2eBinEnv = "PATHPULSE_BIN"

var (
	e2eBuildOnce sync.Once
	e2eBuilt     string
	e2eBuildErr  error
)

// requireRoot skips a test that needs the eBPF agent when it cannot load.
func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root: the real daemon loads eBPF programs")
	}
}

// requireIPTables skips a test that adds a firewall rule when iptables is not
// installed.
func requireIPTables(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("iptables"); err != nil {
		t.Skip("needs iptables to drop SYNs on loopback; it is not installed")
	}
}

// pathpulseBinary returns the daemon binary: $PATHPULSE_BIN, or one built from
// this module.
func pathpulseBinary(t *testing.T) string {
	t.Helper()
	if p := os.Getenv(e2eBinEnv); p != "" {
		return p
	}
	e2eBuildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "pathpulse-e2e-")
		if err != nil {
			e2eBuildErr = err
			return
		}
		_, file, _, _ := runtime.Caller(0)
		root := filepath.Join(filepath.Dir(file), "..", "..")
		bin := filepath.Join(dir, "pathpulse")
		cmd := exec.Command("go", "build", "-buildvcs=false", "-o", bin, "./cmd/pathpulse")
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			e2eBuildErr = fmt.Errorf("%w: %s", err, out)
			return
		}
		e2eBuilt = bin
	})
	if e2eBuildErr != nil {
		t.Fatalf("build pathpulse (or set %s): %v", e2eBinEnv, e2eBuildErr)
	}
	return e2eBuilt
}

// realDaemon is a running `pathpulse run`.
type realDaemon struct {
	handle daemonHandle
	pid    int
	base   string
	socket string
	log    string
}

// startRealDaemon starts the daemon on a loopback port and a socket in the
// test's temp dir, waits for it to be ready and checks its identity. window is
// the daemon's --window, empty for its default. The daemon is killed when the
// test ends.
func startRealDaemon(t *testing.T, window string) *realDaemon {
	t.Helper()
	requireRoot(t)
	dir := t.TempDir()
	addr, err := freeLoopbackAddr()
	if err != nil {
		t.Fatal(err)
	}
	spec := daemonSpec{
		Bin: pathpulseBinary(t), HTTPAddr: addr, SocketPath: filepath.Join(dir, "pathpulse.sock"),
		Window: window, LogPath: filepath.Join(dir, "daemon.log"),
	}
	handle, err := execDaemon(spec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(handle.Kill)
	t.Cleanup(func() {
		if t.Failed() {
			if log, err := os.ReadFile(spec.LogPath); err == nil {
				t.Logf("daemon log:\n%s", log)
			}
		}
	})
	base := "http://" + addr
	client := &http.Client{Timeout: 5 * time.Second}
	if err := waitReady(context.Background(), client, base, handle.Exited(), readyLimit, sleepCtx); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyAgent(client, base, handle.PID(), detectClkTck()); err != nil {
		t.Fatal(err)
	}
	return &realDaemon{handle: handle, pid: handle.PID(), base: base, socket: spec.SocketPath, log: spec.LogPath}
}

// assertStartedSourceShape checks, before a session starts, the shape the join
// relies on: every started event of the bench's own comm has the zero source,
// because the connect has no local address yet. It subscribes on its own, makes
// a few dials to target and stops, so it is never a second subscriber during a
// session.
func assertStartedSourceShape(t *testing.T, d *realDaemon, comm, target string) {
	t.Helper()
	conn, err := net.Dial("unix", d.socket)
	if err != nil {
		t.Fatalf("source probe dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	line, err := json.Marshal(agent.Request{Type: agent.RequestTypeLive})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		t.Fatalf("source probe request: %v", err)
	}
	const dials = 20
	var started, sourced atomic.Uint64
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(conn)
		sc.Buffer(make([]byte, 1<<16), 1<<20)
		for sc.Scan() {
			var e bpf.Event
			if json.Unmarshal(sc.Bytes(), &e) != nil || e.Command != comm || e.Kind != "connect_started" {
				continue
			}
			started.Add(1)
			if e.Source.String() != "0.0.0.0:0" {
				sourced.Add(1)
			}
		}
	}()
	// The daemon registers the subscriber after it reads the request, so dial
	// only once it has.
	client := &http.Client{Timeout: 5 * time.Second}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if m, err := fetchMetrics(client, d.base); err == nil && m["live_subscribers"] > 0 {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("the source probe's subscription never registered (metrics err %v)", err)
		}
	}
	for i := 0; i < dials; i++ {
		c, err := net.Dial("tcp", target)
		if err != nil {
			t.Fatalf("source probe dial %d: %v", i, err)
		}
		_ = c.Close()
	}
	for deadline := time.Now().Add(5 * time.Second); started.Load() < dials && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	_ = conn.Close()
	<-done
	// The daemon drops a closed subscriber when a write to it fails, so it stays
	// registered until an event arrives. Left there it would count the session's
	// events as its own drops once its buffer filled; dial until it is gone.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if c, err := net.Dial("tcp", target); err == nil {
			_ = c.Close()
		}
		if m, err := fetchMetrics(client, d.base); err == nil && m["live_subscribers"] == 0 {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("the source probe's subscriber was never dropped (metrics err %v)", err)
		}
	}
	if started.Load() < dials || sourced.Load() != 0 {
		t.Fatalf("saw %d of %d started events, %d with a source: the join assumes every started source is 0.0.0.0:0", started.Load(), dials, sourced.Load())
	}
}

// inInitPIDNamespace reports whether this process is in the kernel's init PID
// namespace. Outside it (a WSL2 shell, a container) the agent's TGIDs cannot be
// compared with ours, so the TGID check records pid_namespace as an input
// missing. A result is then good if that is the only thing missing and nothing
// failed; inside the init namespace it has to be a pass.
func inInitPIDNamespace() bool {
	ns, err := readPIDNamespaceLink()
	return err == nil && ns == initPIDNamespace
}

// groundTruthOK reports whether a loss-run ground truth is acceptable here.
func groundTruthOK(g *groundTruthResult) bool {
	if g.Status == gtPass {
		return true
	}
	return !inInitPIDNamespace() && g.Status == gtInputsMissing && len(g.Failures) == 0 &&
		slices.Equal(g.InputsMissing, []string{gtMissPIDNamespace})
}

// groundTruthE2E runs the ground-truth subcommand's run against a fresh daemon
// and returns its report. Listeners are on the first listeners addresses of
// numIPs, so an address past them has no listener.
func groundTruthE2E(t *testing.T, numIPs, listeners int, duration time.Duration) groundTruthReport {
	t.Helper()
	d := startRealDaemon(t, "")
	comm, err := selfComm()
	if err != nil {
		t.Fatal(err)
	}
	target, stop, err := startSelfTargetIPs(listeners)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stop() })
	if err := rejectDaemonTarget(target, d.base); err != nil {
		t.Fatal(err)
	}
	assertStartedSourceShape(t, d, comm, target)
	cfg := groundTruthConfig{
		AgentPID: d.pid, MetricsAddr: d.base, DaemonSocket: d.socket, Workers: 1, NumIPs: numIPs,
		Duration: duration, DialCap: 1 << 16, MaxEvents: 1 << 18, Comm: comm,
		ClkTck: detectClkTck(), Out: filepath.Join(t.TempDir(), "gt.json"), settleClock: liveSettleClock(),
		Provenance: collectProvenance(liveProvenance, d.pid, nil, "e2e", nil),
	}
	rep, err := runGroundTruth(context.Background(), cfg, target)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestGroundTruthE2ERealDaemon(t *testing.T) {
	requireRoot(t)
	for _, n := range []int{1, 4} {
		t.Run(fmt.Sprintf("num-ips=%d", n), func(t *testing.T) {
			rep := groundTruthE2E(t, n, n, 3*time.Second)
			gt := rep.GroundTruth
			if !groundTruthOK(gt) || !rep.Completeness.Pass {
				t.Fatalf("pass %v status %s failures %v missing %v completeness %+v; %s", rep.Pass, gt.Status, gt.Failures, gt.InputsMissing, rep.Completeness, describeGT(gt))
			}
			if gt.Misattributed != 0 || gt.OneToOneViolations != 0 {
				t.Errorf("misattributed %d, one-to-one violations %d", gt.Misattributed, gt.OneToOneViolations)
			}
			if gt.StartedLinked != gt.ConnectCalls {
				t.Errorf("P = %d, C = %d", gt.StartedLinked, gt.ConnectCalls)
			}
			if gt.ExcludedStarted > gt.BenchConnects {
				t.Errorf("excluded %d started events to the daemon, K = %d", gt.ExcludedStarted, gt.BenchConnects)
			}
			if rep.CensusSettleMS == nil || *rep.CensusSettleMS < minCensusSettleMS || !rep.LoadDrained {
				t.Errorf("census settle %v ms, load drained %v", rep.CensusSettleMS, rep.LoadDrained)
			}
		})
	}
}

// dropSYNsTo drops outgoing SYNs to a loopback address until the test ends, so
// a dial to it never completes.
func dropSYNsTo(t *testing.T, addr string) {
	t.Helper()
	requireIPTables(t)
	rule := []string{"OUTPUT", "-o", "lo", "-d", addr, "-p", "tcp", "--syn", "-j", "DROP"}
	if out, err := exec.Command("iptables", append([]string{"-A"}, rule...)...).CombinedOutput(); err != nil {
		t.Fatalf("iptables -A: %v: %s", err, out)
	}
	t.Cleanup(func() {
		if out, err := exec.Command("iptables", append([]string{"-D"}, rule...)...).CombinedOutput(); err != nil {
			t.Errorf("iptables -D left a rule in OUTPUT: %v: %s", err, out)
		}
	})
}

// A dial that times out has a connect(2) the agent saw and no successful dial
// record: its outcome is a post-connect failure. A dial refused by a closed port
// is the same. Neither is a misattribution.
func TestGroundTruthE2ETimedOutDial(t *testing.T) {
	requireRoot(t)
	check := func(t *testing.T, rep groundTruthReport) {
		t.Helper()
		gt := rep.GroundTruth
		if !groundTruthOK(gt) || !rep.Completeness.Pass {
			t.Fatalf("pass %v status %s failures %v missing %v completeness %+v; %s", rep.Pass, gt.Status, gt.Failures, gt.InputsMissing, rep.Completeness, describeGT(gt))
		}
		if gt.PostConnectFailures < 1 || gt.Misattributed != 0 {
			t.Errorf("post-connect failures %d (want >= 1), misattributed %d", gt.PostConnectFailures, gt.Misattributed)
		}
		if gt.DialErrors == 0 {
			t.Error("the generator saw no failed dial")
		}
	}
	t.Run("syn_dropped", func(t *testing.T) {
		requireIPTables(t)
		dropSYNsTo(t, "127.0.0.3")
		// Each dial to 127.0.0.3 holds a worker for the dial timeout, so the run
		// is long enough for several to time out.
		rep := groundTruthE2E(t, 3, 3, 6*time.Second)
		check(t, rep)
	})
	t.Run("no_listener", func(t *testing.T) {
		// Listeners on 127.0.0.1 and .2 only: .3 answers every SYN with a reset.
		rep := groundTruthE2E(t, 3, 2, 3*time.Second)
		check(t, rep)
	})
}

// A loss-run repeat against the real daemon: the mapper finds no ground-truth,
// completeness or settle problem.
func TestLossRunGTE2E(t *testing.T) {
	requireRoot(t)
	d := startRealDaemon(t, "")
	comm, err := selfComm()
	if err != nil {
		t.Fatal(err)
	}
	target, stop, err := startSelfTargetIPs(1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stop() })
	cfg := rateSweepConfig{
		AgentPID: d.pid, MetricsAddr: d.base, DaemonSocket: d.socket, Target: target, Comm: comm,
		Warmup: time.Second, Steady: 3 * time.Second, Cooldown: time.Second, ClkTck: detectClkTck(),
		LossTolerance: 3, HasLossTolerance: true, settleClock: liveSettleClock(),
	}
	res, err := runRatePoint(context.Background(), cfg, 200, 0, target)
	if err != nil {
		t.Fatal(err)
	}
	if res.GroundTruth == nil || !groundTruthOK(res.GroundTruth) {
		t.Fatalf("ground truth = %+v", res.GroundTruth)
	}
	gate := agentGateReasons(kindLossRun, agentRecordForRepeat(res))
	for _, f := range gate.Findings {
		if f.Code == codeGroundTruthMismatch {
			t.Errorf("ground-truth finding: %+v", f)
		}
	}
	for _, m := range gate.Missing {
		if !inInitPIDNamespace() && m == "ground_truth is inputs_missing: pid_namespace" {
			continue
		}
		if strings.HasPrefix(m, "ground_truth") || strings.HasPrefix(m, "census_settle") || strings.HasPrefix(m, "completeness") {
			t.Errorf("inputs missing: %s", m)
		}
	}
	if res.CensusSettleMS == nil || *res.CensusSettleMS < minCensusSettleMS || !res.LoadDrained {
		t.Errorf("census settle %v ms, load drained %v", res.CensusSettleMS, res.LoadDrained)
	}
}

// An on arm with the daemon's default 5 s window and nothing else running: the
// arm's window ground truth passes, and the arm nudged the daemon to close its
// last window.
func TestCPUArmTruthQuietHost(t *testing.T) {
	requireRoot(t)
	dir := t.TempDir()
	cfg := overheadConfig{
		AgentBin: pathpulseBinary(t), Mode: overheadOnOff,
		Load:   loadSpec{Kind: loadFixed, Rate: 200},
		Warmup: time.Second, Steady: 3 * time.Second,
		SettleTW: 1 << 20, SettleMax: time.Second,
		Out: filepath.Join(dir, "overhead.json"), ClkTck: detectClkTck(),
	}
	arm, err := runArm(context.Background(), liveOverheadEnv(cfg.ClkTck), cfg, 0, 0, "on")
	if err != nil {
		t.Fatal(err)
	}
	g := arm.GroundTruthCPU
	if g == nil || g.Check == nil || !(g.Status == gtPass ||
		!inInitPIDNamespace() && g.Status == gtInputsMissing && len(g.Check.Failures) == 0 &&
			slices.Equal(g.Check.InputsMissing, []string{gtMissPIDNamespace})) {
		t.Fatalf("ground_truth_cpu = %+v; arm invalid reasons %+v", g, arm.InvalidReasons)
	}
	if g.Nudges < 1 {
		t.Errorf("nudges = %d, want at least 1 to close the last window", g.Nudges)
	}
	if arm.Agent == nil || arm.Agent.CensusSettleMS == nil || *arm.Agent.CensusSettleMS < minCensusSettleMS || !arm.Agent.LoadDrained {
		t.Errorf("on arm settle = %+v", arm.Agent)
	}
	if slices.ContainsFunc(arm.InvalidReasons, func(r invalidReason) bool { return r.Cause == causeAgent }) {
		t.Errorf("agent-caused invalid reasons: %+v", arm.InvalidReasons)
	}
}

// describeGT is the part of a ground-truth result that says where a run lost
// events.
func describeGT(g *groundTruthResult) string {
	var drops int64 = -1
	if g.SubscriberDrops != nil {
		drops = *g.SubscriberDrops
	}
	return fmt.Sprintf("C %d S %d recorded %d events %d stored %d subscriber drops %d quiet %v truncated %v stream error %q",
		g.ConnectCalls, g.DialSuccesses, g.DialsRecorded, g.EventsTotal, g.EventsStored, drops, g.QuietReached, g.Truncated, g.StreamError)
}
