package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// truthFake is a daemon's window history for cpuArmTruth.
type truthFake struct {
	windows  windowsWire
	queryErr error
	curErr   error
	// current is what CurrentStart reports.
	current uint64
	polls   int
	since   uint64
	queries int
}

func (f *truthFake) source() windowTruthSource {
	return windowTruthSource{
		Query: func(_ context.Context, _ string, since uint64) (windowsWire, error) {
			f.queries++
			f.since = since
			return f.windows, f.queryErr
		},
		CurrentStart: func(*http.Client, string) (uint64, error) {
			f.polls++
			return f.current, f.curErr
		},
	}
}

func stubTruthIdentity(t *testing.T) {
	t.Helper()
	oldComm, oldNS := selfComm, readPIDNamespaceLink
	selfComm = func() (string, error) { return gtTestComm, nil }
	readPIDNamespaceLink = func() (string, error) { return initPIDNamespace, nil }
	t.Cleanup(func() { selfComm, readPIDNamespaceLink = oldComm, oldNS })
}

const (
	truthTarget  = "127.0.0.1:9000"
	truthStart   = 1000
	truthEnd     = 9000
	truthSocket  = "/run/x.sock"
	truthBaseURL = "http://127.0.0.1:1"
)

func genWire(attempts, established, failed uint64) windowEdgeWire {
	return windowEdgeWire{TGID: uint32(os.Getpid()), Command: gtTestComm, DestinationAddr: "127.0.0.1", DestinationPort: 9000,
		Attempts: attempts, Established: established, Failed: failed}
}

func foreignWire() windowEdgeWire {
	return windowEdgeWire{TGID: 7, Command: "curl", DestinationAddr: "10.0.0.1", DestinationPort: 80, Attempts: 9, Established: 9}
}

// goodWindows holds the arm's 600 dials across two windows, with a window
// before the load, one after the drain end, and foreign edges.
func goodWindows() windowsWire {
	return windowsWire{Windows: []windowWire{
		{StartNS: 100, EndNS: 900, Edges: []windowEdgeWire{genWire(50, 50, 0)}},                    // ended before the load
		{StartNS: 500, EndNS: 5500, Edges: []windowEdgeWire{genWire(300, 300, 0), foreignWire()}},  // overlaps the start
		{StartNS: 5600, EndNS: 10600, Edges: []windowEdgeWire{genWire(300, 300, 0)}},               // overlaps the end
		{StartNS: 10700, EndNS: 15700, Edges: []windowEdgeWire{genWire(50, 50, 0), foreignWire()}}, // starts after the drain
	}}
}

func truthSetup(t *testing.T, f *truthFake) (*overheadEnv, cpuTruthInput) {
	t.Helper()
	stubTruthIdentity(t)
	env := newFakeHost(t).env()
	// A clock that only the waits move, so the 10 s wait takes no real time.
	now := time.Unix(1_700_000_000, 0)
	env.now = func() time.Time { return now }
	env.sleep = func(_ context.Context, d time.Duration) error { now = now.Add(d); return nil }
	env.monoNow = func() uint64 { return truthEnd }
	env.windowTruth = f.source()
	env.intervals = &intervalLog{}
	id := env.intervals.add(loadInterval{Label: "on", Block: 0, Position: 0, StartNS: truthStart, EndNS: truthEnd})
	return env, cpuTruthInput{
		Target: truthTarget, NumIPs: 1, Socket: truthSocket, Base: truthBaseURL, IntervalID: id,
		LoadStartNS: truthStart, LoadEndNS: truthEnd, Drained: true,
		Final: loadCounts{Attempts: 600, ConnectCalls: 600},
	}
}

func TestSelectWindowsByOverlap(t *testing.T) {
	ws := []windowWire{
		{StartNS: 0, EndNS: 1000},    // ends exactly at the load start: not in it
		{StartNS: 500, EndNS: 1500},  // holds the start
		{StartNS: 2000, EndNS: 3000}, // inside
		{StartNS: 9000, EndNS: 9500}, // starts exactly at the drain end: holds it
		{StartNS: 9001, EndNS: 9500}, // starts after
	}
	got := selectWindows(ws, 1000, 9000)
	var starts []uint64
	for _, w := range got {
		starts = append(starts, w.StartNS)
	}
	if !slices.Equal(starts, []uint64{500, 2000, 9000}) {
		t.Fatalf("selected windows starting %v, want [500 2000 9000]", starts)
	}
}

func TestCPUArmTruthPassesOnSummedWindows(t *testing.T) {
	f := &truthFake{windows: goodWindows(), current: truthEnd + 1}
	env, in := truthSetup(t, f)
	g, err := env.cpuArmTruth(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if g.Status != gtPass || len(g.InputsMissing) != 0 || g.Check == nil {
		t.Fatalf("status %q missing %v check %+v", g.Status, g.InputsMissing, g.Check)
	}
	if g.WindowsRead != 4 || g.WindowsUsed != 2 || g.Check.WindowsSummed != 2 {
		t.Fatalf("read %d used %d summed %d, want 4 2 2", g.WindowsRead, g.WindowsUsed, g.Check.WindowsSummed)
	}
	if g.Check.GeneratorEstablished != 600 || g.Check.GeneratorAttempts != 600 || g.Check.ForeignEdges != 0 {
		t.Fatalf("check %+v", g.Check)
	}
	if f.since != truthStart || f.queries != 1 {
		t.Fatalf("one read with since_ns at the load start: since %d queries %d", f.since, f.queries)
	}
}

func TestCPUArmTruthCountsComeFromTheGenerator(t *testing.T) {
	f := &truthFake{windows: goodWindows(), current: truthEnd + 1}
	env, in := truthSetup(t, f)
	// 8 dials failed before connect and 2 failed at connect: the dialer made 592
	// connect calls and 590 of them succeeded. The agent's 600 are more than
	// the generator made.
	in.Final = loadCounts{Attempts: 600, Errors: 10, Preconnect: 8, ConnectCalls: 592}
	g, _ := env.cpuArmTruth(context.Background(), in)
	if g.Status != gtFail || g.Check == nil || g.Check.ConnectCalls != 592 || g.Check.Successes != 590 || g.Check.FailedConnects != 2 {
		t.Fatalf("generator counts: %+v", g.Check)
	}
	if !slices.Contains(g.Check.Failures, gtFailAttemptsOvercount) || !slices.Contains(g.Check.Failures, gtFailEstablishedOvercount) {
		t.Fatalf("failures %v", g.Check.Failures)
	}
}

func TestCPUArmTruthEdgeOverflowIsInputsMissing(t *testing.T) {
	f := &truthFake{windows: goodWindows(), current: truthEnd + 1}
	f.windows.Windows[1].EdgeCardinalityOverflow = 3 // a window the arm uses
	env, in := truthSetup(t, f)
	g, _ := env.cpuArmTruth(context.Background(), in)
	if g.Status != gtInputsMissing || !slices.Contains(g.InputsMissing, gtMissEdgeOverflow) || g.UsedEdgeOverflow != 3 || g.Check != nil {
		t.Fatalf("status %q missing %v used overflow %d", g.Status, g.InputsMissing, g.UsedEdgeOverflow)
	}
	// An overflow in a window the arm does not use does not matter.
	f2 := &truthFake{windows: goodWindows(), current: truthEnd + 1}
	f2.windows.Windows[0].EdgeCardinalityOverflow = 3
	env2, in2 := truthSetup(t, f2)
	if g, _ := env2.cpuArmTruth(context.Background(), in2); g.Status != gtPass {
		t.Fatalf("an unused window's overflow: %q %v", g.Status, g.InputsMissing)
	}
}

// Each poll for the last window must be a new connection to the daemon, since
// the aggregator closes a window on the next event and a connect is the event,
// and the arm records how many connects its polls made.
func TestCPUArmTruthNudgesAreFreshCounted(t *testing.T) {
	var polls, conns atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/top" {
			http.NotFound(w, r)
			return
		}
		polls.Add(1)
		// The window starts after the load's end on the third poll.
		start := uint64(truthEnd)
		if polls.Load() >= 3 {
			start = truthEnd + 1
		}
		w.Header().Set(syncedHeader, "1")
		_, _ = fmt.Fprintf(w, `{"window":{"start_ns":%d,"end_ns":%d},"ranked":[]}`, start, start+5)
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)

	f := &truthFake{windows: goodWindows()}
	env, in := truthSetup(t, f)
	env.windowTruth.CurrentStart = liveWindowTruthSource().CurrentStart
	in.Base = srv.URL
	g, err := env.cpuArmTruth(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if g.Status != gtPass {
		t.Fatalf("status %q missing %v", g.Status, g.InputsMissing)
	}
	if polls.Load() != 3 || conns.Load() != polls.Load() || g.Nudges != uint64(polls.Load()) {
		t.Fatalf("polls %d server connections %d recorded nudges %d", polls.Load(), conns.Load(), g.Nudges)
	}
}

func TestCPUArmTruthWaitsForTheLastWindow(t *testing.T) {
	f := &truthFake{windows: goodWindows(), current: truthEnd} // not after the drain end
	env, in := truthSetup(t, f)
	g, err := env.cpuArmTruth(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if g.Status != gtInputsMissing || !slices.Contains(g.InputsMissing, gtMissWindowNotComplete) {
		t.Fatalf("status %q missing %v", g.Status, g.InputsMissing)
	}
	if f.queries != 0 {
		t.Fatal("windows must not be read before the last one completed")
	}
	// One window length and the margin, polled every windowWaitPoll.
	if g.WaitedMS < 10000 || g.WaitedMS > 10500 || f.polls < 30 {
		t.Fatalf("waited %d ms over %d polls", g.WaitedMS, f.polls)
	}
}

func TestCPUArmTruthInputsMissing(t *testing.T) {
	cases := []struct {
		name string
		edit func(f *truthFake, in *cpuTruthInput, env *overheadEnv)
		want string
	}{
		{"dropped window", func(f *truthFake, _ *cpuTruthInput, _ *overheadEnv) { f.windows.Dropped = true }, gtMissWindowDropped},
		{"daemon error on read", func(f *truthFake, _ *cpuTruthInput, _ *overheadEnv) { f.queryErr = errors.New("boom") }, gtMissDaemonError},
		{"daemon error on wait", func(f *truthFake, _ *cpuTruthInput, _ *overheadEnv) { f.curErr = errors.New("refused") }, gtMissDaemonError},
		{"load not drained", func(_ *truthFake, in *cpuTruthInput, _ *overheadEnv) { in.Drained = false }, gtMissLoadNotDrained},
		{"no load interval", func(_ *truthFake, in *cpuTruthInput, _ *overheadEnv) { in.LoadStartNS = 0 }, gtMissLoadInterval},
		{"no window source", func(_ *truthFake, _ *cpuTruthInput, env *overheadEnv) { env.windowTruth = windowTruthSource{} }, gtMissWindowSource},
		{"bad --window", func(_ *truthFake, in *cpuTruthInput, _ *overheadEnv) { in.Window = "soon" }, gtMissWindowLength},
		{"window overlaps another arm", func(_ *truthFake, _ *cpuTruthInput, env *overheadEnv) {
			env.intervals.add(loadInterval{Label: "off", Block: 0, Position: 1, StartNS: 5000, EndNS: 6000})
		}, gtMissArmOverlap},
		{"window overlaps an arm still running", func(_ *truthFake, _ *cpuTruthInput, env *overheadEnv) {
			env.intervals.add(loadInterval{Label: "off", Block: 0, Position: 1, StartNS: 7000})
		}, gtMissArmOverlap},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &truthFake{windows: goodWindows(), current: truthEnd + 1}
			env, in := truthSetup(t, f)
			c.edit(f, &in, env)
			g, err := env.cpuArmTruth(context.Background(), in)
			if err != nil {
				t.Fatal(err)
			}
			if g.Status != gtInputsMissing || !slices.Contains(g.InputsMissing, c.want) {
				t.Fatalf("status %q missing %v, want %q", g.Status, g.InputsMissing, c.want)
			}
			if g.Check != nil {
				t.Fatalf("the check must not run on missing inputs: %+v", g.Check)
			}
		})
	}
}

func TestCPUArmTruthOverlapNamesTheOtherArm(t *testing.T) {
	f := &truthFake{windows: goodWindows(), current: truthEnd + 1}
	env, in := truthSetup(t, f)
	env.intervals.add(loadInterval{Label: "off", Block: 3, Position: 1, StartNS: 5000, EndNS: 6000})
	g, _ := env.cpuArmTruth(context.Background(), in)
	if len(g.Detail) == 0 || !strings.Contains(g.Detail[0], "arm off (block 3, position 1)") {
		t.Fatalf("detail %v", g.Detail)
	}
	// An interval wholly after both windows' span does not matter.
	f2 := &truthFake{windows: goodWindows(), current: truthEnd + 1}
	env2, in2 := truthSetup(t, f2)
	env2.intervals.add(loadInterval{Label: "off", StartNS: 20000, EndNS: 30000})
	if g, _ := env2.cpuArmTruth(context.Background(), in2); g.Status != gtPass {
		t.Fatalf("a later arm must not matter: %q %v", g.Status, g.InputsMissing)
	}
}

func TestCPUArmTruthNoWindowsIsInputsMissing(t *testing.T) {
	f := &truthFake{windows: windowsWire{}, current: truthEnd + 1}
	env, in := truthSetup(t, f)
	g, _ := env.cpuArmTruth(context.Background(), in)
	if g.Status != gtInputsMissing || g.Check == nil || !slices.Contains(g.Check.InputsMissing, gtMissNoWindows) {
		t.Fatalf("status %q check %+v", g.Status, g.Check)
	}
}

func TestCPUArmTruthFailsOnAForeignEdge(t *testing.T) {
	f := &truthFake{windows: goodWindows(), current: truthEnd + 1}
	f.windows.Windows[2].Edges = append(f.windows.Windows[2].Edges, windowEdgeWire{
		TGID: 7, Command: "curl", DestinationAddr: "127.0.0.1", DestinationPort: 9000, Attempts: 1, Established: 1})
	env, in := truthSetup(t, f)
	g, _ := env.cpuArmTruth(context.Background(), in)
	if g.Status != gtFail || !slices.Contains(g.Check.Failures, "foreign_identity_edges") {
		t.Fatalf("status %q failures %v", g.Status, g.Check.Failures)
	}
}

func TestOffArmIsNotApplicable(t *testing.T) {
	stubTruthIdentity(t)
	h := newFakeHost(t)
	arm, err := runArm(context.Background(), h.env(), testOverheadConfig(t, overheadOnOff), 0, 1, "off")
	if err != nil {
		t.Fatal(err)
	}
	g := arm.GroundTruthCPU
	if g == nil || g.Status != gtNotApplicable || g.Check != nil || len(g.InputsMissing) != 0 {
		t.Fatalf("off arm ground_truth_cpu = %+v", g)
	}
}

func TestOnArmWithoutWindowSourceIsInputsMissing(t *testing.T) {
	stubTruthIdentity(t)
	h := newFakeHost(t)
	arm, err := runArm(context.Background(), h.env(), testOverheadConfig(t, overheadOnOff), 0, 0, "on")
	if err != nil {
		t.Fatal(err)
	}
	g := arm.GroundTruthCPU
	if g == nil || g.Status != gtInputsMissing || !slices.Contains(g.InputsMissing, gtMissWindowSource) {
		t.Fatalf("on arm ground_truth_cpu = %+v", g)
	}
}

// An on arm end to end on the fake host: the arm records its load interval,
// waits, reads once and checks the generator's final counts.
func TestOnArmRecordsGroundTruthFromWindows(t *testing.T) {
	stubTruthIdentity(t)
	h := newFakeHost(t)
	env := h.env()
	var clock uint64 = 1_000_000
	env.monoNow = func() uint64 { clock += 1000; return clock }
	env.intervals = &intervalLog{}
	var target string
	baseNewLoad := env.newLoad
	env.newLoad = func(spec loadSpec, tgt string) (loadGen, error) { target = tgt; return baseNewLoad(spec, tgt) }
	f := &truthFake{}
	env.windowTruth = windowTruthSource{
		Query: func(_ context.Context, _ string, since uint64) (windowsWire, error) {
			// The arm's own counts, as one window spanning the arm.
			c := h.load.Snapshot()
			host, port, _ := strings.Cut(target, ":")
			var p uint16
			for _, ch := range port {
				p = p*10 + uint16(ch-'0')
			}
			f.since = since
			return windowsWire{Windows: []windowWire{{StartNS: 1, EndNS: 1 << 60, Edges: []windowEdgeWire{{
				TGID: uint32(os.Getpid()), Command: gtTestComm, DestinationAddr: host, DestinationPort: p,
				Attempts: c.ConnectCalls, Established: c.Attempts - c.Errors,
			}}}}}, nil
		},
		CurrentStart: func(*http.Client, string) (uint64, error) { return 1 << 61, nil },
	}
	arm, err := runArm(context.Background(), env, testOverheadConfig(t, overheadOnOff), 0, 0, "on")
	if err != nil {
		t.Fatal(err)
	}
	g := arm.GroundTruthCPU
	if g == nil || g.Status != gtPass {
		t.Fatalf("ground_truth_cpu = %+v (check %+v)", g, g.Check)
	}
	if g.LoadStartNS == 0 || g.LoadEndNS <= g.LoadStartNS || f.since != g.LoadStartNS {
		t.Fatalf("load interval [%d,%d], read since %d", g.LoadStartNS, g.LoadEndNS, f.since)
	}
	if len(env.intervals.list) != 1 || env.intervals.list[0].EndNS != g.LoadEndNS {
		t.Fatalf("interval log %+v", env.intervals.list)
	}
}
