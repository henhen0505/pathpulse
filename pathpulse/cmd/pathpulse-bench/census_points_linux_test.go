//go:build linux

package main

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
)

// censusScript is a censusSource that records when it is asked and replies
// from scripted censuses: pre first, then post.
type censusScript struct {
	mu      sync.Mutex
	replies []censusRecord
	log     []string // "census", "dump"
	onCall  func(n int)
	socket  string
	queries int
}

func (c *censusScript) source(socket string) censusSource {
	c.socket = socket
	return censusSource{
		Socket: socket,
		Query: func(context.Context, string) (censusRecord, error) {
			c.mu.Lock()
			n := c.queries
			c.queries++
			c.log = append(c.log, "census")
			r := c.replies[min(n, len(c.replies)-1)]
			c.mu.Unlock()
			if c.onCall != nil {
				c.onCall(n)
			}
			return r, nil
		},
		Dump: func(context.Context) (map[uint64]struct{}, error) {
			c.mu.Lock()
			c.log = append(c.log, "dump")
			c.mu.Unlock()
			return cookies(), nil
		},
	}
}

// balancedCensuses is a pre and post census pair whose R is 0: 10 fentry runs,
// all inserted and emitted, one unclaimed entry left at post.
func balancedCensuses() (pre, post censusRecord) {
	return *fullCensus(0, nil), *fullCensus(1, map[string]uint64{
		"connect_started_emitted": 10, "metadata_insert_ok": 10, "outcome_emitted": 9,
	})
}

func TestOverheadOnArmCensusPoints(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	cfg := testOverheadConfig(t, overheadOnOff)
	pre, post := balancedCensuses()
	script := &censusScript{replies: []censusRecord{pre, post}}
	env := h.env()
	env.censusFor = func(socket string) censusSource {
		s := script.source(socket)
		q := s.Query
		s.Query = func(ctx context.Context, p string) (censusRecord, error) { h.logf("census"); return q(ctx, p) }
		d := s.Dump
		s.Dump = func(ctx context.Context) (map[uint64]struct{}, error) { h.logf("dump"); return d(ctx) }
		return s
	}
	arm, err := runArm(context.Background(), env, cfg, 0, 0, "on")
	if err != nil || len(arm.InvalidReasons) != 0 {
		t.Fatalf("arm = %v, %v", arm.InvalidReasons, err)
	}
	// The census goes to the daemon's own --socket path.
	if script.socket == "" || script.socket != h.spec.SocketPath {
		t.Errorf("census socket %q, daemon --socket %q", script.socket, h.spec.SocketPath)
	}
	// Exactly two censuses: before the load starts, and after the drain with
	// the dumps around it. Nothing inside the window.
	log := h.logCopy()
	var points []string
	for _, e := range log {
		if e == "census" || e == "dump" {
			points = append(points, e)
		}
	}
	if !slices.Equal(points, []string{"census", "dump", "census", "dump"}) {
		t.Fatalf("census/dump events = %v, want census, dump, census, dump", points)
	}
	first, second := indexOf(log, "census"), indexOf(log, "dump")
	load, stop := indexOf(log, "load"), indexOf(log, "stop-load")
	sigterm := indexOf(log, "sigterm")
	if !(indexOf(log, "start") < first && first < load) {
		t.Errorf("the m0 census (%d) must follow the daemon start and precede the load (%d): %v", first, load, log)
	}
	if !(stop < second && second < sigterm) {
		t.Errorf("the post census/dump (%d) must follow stop-load (%d) and precede the daemon stop (%d): %v", second, stop, sigterm, log)
	}
	for _, e := range log[load : stop+1] {
		if e == "census" || e == "dump" {
			t.Errorf("a census or dump inside the load window: %v", log)
		}
	}

	on := arm.Agent
	if on.CensusPre == nil || on.CensusPost == nil || on.DeadJoin == nil || on.Accounting == nil {
		t.Fatalf("evidence not recorded: %+v", on.accountingEvidence)
	}
	if on.CensusPre.Status != censusStatusOK || on.CensusPost.Unclaimed != 1 {
		t.Errorf("raw censuses not recorded: %+v / %+v", on.CensusPre, on.CensusPost)
	}
	if on.DeadJoin.Status != deadJoinOK {
		t.Errorf("dead join = %+v", on.DeadJoin)
	}
	a := on.Accounting
	if a.Verdict != accountingVerdictZero || !ptrEq(a.R, 0) || !ptrEq(a.H, 0) || !ptrEq(a.F, 10) {
		t.Errorf("accounting = %+v", a)
	}
}

// TestOverheadOnArmCensusFailureIsRecorded: a census that cannot be taken
// leaves H and R as inputs missing; the arm is not silently computed from
// /metrics, and the arm itself is not invalidated by it.
func TestOverheadOnArmCensusFailureIsRecorded(t *testing.T) {
	fastWaits(t)
	for _, tt := range []struct {
		name   string
		source func(socket string) censusSource
		want   string
	}{
		{"unstable post", func() func(string) censusSource {
			pre, _ := balancedCensuses()
			calls := 0
			return func(string) censusSource {
				return censusSource{Socket: "/s", Query: func(context.Context, string) (censusRecord, error) {
					calls++
					if calls == 1 {
						return pre, nil
					}
					return censusRecord{Status: censusStatusUnstable, Reason: "fentry_in_flight"}, nil
				}}
			}
		}(), "unstable: fentry_in_flight"},
		{"no census source", nil, "no census source"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newFakeHost(t)
			env := h.env()
			env.censusFor = tt.source
			arm, err := runArm(context.Background(), env, testOverheadConfig(t, overheadOnOff), 0, 0, "on")
			if err != nil {
				t.Fatal(err)
			}
			a := arm.Agent.Accounting
			if a == nil || a.Verdict != accountingVerdictNoData || a.R != nil || a.H != nil {
				t.Fatalf("accounting = %+v, want inputs missing and no value", a)
			}
			if !strings.Contains(a.Reason, tt.want) {
				t.Errorf("reason = %q, want it to mention %q", a.Reason, tt.want)
			}
			if len(arm.InvalidReasons) != 0 {
				t.Errorf("a census failure invalidated the arm: %v", arm.InvalidReasons)
			}
		})
	}
}

func TestRunRatePointCensusPoints(t *testing.T) {
	skipIfShort(t)
	fastSequence(t)
	fakePATH(t, map[string]string{})
	target := selfTarget(t)

	d := newFakeDaemon(t, risingMetrics, func(int) fakeReply { return okReply(topBody(1_000)) })
	pre, post := balancedCensuses()
	script := &censusScript{replies: []censusRecord{pre, post}}
	var metricsAtCensus []int
	script.onCall = func(int) {
		m, _ := d.calls()
		metricsAtCensus = append(metricsAtCensus, m)
	}
	cfg := quickRateConfig(d, target)
	cfg.DaemonSocket = "/run/pathpulse/test.sock"
	cfg.censusFor = script.source

	res, err := runRatePoint(context.Background(), cfg, 100, 0, target)
	if err != nil {
		t.Fatalf("runRatePoint: %v", err)
	}
	if script.socket != "/run/pathpulse/test.sock" {
		t.Errorf("census socket = %q", script.socket)
	}
	// /metrics reads: 0 idle start, 1 outer pre, 2 inner pre, 3 inner post,
	// drain polls, then outer post last. The censuses sit at the outer bracket
	// only: one right after outer pre (2 reads so far), one after outer post.
	totalMetrics, _ := d.calls()
	if !slices.Equal(metricsAtCensus, []int{2, totalMetrics}) {
		t.Errorf("/metrics reads at each census = %v, want [2 %d]: the outer pre and post only, never the inner bracket", metricsAtCensus, totalMetrics)
	}
	if !slices.Equal(script.log, []string{"census", "dump", "census", "dump"}) {
		t.Errorf("census/dump order = %v, want census, then dump, census, dump", script.log)
	}
	if res.CensusPre == nil || res.CensusPost == nil || res.DeadJoin == nil || res.Accounting == nil {
		t.Fatalf("evidence not recorded: %+v", res.accountingEvidence)
	}
	if a := res.Accounting; a.Verdict != accountingVerdictZero || !ptrEq(a.R, 0) || !ptrEq(a.F, 10) {
		t.Errorf("accounting = %+v", a)
	}
}

// TestRunRatePointWithoutSocketRecordsMissingInputs: no --daemon-socket means
// H and R are inputs missing, with the reason, and the run still completes.
func TestRunRatePointWithoutSocketRecordsMissingInputs(t *testing.T) {
	skipIfShort(t)
	fastSequence(t)
	fakePATH(t, map[string]string{})
	target := selfTarget(t)
	d := newFakeDaemon(t, risingMetrics, func(int) fakeReply { return okReply(topBody(1_000)) })
	res, err := runRatePoint(context.Background(), quickRateConfig(d, target), 100, 0, target)
	if err != nil {
		t.Fatal(err)
	}
	a := res.Accounting
	if a == nil || a.Verdict != accountingVerdictNoData || a.R != nil || res.CensusPre.Status != censusStatusNotTaken {
		t.Errorf("accounting = %+v, pre census %+v", a, res.CensusPre)
	}
}

func TestReconcileTrialCensusPoints(t *testing.T) {
	const win = uint64(1_000_000)
	const succ, ref = harnessN - harnessRefused, harnessRefused
	h := newTrialHarness(t,
		func(h *trialHarness) topResponse { return h.topFor(win, 4, 4, 2, 2) },
		func(h *trialHarness) topResponse { return h.topFor(win, 4+succ, 4+succ, 2+ref, 2+ref) },
		allCounters(nil), allCounters(nil), nil)
	pre, post := balancedCensuses()
	script := &censusScript{replies: []censusRecord{pre, post}}
	h.cfg.DaemonSocket = "/run/pathpulse/rc.sock"
	h.cfg.censusFor = script.source
	trial, err := runReconcileTrial(context.Background(), h.cfg, 0, h.plan)
	if err != nil {
		t.Fatalf("runReconcileTrial: %v", err)
	}
	if script.socket != "/run/pathpulse/rc.sock" || script.queries != 2 {
		t.Errorf("socket %q, %d censuses, want the daemon socket and 2", script.socket, script.queries)
	}
	if !slices.Equal(script.log, []string{"census", "dump", "census", "dump"}) {
		t.Errorf("order = %v", script.log)
	}
	if trial.Accounting == nil || trial.Accounting.Verdict != accountingVerdictZero || trial.CensusPre == nil || trial.CensusPost == nil {
		t.Errorf("evidence = %+v", trial.accountingEvidence)
	}
}
