package main

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

// settleFake is a clock whose sleeps move it, so a settle can be timed without
// waiting.
type settleFake struct {
	ns     uint64
	sleeps []time.Duration
}

func (f *settleFake) clock() settleClock {
	return settleClock{
		now: func() uint64 { return f.ns },
		sleep: func(_ context.Context, d time.Duration) error {
			f.sleeps = append(f.sleeps, d)
			f.ns += uint64(d)
			return nil
		},
	}
}

func okCensusSource() censusSource {
	return censusSource{Socket: "/run/x.sock", Query: func(context.Context, string) (censusRecord, error) {
		return *cleanCensus(cleanCounters(0)), nil
	}}
}

// The post read asked for 0.6 s after the drain sleeps the remaining 1.4 s and
// records at least the settle.
func TestSettleSleepsTheRemainder(t *testing.T) {
	const drainEnd = 5_000_000_000
	f := &settleFake{ns: drainEnd + uint64(600*time.Millisecond)}
	st := censusSettling{Clock: f.clock(), DrainEndNS: drainEnd, Drained: true}
	if err := st.wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.sleeps, []time.Duration{1400 * time.Millisecond}) {
		t.Fatalf("sleeps = %v, want [1.4s]", f.sleeps)
	}
	var ev accountingEvidence
	ev.CensusPre = cleanCensus(cleanCounters(0))
	ev.closeAccounting(context.Background(), okCensusSource(), st)
	if ev.CensusSettleMS == nil || *ev.CensusSettleMS < minCensusSettleMS || !ev.LoadDrained {
		t.Fatalf("settle %v drained %v, want >= %d and drained", ev.CensusSettleMS, ev.LoadDrained, minCensusSettleMS)
	}
}

// Waits that already ran past the settle (the drain and quiesce) are not
// followed by another sleep.
func TestSettleDoesNotSleepWhenAlreadyPast(t *testing.T) {
	f := &settleFake{ns: uint64(3 * time.Second)}
	st := censusSettling{Clock: f.clock(), DrainEndNS: 0, Drained: true}
	if err := st.wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.sleeps) != 0 {
		t.Fatalf("slept %v after the settle had passed", f.sleeps)
	}
}

// Without a clock nothing sleeps and nothing is recorded.
func TestSettleWithoutClockRecordsNothing(t *testing.T) {
	st := censusSettling{DrainEndNS: 1, Drained: true}
	if err := st.wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	var ev accountingEvidence
	ev.closeAccounting(context.Background(), okCensusSource(), st)
	if ev.CensusSettleMS != nil {
		t.Fatalf("settle recorded as %d with no clock", *ev.CensusSettleMS)
	}
}

// A settle that is absent, short or measured from an undrained load is inputs
// missing, in every kind that carries an agent record.
func TestSettleGate(t *testing.T) {
	ms := func(v int64) *int64 { return &v }
	for _, c := range []struct {
		name    string
		settle  *int64
		drained bool
		missing bool
	}{
		{"absent", nil, true, true},
		{"short", ms(minCensusSettleMS - 1), true, true},
		{"undrained", ms(minCensusSettleMS + 500), false, true},
		{"exactly the settle", ms(minCensusSettleMS), true, false},
		{"longer", ms(minCensusSettleMS + 500), true, false},
	} {
		for _, k := range mapperKinds {
			rec := cleanAgentRecord(k.kind)
			rec.CensusSettleMS, rec.LoadDrained = c.settle, c.drained
			res := agentGateReasons(k.kind, rec)
			got := slices.ContainsFunc(res.Missing, func(m string) bool { return strings.HasPrefix(m, "census_settle") })
			if got != c.missing {
				t.Errorf("%s %s: census_settle missing = %v, want %v (findings %+v)", c.name, k.kind, got, c.missing, res.Findings)
			}
			if c.missing && findingFor(res, codeAgentInputsMissing) == nil {
				t.Errorf("%s %s: no agent_inputs_missing finding", c.name, k.kind)
			}
			if !c.missing && res.blocks() {
				t.Errorf("%s %s: clean record blocks: %+v", c.name, k.kind, res.Findings)
			}
		}
	}
}

// The settle comes after the window's end read (e1): the load is stopped and
// the arm's edges are taken before the arm sleeps for it.
func TestOverheadSettleComesAfterTheWindowEdges(t *testing.T) {
	stubTruthIdentity(t)
	h := newFakeHost(t)
	env := h.env()
	env.monoNow, env.sleep = h.vMono, h.vSleepOnly
	arm, err := runArm(context.Background(), env, testOverheadConfig(t, overheadOnOff), 0, 0, "on")
	if err != nil {
		t.Fatal(err)
	}
	log := h.logCopy()
	stop := slices.Index(log, "stop-load")
	if stop < 0 {
		t.Fatalf("no stop-load in %v", log)
	}
	// Each window edge ends with the generator's counts, so e1 is the last
	// "load" before the load stops.
	e1 := slices.Index(log[:stop], "load")
	for i, e := range log[:stop] {
		if e == "load" {
			e1 = i
		}
	}
	settleAt := slices.Index(log, "sleep "+censusSettle.String())
	if e1 < 0 || settleAt < 0 || settleAt < e1 {
		t.Fatalf("window end read at %d, settle sleep at %d: want the settle after e1 in %v", e1, settleAt, log)
	}
	if arm.Agent == nil || arm.Agent.CensusSettleMS == nil || *arm.Agent.CensusSettleMS < minCensusSettleMS || !arm.Agent.LoadDrained {
		t.Fatalf("on arm settle = %+v", arm.Agent)
	}
}

// A clock that read 0 at the drain has no drain time: no settle is recorded, so
// the mapper sees it missing rather than a settle as long as the uptime.
func TestSettleWithZeroDrainReadingRecordsNothing(t *testing.T) {
	f := &settleFake{ns: uint64(10 * time.Second)}
	st := censusSettling{Clock: f.clock(), DrainEndNS: 0, Drained: true}
	var ev accountingEvidence
	ev.CensusPre = cleanCensus(cleanCounters(0))
	ev.closeAccounting(context.Background(), okCensusSource(), st)
	if ev.CensusSettleMS != nil {
		t.Fatalf("settle recorded as %d from a drain reading of 0", *ev.CensusSettleMS)
	}
	rec := cleanAgentRecord(kindLossRun)
	rec.CensusSettleMS, rec.LoadDrained = ev.CensusSettleMS, ev.LoadDrained
	res := agentGateReasons(kindLossRun, rec)
	if !slices.ContainsFunc(res.Missing, func(m string) bool { return strings.HasPrefix(m, "census_settle") }) {
		t.Fatalf("mapper did not see the settle missing: %v", res.Missing)
	}
}
