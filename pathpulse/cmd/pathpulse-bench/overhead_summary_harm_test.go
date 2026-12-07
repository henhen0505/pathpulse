package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// The summary lists every counted-harm row of every used instance's verdict, and
// of a replaced instance's verdict in its evidence, with the instance and a
// replaced flag. The rows carry kind, every counted item, F and C.
func TestSummaryListsCountedHarmRows(t *testing.T) {
	f := newSumFixture(t, false)
	// A verdict's rows are what overhead-report wrote; give the used instance a
	// recognizable one and the replaced instance's evidence another.
	f1, c1, o1 := int64(1000), int64(940), int64(60)
	f.ins[0].V.AgentHarm = []agentHarmRow{{
		Role: roleFixedOnOff, Where: "block 2 arm on", Status: blockValid, Kind: kindFixedBlock,
		Connections: &f1, GeneratorConnects: &c1, OtherConnects: &o1,
		Counted: []agentMeasure{{Item: statStaleOutcomeLost, N: 0}}, Reported: []agentMeasure{}, PerConnection: map[string]float64{}, BlockingCodes: []string{},
	}}
	f.addReplacedByVerdict("A", 0, func(v *overheadVerdict) {
		v.AgentHarm = []agentHarmRow{{
			Role: roleLossRun, Where: "rate 1000 repeat 1", Status: "repeat", Kind: kindLossRun, Connections: &f1,
			Counted: []agentMeasure{}, Reported: []agentMeasure{}, PerConnection: map[string]float64{}, BlockingCodes: []string{},
		}}
	})
	s, err := f.build()
	if err != nil {
		t.Fatal(err)
	}
	var used, replaced, other int
	for _, r := range s.AgentHarm {
		switch {
		case r.Replaced && r.InstanceID == testReplacedID && r.Setup == "A" && r.Kind == kindLossRun:
			replaced++
		case !r.Replaced && r.InstanceID == f.ins[0].V.Host.InstanceID && r.Where == "block 2 arm on":
			used++
			if r.Kind != kindFixedBlock || r.Connections == nil || *r.Connections != 1000 || *r.GeneratorConnects != 940 || *r.OtherConnects != 60 ||
				len(r.Counted) != 1 || r.Counted[0].Item != statStaleOutcomeLost {
				t.Errorf("used row %+v", r)
			}
		case r.Replaced:
			t.Errorf("unexpected replaced row %+v", r)
		default:
			other++
		}
	}
	if used != 1 || replaced != 1 {
		t.Errorf("used %d replaced %d of %d rows", used, replaced, len(s.AgentHarm))
	}
	// The other instances' real rows are there too: one per on arm and repeat.
	if other == 0 {
		t.Error("the other instances have no rows")
	}

	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var back struct {
		Rows []map[string]any `json:"agent_counted_harm"`
	}
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"setup", "instance_id", "replaced", "kind", "counted_harm", "connections", "generator_connects", "connects_not_generated"} {
		if len(back.Rows) == 0 {
			t.Fatal("no rows in the JSON")
		}
		if _, ok := back.Rows[0][key]; !ok {
			t.Errorf("row has no %q: %v", key, back.Rows[0])
		}
	}
}

// A replaced instance with no verdict in its evidence contributes no rows; the
// list is still an array, never null.
func TestSummaryHarmRowsAreAnArrayWithoutAnyRows(t *testing.T) {
	f := newSumFixture(t, false)
	for i := range f.ins {
		f.ins[i].V.AgentHarm = nil
	}
	s, err := f.build()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"agent_counted_harm":[]`) {
		t.Errorf("rows are not an empty array: %.200s", raw)
	}
}

// The summary refuses a verdict whose row says F - C wrongly, and one whose
// skipped-work bound does not add up.
func TestSummaryChecksHarmRowsAndSkippedWork(t *testing.T) {
	f := newSumFixture(t, false)
	f1, c1, o1 := int64(1000), int64(940), int64(61)
	f.ins[0].V.AgentHarm = []agentHarmRow{{
		Role: roleFixedOnOff, Where: "block 2 arm on", Kind: kindFixedBlock, Connections: &f1, GeneratorConnects: &c1, OtherConnects: &o1,
	}}
	wantRefusal(t, "F - C", f.refusals(), "connects_not_generated")

	f = newSumFixture(t, false)
	c := &f.ins[1].V.CPUDelta
	c.SkippedWorkBoundPct = ptr(0.25)
	c.AdjustedCIHigh = ptr(*c.CIHigh + *c.RateShortfallAdjustmentPct + 0.25)
	q := *c.AdjustedCIHigh
	c.QuotedAdjustedHigh = &q
	c.CrossoverCI = nil
	wantRefusal(t, "headline bound that the result does not hold", f.refusals(), "is not the result's bound_pct")
}
