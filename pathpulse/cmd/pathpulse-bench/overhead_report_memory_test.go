package main

import (
	"strings"
	"testing"
)

// ohrOnArms returns the on arms of a report's blocks.
func ohrOnArms(rep *overheadReport) []*armResult {
	var out []*armResult
	for i := range rep.Blocks {
		for j := range rep.Blocks[i].Arms {
			if rep.Blocks[i].Arms[j].AgentPresent {
				out = append(out, &rep.Blocks[i].Arms[j])
			}
		}
	}
	return out
}

func memoryOf(rep overheadReport, role string) memoryVerdict {
	return memoryVerdictFor([]roleInput{{role, overheadInput{Rep: rep}}})
}

// Every on arm counts, whatever its block's recomputed status: invalid and
// excluded blocks cannot hide the worst VmHWM.
func TestMemoryVerdictCountsEveryOnArm(t *testing.T) {
	on := ohrReport(overheadOnOff, "fixed:1000", append(append([]float64{}, ohrOnDeltas...), 0.5, 0.5), nil)
	// Block 10 fails the treatment check (invalid); block 11 is over the steal
	// limit (excluded). Both carry the largest high-water marks.
	invalid, excluded := &on.Blocks[10], &on.Blocks[11]
	invalid.Status = blockInvalid
	excluded.Status = blockExcludedSteal
	for j := range invalid.Arms {
		if g := invalid.Arms[j].Agent; g != nil {
			g.Treatment = &treatmentCheck{Pass: false}
			g.VmHWMBytes = 200 * mibBytes
		}
		excluded.Arms[j].System.StealPctOfTotal = 2
		if g := excluded.Arms[j].Agent; g != nil {
			g.VmHWMBytes = 90 * mibBytes
		}
	}
	on.tally()
	onIn := ohrWrite(t, on, nil)
	aaIn := ohrWrite(t, ohrReport(overheadAA, "fixed:1000", ohrAADeltas, nil), nil)
	v, err := buildOverheadVerdict(onIn, aaIn, nil, nil, nil, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	m := v.Memory
	if m.MaxVmHWMBytes != 200*mibBytes || m.VerdictCode != verdictExceeds || len(m.Arms) != 12 {
		t.Fatalf("memory %+v", m)
	}
	statuses := map[string]int{}
	for _, a := range m.Arms {
		statuses[a.Status]++
		if a.Report != roleFixedOnOff {
			t.Errorf("row report %q", a.Report)
		}
	}
	if statuses[blockValid] != 10 || statuses[blockInvalid] != 1 || statuses[blockExcludedSteal] != 1 {
		t.Errorf("statuses %v", statuses)
	}
	// The per-report diagnostic still covers the used blocks only.
	if d := v.CPUDelta.OnOff.Memory; d == nil || d.MaxVmHWMBytes != 40*mibBytes {
		t.Errorf("diagnostic %+v", d)
	}
	// An invalid block makes the result unpublishable by its own reason; the
	// memory section itself has every record.
	if v.Publishable || !m.Publishable {
		t.Errorf("publishable %v memory %v", v.Publishable, m.Publishable)
	}
}

func TestMemoryVerdictBudgetEdge(t *testing.T) {
	for _, c := range []struct {
		name  string
		bytes uint64
		code  string
	}{
		{"one byte under", 75*mibBytes - 1, verdictWithin},
		{"exactly 75 MiB", 75 * mibBytes, verdictExceeds},
		{"over", 75*mibBytes + 1, verdictExceeds},
	} {
		rep := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
		ohrOnArms(&rep)[4].Agent.VmHWMBytes = c.bytes
		m := memoryOf(rep, roleFixedOnOff)
		if m.VerdictCode != c.code || m.MaxVmHWMBytes != c.bytes || !m.Publishable {
			t.Errorf("%s: %+v", c.name, m)
		}
	}
	if scopeMemoryMiB != 75 || memoryTargetBytes != 75*mibBytes {
		t.Errorf("budget %d MiB, %d bytes", scopeMemoryMiB, memoryTargetBytes)
	}
}

func TestMemoryVerdictMissingRecord(t *testing.T) {
	// A zero VmHWM on an arm that reached its window.
	rep := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
	ohrOnArms(&rep)[2].Agent.VmHWMBytes = 0
	m := memoryOf(rep, roleFixedOnOff)
	if m.Publishable || len(m.Missing) != 1 || m.Missing[0].Block != 2 || !hasReason(m.Unpublishable, codeMemoryRecordMissing+": fixed-onoff block 2") || len(m.Arms) != 9 {
		t.Errorf("zero hwm: %+v", m)
	}
	// No agent record on an arm that reached its window.
	rep = ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
	ohrOnArms(&rep)[5].Agent = nil
	if m = memoryOf(rep, roleFixedOnOff); m.Publishable || len(m.Missing) != 1 || m.Missing[0].Detail != "no agent record" {
		t.Errorf("no agent record: %+v", m)
	}
	// An arm that never reached its window is not counted as missing.
	rep = ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
	a := ohrOnArms(&rep)[6]
	a.Agent, a.System, a.WindowSeconds = nil, nil, 0
	if m = memoryOf(rep, roleFixedOnOff); !m.Publishable || len(m.Missing) != 0 {
		t.Errorf("arm without a window: %+v", m)
	}
	// Nothing recorded at all is not a pass.
	rep = ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
	for _, a := range ohrOnArms(&rep) {
		a.Agent, a.System, a.WindowSeconds = nil, nil, 0
	}
	if m = memoryOf(rep, roleFixedOnOff); m.Publishable || !hasReason(m.Unpublishable, "no on arm recorded a VmHWM") {
		t.Errorf("no records: %+v", m)
	}
	// Through the verdict: the whole result is unpublishable.
	v, err := ohrVerdict(t, func(r *overheadReport) { ohrOnArms(r)[1].Agent.VmHWMBytes = 0 }, nil, false)
	if err != nil || v.Publishable || v.Memory.Publishable || !v.CPUDelta.Publishable {
		t.Errorf("verdict: %v publishable %v memory %v", err, v.Publishable, v.Memory.Publishable)
	}
	if !strings.Contains(v.summary(), "[memory] "+codeMemoryRecordMissing) {
		t.Error("summary lacks the memory reason")
	}
}

func TestMemoryVerdictFixedOnlyNoteAndClosed(t *testing.T) {
	v, err := ohrVerdict(t, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Memory.Notes) != 1 || v.Memory.Notes[0] != "fixed-load only" || len(v.Memory.Arms) != 10 || v.Memory.MaxVmHWMBytes != 40*mibBytes || v.Memory.VerdictCode != verdictWithin {
		t.Errorf("fixed only: %+v", v.Memory)
	}
	// With closed reports the note goes away and the closed on arms count.
	v, err = ohrCalVerdict(t, "closed:64", ohrCal(t, 64), func(r *overheadReport) {
		if r.OverheadMode == overheadOnOff {
			ohrOnArms(r)[3].Agent.VmHWMBytes = 90 * mibBytes
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	m := v.Memory
	if len(m.Notes) != 0 || len(m.Arms) != 20 || m.MaxVmHWMBytes != 90*mibBytes || m.VerdictCode != verdictExceeds {
		t.Fatalf("closed: %+v", m)
	}
	roles := map[string]int{}
	for _, a := range m.Arms {
		roles[a.Report]++
	}
	if roles[roleFixedOnOff] != 10 || roles[roleClosedOnOff] != 10 {
		t.Errorf("rows by report %v", roles)
	}
}
