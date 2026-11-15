package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const mibBytes = 1 << 20

const (
	ohrBootID    = "707594fa-8a82-4507-a0be-6804e6b11cc8"
	ohrMachineID = "bbdf95118cce42af9e99afd423a275e2"
)

func ptr[T any](v T) *T { return &v }

func cleanBinary() binaryInfo {
	return binaryInfo{VCS: vcsInfo{Revision: "abc123", Modified: "false"}, GoVersion: "go1.27.1", Race: raceFalse}
}

// ohrArm builds one measured arm. The off arm's busy is the baseline.
func ohrArm(label string, pos int, agent bool, busy, succ, remainder float64) armResult {
	us := 100.0
	a := armResult{
		Label: label, Position: pos, AgentPresent: agent, InvalidReasons: []invalidReason{},
		System:              &sysCPU{BusyPct: busy, StealPctOfTotal: 0.1},
		Process:             &procCPU{WorkloadPct: 5, RemainderPct: remainder, AgentPresent: agent},
		CPUMicrosPerSuccess: &us,
		SuccessesPerSec:     succ,
	}
	if agent {
		a.Process.AgentPct = 1.5
		a.Agent = &onArmResult{
			PID: 1, Build: cleanBinary(), DrainStable: true,
			Config: daemonConfig{
				Flags:              []string{"run", "--http", "127.0.0.1:4000", "--socket", "/tmp/x/pathpulse.sock"},
				RingPollIntervalMS: ptr(uint64(shippedRingPollMS)),
			},
			Treatment:    &treatmentCheck{Pass: true},
			Loss:         &armLoss{},
			VmRSSBytes:   30 * mibBytes,
			VmHWMBytes:   40 * mibBytes,
			BPFMemBytes:  5 * mibBytes,
			BPFMemSource: "bpftool",
		}
	}
	return a
}

// ohrReport builds a complete report. deltas is the per-block busy
// difference (test minus ref); pct the per-block successes percent change.
func ohrReport(mode, load string, deltas, pct []float64) overheadReport {
	labels := armLabels(mode)
	steal := 5.0
	rep := overheadReport{
		reportHeader: reportHeader{Complete: true, Provenance: provenance{
			BenchBinary:  cleanBinary(),
			DaemonBinary: cleanBinary(),
			Host: hostInfo{
				KernelRelease: "6.6.0", VCPUs: 4, PreemptMode: "voluntary", BPFStatsEnabled: "0",
				BootID: ohrBootID, BootIDEnd: ohrBootID, MachineID: ohrMachineID, InstanceID: "i-0123456789abcdef0",
				ConfigHZ: "250", ConfigIRQTimeAccounting: "y", ConfigVirtCPUAccountGen: "not set", ConfigNoHZFull: "not set", NoHZFull: "none",
				TCPMaxTWBuckets: "131072", TCPTWReuse: "2", IPLocalPortRange: "32768	60999",
			},
			InstanceType: "m7i.xlarge",
			BenchConfig:  map[string]any{"warmup": "10s", "steady": "60s", "settle_tw": 100, "settle_max": "5m0s"},
		}},
		SchemaVersion: overheadSchemaVersion, Seed: 42, SeedSource: "derived", SeedMethod: seedMethod,
		Mode: "overhead", OverheadMode: mode, Load: load, StealLimitPct: steal, Requested: len(deltas),
		Blocks: []overheadBlock{},
	}
	if mode == overheadAA {
		rep.Provenance.DaemonBinary = binaryInfo{VCS: vcsInfo{Revision: "unknown", Modified: "unknown"}, Race: raceUnknown, Unavailable: "agent absent"}
	}
	for i, d := range deltas {
		p := 0.0
		if pct != nil {
			p = pct[i]
		}
		base := 10 + 0.01*float64(i)
		test := ohrArm(labels[0], 0, mode == overheadOnOff, base+d, 1000*(1+p/100), 0.2)
		ref := ohrArm(labels[1], 1, false, base, 1000, 0.2)
		order := []string{labels[0], labels[1]}
		arms := []armResult{test, ref}
		if i%2 == 1 {
			order = []string{labels[1], labels[0]}
			arms = []armResult{ref, test}
			arms[0].Position, arms[1].Position = 0, 1
		}
		rep.Blocks = append(rep.Blocks, overheadBlock{Index: i, Order: order, Status: blockValid, Arms: arms})
	}
	rep.tally()
	return rep
}

var (
	ohrOnDeltas = []float64{0.55, 0.45, 0.60, 0.50, 0.40, 0.65, 0.50, 0.55, 0.45, 0.50}
	ohrAADeltas = []float64{0.10, -0.10, 0.20, -0.20, 0.05, -0.05, 0.10, -0.10, 0.02, -0.02}
)

func ohrWrite(t *testing.T, rep overheadReport, mut func(map[string]any)) overheadInput {
	t.Helper()
	data, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if mut != nil {
		var m map[string]any
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatal(err)
		}
		mut(m)
		if data, err = json.Marshal(m); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), "r.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	in, err := loadOverheadInput(path)
	if err != nil {
		t.Fatal(err)
	}
	return in
}

func ohrFixedPair(t *testing.T, mutOn, mutAA func(*overheadReport)) (overheadInput, overheadInput) {
	t.Helper()
	on := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
	aa := ohrReport(overheadAA, "fixed:1000", ohrAADeltas, nil)
	if mutOn != nil {
		mutOn(&on)
	}
	if mutAA != nil {
		mutAA(&aa)
	}
	return ohrWrite(t, on, nil), ohrWrite(t, aa, nil)
}

func ohrVerdict(t *testing.T, mutOn, mutAA func(*overheadReport), allowDirty bool) (overheadVerdict, error) {
	t.Helper()
	on, aa := ohrFixedPair(t, mutOn, mutAA)
	return buildOverheadVerdict(on, aa, nil, nil, 3, allowDirty)
}

func hasReason(rs []string, sub string) bool {
	for _, r := range rs {
		if strings.Contains(r, sub) {
			return true
		}
	}
	return false
}

func TestVerdictWording(t *testing.T) {
	ci := func(lo, hi float64) pairedStats {
		return pairedStats{N: 10, Mean: (lo + hi) / 2, CILow: lo, CIHigh: hi}
	}
	for _, c := range []struct {
		name     string
		s        pairedStats
		code     string
		contains []string
	}{
		{"within", ci(0.5, 1.5), verdictWithin, []string{"within budget"}},
		{"within resolved negative", ci(-2, -1), verdictWithin, []string{"within budget"}},
		{"exceeds", ci(3.5, 4.5), verdictExceeds, []string{"exceeds budget"}},
		{"no difference, upper below budget", ci(-0.2, 0.8), verdictNoDiff, []string{"no difference resolved, at most 0.800", "within budget"}},
		{"no difference, upper above budget", ci(-0.2, 3.5), verdictNoDiff, []string{"no difference resolved, at most 3.500", "within budget is not shown"}},
		{"straddles budget", ci(1, 5), verdictInconclusive, []string{"inconclusive"}},
		{"lower bound exactly 0", ci(0, 1), verdictNoDiff, []string{"no difference resolved, at most 1.000"}},
	} {
		code, text := cpuVerdict(c.s, 3)
		if code != c.code {
			t.Errorf("%s: code %s want %s (%s)", c.name, code, c.code, text)
		}
		for _, sub := range c.contains {
			if !strings.Contains(text, sub) {
				t.Errorf("%s: %q lacks %q", c.name, text, sub)
			}
		}
		if strings.Contains(strings.ToLower(text), "no overhead") {
			t.Errorf("%s: %q says no overhead", c.name, text)
		}
	}
	// CI equal to the budget at the lower edge is not "exceeds".
	if code, _ := cpuVerdict(ci(3, 4), 3); code == verdictExceeds {
		t.Error("lower bound == budget must not read as exceeds")
	}
}

func TestBasePublishable(t *testing.T) {
	v, err := ohrVerdict(t, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Publishable || len(v.CPUDelta.Unpublishable) != 0 {
		t.Fatalf("base fixture should be publishable: %v %v", v.Unpublishable, v.CPUDelta.Unpublishable)
	}
	if v.CPUDelta.VerdictCode != verdictWithin {
		t.Errorf("code %s: %s", v.CPUDelta.VerdictCode, v.CPUDelta.VerdictText)
	}
	if v.CPUDelta.NoiseFloorHalfWidth <= 0 || !v.CPUDelta.AAIncludesZero {
		t.Errorf("noise floor %v includesZero %v", v.CPUDelta.NoiseFloorHalfWidth, v.CPUDelta.AAIncludesZero)
	}
	// The headline is the system-wide delta; the agent process share is a component.
	if v.CPUDelta.OnOff.Headline.Stats.N != 10 || !near(v.CPUDelta.OnOff.Headline.Stats.Mean, 0.515, 1e-9) {
		t.Errorf("headline %+v", v.CPUDelta.OnOff.Headline.Stats)
	}
	var agent *namedStats
	for i := range v.CPUDelta.OnOff.Components {
		if strings.Contains(v.CPUDelta.OnOff.Components[i].Name, "agent process") {
			agent = &v.CPUDelta.OnOff.Components[i]
		}
	}
	if agent == nil || !near(agent.Stats.Mean, 1.5, 1e-9) || agent.Kind != "level" {
		t.Errorf("agent component %+v", agent)
	}
	if v.Throughput != nil {
		t.Error("no closed pair was given")
	}
}

func TestPublishabilityGatesEachAlone(t *testing.T) {
	seven := func(r *overheadReport) {
		r.Blocks = r.Blocks[:7]
		r.Requested = 7
		r.tally()
	}
	onArm := func(r *overheadReport) *onArmResult {
		for i := range r.Blocks[3].Arms {
			if r.Blocks[3].Arms[i].AgentPresent {
				return r.Blocks[3].Arms[i].Agent
			}
		}
		t.Fatal("no on arm")
		return nil
	}
	cases := []struct {
		name   string
		mutOn  func(*overheadReport)
		mutAA  func(*overheadReport)
		reason string
	}{
		{"n=7", seven, nil, "only 7 valid on-off blocks"},
		{"aa excludes 0", nil, func(r *overheadReport) {
			*r = ohrReport(overheadAA, "fixed:1000", []float64{1.0, 1.1, 0.9, 1.05, 0.95, 1.0, 1.02, 0.98}, nil)
		}, "A/A control CI"},
		{"treatment", func(r *overheadReport) { onArm(r).Treatment.Pass = false }, nil, "treatment check"},
		{"drain", func(r *overheadReport) { onArm(r).DrainStable = false }, nil, "drain not stable"},
		{"pipeline residual", func(r *overheadReport) { onArm(r).Loss.PipelineResidual = 2 }, nil, "pipeline_residual"},
		{"hook gap", func(r *overheadReport) { onArm(r).Loss.HookGap = 1 }, nil, "hook_gap"},
		{"insert fail", func(r *overheadReport) { onArm(r).Loss.MetadataInsertFailDelta = 3 }, nil, "metadata_insert_fail_delta"},
		{"decode", func(r *overheadReport) { onArm(r).Loss.DecodeErrorsDelta = 1 }, nil, "decode_errors_delta"},
		{"ring read", func(r *overheadReport) { onArm(r).Loss.RingReadErrorsDelta = 1 }, nil, "ring_read_errors_delta"},
	}
	for _, c := range cases {
		v, err := ohrVerdict(t, c.mutOn, c.mutAA, false)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if v.Publishable || !hasReason(v.CPUDelta.Unpublishable, c.reason) {
			t.Errorf("%s: publishable %v reasons %v", c.name, v.Publishable, v.CPUDelta.Unpublishable)
		}
		if len(v.CPUDelta.Unpublishable) != 1 {
			t.Errorf("%s: expected exactly one failed gate, got %v", c.name, v.CPUDelta.Unpublishable)
		}
	}
	// hook_gap <= 0 passes with a negative gap.
	v, err := ohrVerdict(t, func(r *overheadReport) { onArm(r).Loss.HookGap = -4 }, nil, false)
	if err != nil || !v.Publishable {
		t.Errorf("negative hook gap should pass: %v %v", err, v.CPUDelta.Unpublishable)
	}
	// n=8 passes.
	v, err = ohrVerdict(t, func(r *overheadReport) {
		r.Blocks = r.Blocks[:8]
		r.Requested = 8
		r.tally()
	}, nil, false)
	if err != nil || !v.Publishable {
		t.Errorf("n=8 should pass: %v %v", err, v.CPUDelta.Unpublishable)
	}
	// Insert failures also warn.
	v, _ = ohrVerdict(t, func(r *overheadReport) { onArm(r).Loss.MetadataInsertFailDelta = 3 }, nil, false)
	if !hasReason(v.CPUDelta.OnOff.Warnings, "investigate before quoting") {
		t.Errorf("warnings %v", v.CPUDelta.OnOff.Warnings)
	}
}

func TestRefusals(t *testing.T) {
	on0 := func(r *overheadReport) *onArmResult {
		for i := range r.Blocks[0].Arms {
			if r.Blocks[0].Arms[i].AgentPresent {
				return r.Blocks[0].Arms[i].Agent
			}
		}
		return nil
	}
	cases := []struct {
		name  string
		mutOn func(*overheadReport)
		mutAA func(*overheadReport)
		want  string
	}{
		{"not complete", func(r *overheadReport) { r.Complete = false }, nil, "not complete"},
		{"bench revision unknown", func(r *overheadReport) { r.Provenance.BenchBinary.VCS.Revision = "unknown" }, nil, "bench binary: vcs revision is unknown"},
		{"bench modified", func(r *overheadReport) { r.Provenance.BenchBinary.VCS.Modified = "true" }, nil, "bench binary: vcs.modified"},
		{"bench modified unknown", nil, func(r *overheadReport) { r.Provenance.BenchBinary.VCS.Modified = "unknown" }, "bench binary: vcs.modified"},
		{"daemon revision unknown", func(r *overheadReport) { r.Provenance.DaemonBinary.VCS.Revision = "unknown" }, nil, "daemon binary: vcs revision is unknown"},
		{"daemon modified", func(r *overheadReport) { r.Provenance.DaemonBinary.VCS.Modified = "true" }, nil, "daemon binary: vcs.modified"},
		{"on arm build unavailable", func(r *overheadReport) { on0(r).Build.Unavailable = "unavailable: permission denied" }, nil, "build info unavailable"},
		{"on arm race", func(r *overheadReport) { on0(r).Build.Race = raceTrue }, nil, "race is \"true\""},
		{"on arm race unknown", func(r *overheadReport) { on0(r).Build.Race = raceUnknown }, nil, "race is \"unknown\""},
		{"bpf warning", func(r *overheadReport) { on0(r).BPFMemWarning = "bpftool missing" }, nil, "bpf_kernel_mem_warning"},
		{"bpf stats on", func(r *overheadReport) { r.Provenance.Host.BPFStatsEnabled = "1" }, nil, "bpf_stats_enabled"},
		{"bpf stats on aa", nil, func(r *overheadReport) { r.Provenance.Host.BPFStatsEnabled = "unavailable: x" }, "bpf_stats_enabled"},
		{"load mismatch", nil, func(r *overheadReport) { r.Load = "fixed:2000" }, "load differs"},
		{"warmup mismatch", nil, func(r *overheadReport) { r.Provenance.BenchConfig.(map[string]any)["warmup"] = "5s" }, "warmup differs"},
		{"steady mismatch", nil, func(r *overheadReport) { r.Provenance.BenchConfig.(map[string]any)["steady"] = "30s" }, "steady differs"},
		{"settle mismatch", nil, func(r *overheadReport) { r.Provenance.BenchConfig.(map[string]any)["settle_tw"] = 50 }, "settle-tw differs"},
		{"steal mismatch", nil, func(r *overheadReport) { r.StealLimitPct = 2 }, "steal limit differs"},
		{"kernel mismatch", nil, func(r *overheadReport) { r.Provenance.Host.KernelRelease = "6.7.0" }, "kernel release differs"},
		{"preempt mismatch", nil, func(r *overheadReport) { r.Provenance.Host.PreemptMode = "full" }, "preempt mode differs"},
		{"instance mismatch", nil, func(r *overheadReport) { r.Provenance.InstanceType = "c7i.large" }, "instance type differs"},
		{"vcpu mismatch", nil, func(r *overheadReport) { r.Provenance.Host.VCPUs = 8 }, "vCPUs differ"},
	}
	for _, c := range cases {
		on := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
		aa := ohrReport(overheadAA, "fixed:1000", ohrAADeltas, nil)
		if c.mutOn != nil {
			c.mutOn(&on)
		}
		if c.mutAA != nil {
			c.mutAA(&aa)
		}
		var onIn, aaIn overheadInput
		if c.name == "not complete" {
			// loadReport refuses a partial outright; inputRefusals is the second line of defense.
			path := filepath.Join(t.TempDir(), "p.json")
			data, _ := json.Marshal(on)
			if err := os.WriteFile(path, data, 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := loadOverheadInput(path); err == nil || !strings.Contains(err.Error(), "not complete") {
				t.Errorf("load of partial: %v", err)
			}
			onIn = overheadInput{Path: "x", Rep: on}
			hard, _ := inputRefusals(onIn)
			if !hasReason(hard, c.want) {
				t.Errorf("inputRefusals %v", hard)
			}
			continue
		}
		onIn, aaIn = ohrWrite(t, on, nil), ohrWrite(t, aa, nil)
		_, err := buildOverheadVerdict(onIn, aaIn, nil, nil, 3, false)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want %q", c.name, err, c.want)
		}
	}
}

func TestRefusalMissingStealLimit(t *testing.T) {
	on := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
	aa := ohrReport(overheadAA, "fixed:1000", ohrAADeltas, nil)
	onIn := ohrWrite(t, on, func(m map[string]any) { delete(m, "steal_limit_pct") })
	aaIn := ohrWrite(t, aa, nil)
	_, err := buildOverheadVerdict(onIn, aaIn, nil, nil, 3, false)
	if err == nil || !strings.Contains(err.Error(), "no steal_limit_pct is set") {
		t.Errorf("got %v", err)
	}
	// Absent in both: still refused.
	aaIn = ohrWrite(t, aa, func(m map[string]any) { delete(m, "steal_limit_pct") })
	if _, err = buildOverheadVerdict(ohrWrite(t, on, nil), aaIn, nil, nil, 3, false); err == nil {
		t.Error("A/A without steal limit must refuse")
	}
}

func TestRefusalMissingBenchConfig(t *testing.T) {
	on := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
	aa := ohrReport(overheadAA, "fixed:1000", ohrAADeltas, nil)
	aaIn := ohrWrite(t, aa, func(m map[string]any) {
		delete(m["provenance"].(map[string]any)["bench_config"].(map[string]any), "warmup")
	})
	_, err := buildOverheadVerdict(ohrWrite(t, on, nil), aaIn, nil, nil, 3, false)
	if err == nil || !strings.Contains(err.Error(), "warmup missing") {
		t.Errorf("got %v", err)
	}
}

func TestAllowDirty(t *testing.T) {
	dirtyBench := func(r *overheadReport) { r.Provenance.BenchBinary.VCS.Modified = "true" }
	if _, err := ohrVerdict(t, dirtyBench, nil, false); err == nil {
		t.Fatal("dirty build must refuse without --allow-dirty")
	}
	v, err := ohrVerdict(t, dirtyBench, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if v.Publishable || !v.AllowDirty || len(v.DirtyFindings) == 0 || !hasReason(v.Unpublishable, "--allow-dirty") {
		t.Errorf("publishable %v dirty %v reasons %v", v.Publishable, v.DirtyFindings, v.Unpublishable)
	}
	if !strings.Contains(v.summary(), "NOT PUBLISHABLE") {
		t.Error("summary must say NOT PUBLISHABLE prominently")
	}
	// Clean inputs with --allow-dirty are still unpublishable.
	v, err = ohrVerdict(t, nil, nil, true)
	if err != nil || v.Publishable {
		t.Errorf("allow-dirty on clean inputs: %v %v", err, v.Publishable)
	}
	// Only build provenance is waived.
	_, err = ohrVerdict(t, func(r *overheadReport) { r.Provenance.Host.BPFStatsEnabled = "1" }, nil, true)
	if err == nil {
		t.Error("bpf_stats_enabled must still refuse under --allow-dirty")
	}
}

func TestPairingSkipsExcludedAndInvalid(t *testing.T) {
	rep := ohrReport(overheadOnOff, "fixed:1000", append(append([]float64{}, ohrOnDeltas...), 9, 9), nil)
	rep.Blocks[2].Status, rep.Blocks[2].Reason = blockExcludedSteal, "arm on steal 9.000% of total CPU exceeds --steal-limit-pct 5"
	rep.Blocks[5].Status, rep.Blocks[5].Reason = blockExcludedSteal, "steal again"
	rep.Blocks[7].Status, rep.Blocks[7].Reason = blockExcludedEnvironment, "arm on: settle_limit: tw 900 still above 100"
	rep.Blocks[7].Arms = rep.Blocks[7].Arms[:1]
	rep.Blocks[7].Arms[0].System, rep.Blocks[7].Arms[0].Process = nil, nil
	rep.Blocks[10].Status, rep.Blocks[10].Reason = blockInvalid, "daemon_start"
	rep.Blocks[11].Status, rep.Blocks[11].Reason = blockInvalid, "agent_appeared"
	rep.tally()
	in := ohrWrite(t, rep, nil)
	a, err := analyzeOverheadReport(in, seriesBusyDelta)
	if err != nil {
		t.Fatal(err)
	}
	if a.Valid != 7 || a.ExcludedSteal != 2 || a.ExcludedEnv != 1 || a.Invalid != 2 || len(a.Pairs) != 7 || len(a.Excluded) != 5 {
		t.Fatalf("counts valid %d steal %d env %d inv %d pairs %d listed %d", a.Valid, a.ExcludedSteal, a.ExcludedEnv, a.Invalid, len(a.Pairs), len(a.Excluded))
	}
	for _, p := range a.Pairs {
		switch p.Block {
		case 2, 5, 7, 10, 11:
			t.Errorf("block %d must not be paired", p.Block)
		}
		if p.BusyPctDelta > 1 {
			t.Errorf("delta %v from an unused block leaked in", p.BusyPctDelta)
		}
	}
	if !hasReason([]string{a.Excluded[0].Reason}, "exceeds --steal-limit-pct") || a.Excluded[0].Status != blockExcludedSteal {
		t.Errorf("exclusion %+v", a.Excluded[0])
	}
	// Pairing is by label, whatever order the arms ran in: blocks alternate order.
	if !near(a.Pairs[0].BusyPctDelta, ohrOnDeltas[0], 1e-9) || !near(a.Pairs[1].BusyPctDelta, ohrOnDeltas[1], 1e-9) {
		t.Errorf("pairs %+v", a.Pairs[:2])
	}
}

func TestValidBlockMissingMeasurementErrors(t *testing.T) {
	rep := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
	rep.Blocks[1].Arms[0].System = nil
	if _, err := analyzeOverheadReport(ohrWrite(t, rep, nil), seriesBusyDelta); err == nil {
		t.Error("a valid block lacking system CPU must error, not be skipped")
	}
}

func TestMemoryIsMaxNotMedian(t *testing.T) {
	rep := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
	hwm := []uint64{10, 50, 20, 20, 20, 20, 20, 20, 20, 20}
	for i := range rep.Blocks {
		for j := range rep.Blocks[i].Arms {
			if a := rep.Blocks[i].Arms[j].Agent; a != nil {
				a.VmHWMBytes = hwm[i] * mibBytes
				a.VmRSSBytes = (hwm[i] - 5) * mibBytes
			}
		}
	}
	a, err := analyzeOverheadReport(ohrWrite(t, rep, nil), seriesBusyDelta)
	if err != nil {
		t.Fatal(err)
	}
	m := a.Memory
	if m.MaxVmHWMBytes != 50*mibBytes || m.MaxVmRSSBytes != 45*mibBytes || m.Blocks != 10 || !m.HWMWithinTarget {
		t.Errorf("memory %+v", m)
	}
	if m.MaxBPFMemBytes != 5*mibBytes || len(m.BPFMemSources) != 1 || m.BPFMemSources[0] != "bpftool" {
		t.Errorf("bpf memory %+v", m)
	}
	rep = ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
	for j := range rep.Blocks[3].Arms {
		if g := rep.Blocks[3].Arms[j].Agent; g != nil {
			g.VmHWMBytes = 80 * mibBytes
		}
	}
	a, err = analyzeOverheadReport(ohrWrite(t, rep, nil), seriesBusyDelta)
	if err != nil || a.Memory.HWMWithinTarget {
		t.Errorf("80 MiB must exceed the 75 MiB target: %v %+v", err, a.Memory)
	}
}

func TestMemoryIgnoresUnusedBlocks(t *testing.T) {
	rep := ohrReport(overheadOnOff, "fixed:1000", append(append([]float64{}, ohrOnDeltas...), 0.5), nil)
	last := &rep.Blocks[10]
	last.Status = blockExcludedSteal
	for j := range last.Arms {
		if g := last.Arms[j].Agent; g != nil {
			g.VmHWMBytes = 200 * mibBytes
		}
	}
	rep.tally()
	a, err := analyzeOverheadReport(ohrWrite(t, rep, nil), seriesBusyDelta)
	if err != nil || a.Memory.MaxVmHWMBytes != 40*mibBytes {
		t.Errorf("unused block leaked into memory: %v %+v", err, a.Memory)
	}
}

func TestRemainderStaysSigned(t *testing.T) {
	rep := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
	for i := range rep.Blocks {
		for j := range rep.Blocks[i].Arms {
			rep.Blocks[i].Arms[j].Process.RemainderPct = -0.3 - 0.01*float64(i)
		}
	}
	a, err := analyzeOverheadReport(ohrWrite(t, rep, nil), seriesBusyDelta)
	if err != nil {
		t.Fatal(err)
	}
	if a.Pairs[0].TestRemainder != -0.3 || a.Pairs[0].RefRemainder != -0.3 {
		t.Errorf("raw remainder clamped: %+v", a.Pairs[0])
	}
	found := false
	for _, c := range a.Components {
		if strings.Contains(c.Name, "remainder") && c.Kind == "level" {
			found = true
			if c.Stats.Mean >= 0 || c.Stats.CIHigh >= 0 {
				t.Errorf("remainder component %s not negative: %+v", c.Name, c.Stats)
			}
		}
	}
	if !found {
		t.Error("no remainder component")
	}
}

func TestClosedPairThroughput(t *testing.T) {
	pct := []float64{-4, -5, -3, -6, -4.5, -5.5, -4, -5, -4.5, -5}
	onRep := ohrReport(overheadOnOff, "closed:64", ohrOnDeltas, pct)
	aaRep := ohrReport(overheadAA, "closed:64", ohrAADeltas, []float64{0.5, -0.5, 0.2, -0.2, 0.1, -0.1, 0.3, -0.3, 0, 0.05})
	fOn, fAA := ohrFixedPair(t, nil, nil)
	cOn, cAA := ohrWrite(t, onRep, nil), ohrWrite(t, aaRep, nil)
	v, err := buildOverheadVerdict(fOn, fAA, &cOn, &cAA, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	tp := v.Throughput
	if tp == nil || !near(tp.OnOff.Headline.Stats.Mean, -4.65, 1e-9) {
		t.Fatalf("throughput %+v", tp)
	}
	if tp.VerdictCode != verdictResolved || !v.Publishable {
		t.Errorf("code %s publishable %v %v", tp.VerdictCode, v.Publishable, tp.Unpublishable)
	}
	// The percent change is (on - off) / off: successes 960 vs 1000 is -4.
	if !near(tp.OnOff.Pairs[0].SuccPctChange, -4, 1e-9) {
		t.Errorf("pct change %v", tp.OnOff.Pairs[0].SuccPctChange)
	}
	// Closed A/A that excludes 0 blocks only the throughput headline and so the whole result.
	bad := ohrReport(overheadAA, "closed:64", ohrAADeltas, []float64{2, 2.2, 1.9, 2.1, 2, 2.05, 1.95, 2, 2.1, 1.9})
	cBad := ohrWrite(t, bad, nil)
	v, err = buildOverheadVerdict(fOn, fAA, &cOn, &cBad, 3, false)
	if err != nil || v.Publishable || v.Throughput.Publishable || !v.CPUDelta.Publishable {
		t.Errorf("closed A/A excluding 0: %v %v %+v", err, v.Publishable, v.Throughput)
	}
	// Roles and kinds.
	if _, err := buildOverheadVerdict(fOn, fAA, &cOn, nil, 3, false); err == nil {
		t.Error("one closed report alone must error")
	}
	if _, err := buildOverheadVerdict(fOn, fAA, &fOn, &fAA, 3, false); err == nil || !strings.Contains(err.Error(), "not a closed load") {
		t.Errorf("fixed reports as the closed pair: %v", err)
	}
	if _, err := buildOverheadVerdict(fAA, fOn, nil, nil, 3, false); err == nil {
		t.Error("swapped on-off and A/A must error")
	}
	if _, err := buildOverheadVerdict(fOn, fAA, nil, nil, 0, false); err == nil {
		t.Error("budget 0 must error")
	}
}

func TestSummaryAndJSON(t *testing.T) {
	v, err := ohrVerdict(t, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	s := v.summary()
	iHead, iPub, iAA, iPairs := strings.Index(s, "CPU delta at 1000/s"), strings.Index(s, "PUBLISHABLE:"), strings.Index(s, "A/A noise floor"), strings.Index(s, "raw pairs")
	if !(iHead >= 0 && iHead < iPub && iPub < iAA && iAA < iPairs) {
		t.Errorf("summary order wrong: %d %d %d %d\n%s", iHead, iPub, iAA, iPairs, s)
	}
	if _, err := json.Marshal(v); err != nil {
		t.Errorf("verdict does not marshal: %v", err)
	}
}

func TestOverheadReportCmd(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, rep overheadReport) string {
		p := filepath.Join(dir, name)
		if err := writeJSONAtomic(p, rep); err != nil {
			t.Fatal(err)
		}
		return p
	}
	on := write("on.json", ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil))
	aa := write("aa.json", ohrReport(overheadAA, "fixed:1000", ohrAADeltas, nil))
	out := filepath.Join(dir, "verdict.json")
	if err := runOverheadReportCmd([]string{"--onoff", on, "--aa", aa, "--out", out}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil || got["publishable"] != true {
		t.Errorf("verdict file: %v %v", err, got["publishable"])
	}
	if err := runOverheadReportCmd([]string{"--onoff", on, "--aa", aa, "--out", out}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("existing --out must be refused, got %v", err)
	}
	if err := runOverheadReportCmd([]string{"--onoff", on, "--aa", aa, "--closed-onoff", on, "--out", filepath.Join(dir, "x.json")}); err == nil {
		t.Error("closed pair given alone must error")
	}
	if err := runOverheadReportCmd([]string{"--onoff", on, "--out", filepath.Join(dir, "y.json")}); err == nil {
		t.Error("missing --aa must error")
	}
	if fileExists(filepath.Join(dir, "x.json")) || fileExists(filepath.Join(dir, "y.json")) {
		t.Error("a failed run must not write output")
	}
}
