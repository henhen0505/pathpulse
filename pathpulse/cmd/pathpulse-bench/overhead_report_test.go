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
	// ohrStartedAt and ohrEndedAt bound the fixtures' runs; the calibration fixture
	// ends before ohrStartedAt.
	ohrStartedAt = "2026-01-02T00:00:00Z"
	ohrEndedAt   = "2026-01-02T01:00:00Z"
	ohrCalEnded  = "2026-01-01T11:00:00Z"
)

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
		System:              &sysCPU{BusyPct: busy},
		WindowSeconds:       60,
		AttemptsPerSec:      1000,
		twDeltas:            twDeltas{TWOverflowDelta: ptr(uint64(0))},
		Process:             &procCPU{WorkloadPct: 5, RemainderPct: remainder, AgentPresent: agent},
		CPUMicrosPerSuccess: &us,
		SuccessesPerSec:     succ,
	}
	if agent {
		a.Process.AgentPct = 0.3
		a.Agent = &onArmResult{
			PID: 1, Build: cleanBinary(), DrainStable: true, ExitClean: true,
			Config: daemonConfig{
				Flags:              []string{"run", "--http", "127.0.0.1:4000", "--socket", "/tmp/x/pathpulse.sock"},
				RingPollIntervalMS: ptr(uint64(shippedRingPollMS)),
			},
			Treatment:    &treatmentCheck{Pass: true},
			Recursion:    recursionResult{Available: true},
			Loss:         &armLoss{},
			VmRSSBytes:   30 * mibBytes,
			VmHWMBytes:   40 * mibBytes,
			BPFMemBytes:  5 * mibBytes,
			BPFMemSource: "bpftool",
		}
		a.Agent.accountingEvidence = cleanEvidence(1000)
		a.Agent.MetricsPre, a.Agent.MetricsPost = cleanMetrics()
		a.GroundTruthCPU = cleanGTCPU()
	} else {
		a.GroundTruthCPU = notApplicableCPUTruth()
	}
	return a
}

// ohrReport builds a complete report. deltas is the per-block busy
// difference (test minus ref); pct the per-block successes percent change.
func ohrReport(mode, load string, deltas, pct []float64) overheadReport {
	labels := armLabels(mode)
	// A fixed-load collection records the closed constants as 0 (its closed
	// flags are unset); the report must not count that as a mismatch.
	gates := protocolGateConstants()
	gates.SettleMaxSeconds = 300
	if strings.HasPrefix(load, loadClosed+":") {
		gates.FixedRateTolerance, gates.FixedMaxDialErrors = 0, 0
	} else {
		gates.ClosedMaxIdlePct, gates.ClosedMaxConnectErrFrac = 0, 0
	}
	rep := overheadReport{
		reportHeader: reportHeader{Complete: true, Provenance: provenance{
			StartedAt: ohrStartedAt, EndedAt: ohrEndedAt,
			BenchBinary:  cleanBinary(),
			DaemonBinary: cleanBinary(),
			Host: hostInfo{
				KernelRelease: "6.6.0", VCPUs: 4, PreemptMode: "voluntary", BPFStatsEnabled: "0", Clocksource: "tsc",
				BootID: ohrBootID, BootIDEnd: ohrBootID, MachineID: ohrMachineID, InstanceID: "i-0123456789abcdef0",
				ConfigHZ: "250", ConfigIRQTimeAccounting: "y", ConfigVirtCPUAccountGen: "not set", ConfigNoHZFull: "not set", NoHZFull: "none",
				ConfigPreemptRCU: "y", ConfigPreemptDynamic: "y", ConfigPreemptLazy: "not set",
				TCPMaxTWBuckets: "131072", TCPTWReuse: "2", IPLocalPortRange: "32768	60999",
				TCPMaxTWBucketsEnd: "131072", TCPTWReuseEnd: "2", IPLocalPortRangeEnd: "32768	60999",
			},
			InstanceType: "m7i.xlarge",
			BenchConfig:  map[string]any{"warmup": "10s", "steady": "60s", "settle_tw": 100, "settle_max": "5m0s"},
		}},
		SchemaVersion: overheadSchemaVersion, Seed: 42, SeedSource: "derived", SeedMethod: seedMethod,
		Mode: "overhead", OverheadMode: mode, Load: load, StealLimitPct: protocolStealLimitPct, Requested: len(deltas),
		Gates: gates, ProtocolGates: protocolGateConstants(),
		Blocks: []overheadBlock{},
	}
	if mode == overheadAA {
		rep.Provenance.DaemonBinary = binaryInfo{VCS: vcsInfo{Revision: "unknown", Modified: "unknown"}, Race: raceUnknown, Unavailable: "agent absent"}
	}
	// The seed is the one derived from the fixtures' boot, and the orders are the
	// ones it generates. An odd block count has no balanced orders: the fixture
	// then alternates and records none, which overhead-report refuses.
	if strings.HasPrefix(load, loadClosed+":") {
		rep.NumIPs = 1 // the collector records at least one address
	}
	rep.Seed = deriveSeed(ohrBootID, mode, load)
	orders, oerr := blockOrders(mode, len(deltas), rep.Seed)
	if oerr == nil {
		rep.BlockOrder = orders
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
		testSecond := i%2 == 1
		if oerr == nil {
			testSecond = orders[i][0] != labels[0]
		}
		if testSecond {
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

// ohrFillParity records each fixed-load block's rate parity from its arms, as
// the collector does.
func ohrFillParity(rep *overheadReport) {
	if load, err := parseLoadSpec(rep.Load); err == nil {
		for i := range rep.Blocks {
			rep.Blocks[i].rateParity = blockRateParity(rep.Blocks[i].Arms, load)
		}
	}
}

func ohrWrite(t *testing.T, rep overheadReport, mut func(map[string]any)) overheadInput {
	t.Helper()
	ohrFillParity(&rep)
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
		// The map holds numbers as float64, which cannot carry a 64-bit seed; put
		// the exact seed back unless the mutation changed it.
		if f, ok := m["seed"].(float64); ok && f == float64(rep.Seed) {
			m["seed"] = rep.Seed
		}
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
	return ohrBuild(t, on, aa, nil, nil, nil, 3, allowDirty)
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
		{"resolved negative is an anomaly", ci(-2, -1), verdictAnomalyNegative, []string{"anomaly"}},
		{"upper bound exactly 0 is unresolved", ci(-2, 0), verdictNoDiff, []string{"no difference resolved"}},
		{"exceeds", ci(3.5, 4.5), verdictExceeds, []string{"exceeds budget"}},
		{"no difference, upper below budget", ci(-0.2, 0.8), verdictNoDiff, []string{"no difference resolved, at most 0.800", "within budget"}},
		{"no difference, upper above budget", ci(-0.2, 3.5), verdictNoDiff, []string{"no difference resolved, at most 3.500", "within budget is not shown"}},
		{"straddles budget", ci(1, 5), verdictInconclusive, []string{"inconclusive"}},
		{"lower bound exactly 0", ci(0, 1), verdictNoDiff, []string{"no difference resolved, at most 1.000"}},
	} {
		code, text := cpuVerdict(c.s, 0, 3)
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
	if code, _ := cpuVerdict(ci(3, 4), 0, 3); code == verdictExceeds {
		t.Error("lower bound == budget must not read as exceeds")
	}
}

func TestThroughputVerdictAnomaly(t *testing.T) {
	ci := func(lo, hi float64) pairedStats {
		return pairedStats{N: 10, Mean: (lo + hi) / 2, CILow: lo, CIHigh: hi}
	}
	for _, c := range []struct {
		name string
		s    pairedStats
		code string
	}{
		{"resolved positive", ci(0.5, 2), verdictAnomalyPositiveTput},
		{"resolved negative", ci(-6, -3), verdictResolved},
		{"unresolved", ci(-1, 2), verdictNoDiff},
		{"lower bound exactly 0", ci(0, 2), verdictNoDiff},
	} {
		if code, text := throughputVerdict(c.s); code != c.code {
			t.Errorf("%s: code %s want %s (%s)", c.name, code, c.code, text)
		}
	}
}

var (
	// ohrWideAA is an A/A whose CI includes 0 but whose half-width (about 1.2)
	// is above budget/3 = 1.
	ohrWideAA = []float64{1.6, -1.6, 1.6, -1.6, 1.6, -1.6, 1.6, -1.6, 1.6, -1.6}
	// ohrNoDiffDeltas has mean 0.2 and a CI of about -0.05 to 0.45: unresolved,
	// and above the 0.3 agent mean.
	ohrNoDiffDeltas = []float64{0.7, -0.3, 0.6, -0.2, 0.5, -0.1, 0.4, 0.0, 0.3, 0.1}
	ohrExceedsDelta = []float64{4.0, 4.2, 3.8, 4.1, 3.9, 4.0, 4.2, 3.8, 4.1, 3.9}
	ohrStraddles    = []float64{1, 5, 2, 4, 3, 3, 1.5, 4.5, 2.5, 3.5}
)

func ohrVerdictFor(t *testing.T, onDeltas, aaDeltas []float64) overheadVerdict {
	t.Helper()
	on := ohrWrite(t, ohrReport(overheadOnOff, "fixed:1000", onDeltas, nil), nil)
	aa := ohrWrite(t, ohrReport(overheadAA, "fixed:1000", aaDeltas, nil), nil)
	v, err := ohrBuild(t, on, aa, nil, nil, nil, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestAnomalyNegativeDelta(t *testing.T) {
	neg := []float64{-0.55, -0.45, -0.60, -0.50, -0.40, -0.65, -0.50, -0.55, -0.45, -0.50}
	v := ohrVerdictFor(t, neg, ohrAADeltas)
	if v.CPUDelta.VerdictCode != verdictAnomalyNegative || v.Publishable || !hasReason(v.CPUDelta.Unpublishable, verdictAnomalyNegative+":") {
		t.Errorf("resolved negative: code %s publishable %v %v", v.CPUDelta.VerdictCode, v.Publishable, v.CPUDelta.Unpublishable)
	}
	// An unresolved CI is not an anomaly.
	v = ohrVerdictFor(t, ohrNoDiffDeltas, ohrAADeltas)
	if v.CPUDelta.VerdictCode != verdictNoDiff || hasReason(v.CPUDelta.Unpublishable, "anomaly") || !v.Publishable {
		t.Errorf("unresolved: code %s %v", v.CPUDelta.VerdictCode, v.CPUDelta.Unpublishable)
	}
}

func TestAnomalyPositiveThroughput(t *testing.T) {
	build := func(pct []float64) overheadVerdict {
		fOn, fAA := ohrFixedPair(t, nil, nil)
		cOn := ohrWrite(t, ohrReport(overheadOnOff, "closed:64", ohrOnDeltas, pct), nil)
		cAA := ohrWrite(t, ohrReport(overheadAA, "closed:64", ohrAADeltas, []float64{0.5, -0.5, 0.2, -0.2, 0.1, -0.1, 0.3, -0.3, 0, 0.05}), nil)
		v, err := ohrBuild(t, fOn, fAA, &cOn, &cAA, ohrCal(t, 64), 3, false)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	v := build([]float64{4, 5, 3, 6, 4.5, 5.5, 4, 5, 4.5, 5})
	if v.Throughput.VerdictCode != verdictAnomalyPositiveTput || v.Publishable || v.Throughput.Publishable ||
		!hasReason(v.Throughput.Unpublishable, verdictAnomalyPositiveTput+":") || !v.CPUDelta.Publishable {
		t.Errorf("resolved positive: %s publishable %v %v", v.Throughput.VerdictCode, v.Publishable, v.Throughput.Unpublishable)
	}
	v = build([]float64{-3, 4, -2, 3, -1, 2, -4, 5, -3, 4})
	if v.Throughput.VerdictCode != verdictNoDiff || hasReason(v.Throughput.Unpublishable, "anomaly") || !v.Publishable {
		t.Errorf("unresolved: %s %v", v.Throughput.VerdictCode, v.Throughput.Unpublishable)
	}
}

func TestAAPrecisionGate(t *testing.T) {
	cases := []struct {
		name    string
		on      []float64
		code    string
		applied bool
	}{
		{"within budget", ohrOnDeltas, verdictWithin, true},
		{"no difference, upper bound below budget", ohrNoDiffDeltas, verdictNoDiff, true},
		{"exceeds", ohrExceedsDelta, verdictExceeds, false},
		{"inconclusive", ohrStraddles, verdictInconclusive, false},
	}
	for _, c := range cases {
		v := ohrVerdictFor(t, c.on, ohrWideAA)
		h := v.CPUDelta
		if h.VerdictCode != c.code || h.AAPrecision == nil || h.AAPrecision.GateApplied != c.applied {
			t.Errorf("%s: code %s precision %+v", c.name, h.VerdictCode, h.AAPrecision)
			continue
		}
		if !near(h.AAPrecision.Cap, 1, 1e-12) || h.AAPrecision.HalfWidth <= 1 {
			t.Errorf("%s: precision %+v", c.name, *h.AAPrecision)
		}
		if got := hasReason(h.Unpublishable, reasonAAHalfWidth+":"); got != c.applied {
			t.Errorf("%s: gate reason %v, applied %v: %v", c.name, got, c.applied, h.Unpublishable)
		}
		if v.Publishable == c.applied {
			t.Errorf("%s: publishable %v with applied %v: %v", c.name, v.Publishable, c.applied, h.Unpublishable)
		}
	}
	// A tight A/A passes a favorable verdict and still records the gate.
	v := ohrVerdictFor(t, ohrOnDeltas, ohrAADeltas)
	if !v.Publishable || v.CPUDelta.AAPrecision == nil || !v.CPUDelta.AAPrecision.GateApplied {
		t.Errorf("tight A/A: %v %+v", v.Unpublishable, v.CPUDelta.AAPrecision)
	}
}

func TestAAPrecisionForEdges(t *testing.T) {
	if p, r := aaPrecisionFor(verdictWithin, 1, 0.5, 3); r != "" || !p.GateApplied {
		t.Errorf("half-width equal to the cap must pass: %+v %q", p, r)
	}
	if _, r := aaPrecisionFor(verdictWithin, 1.0001, 0.5, 3); r == "" {
		t.Error("half-width above the cap must fail")
	}
	if p, r := aaPrecisionFor(verdictNoDiff, 5, 3.5, 3); r != "" || p.GateApplied {
		t.Errorf("no difference with adjusted bound above budget is not favorable: %+v %q", p, r)
	}
	if p, r := aaPrecisionFor(verdictNoDiff, 5, 2.9, 3); r == "" || !p.GateApplied {
		t.Errorf("no difference with adjusted bound below budget is favorable: %+v %q", p, r)
	}
	if p, r := aaPrecisionFor(verdictAnomalyNegative, 5, -1, 3); r != "" || p.GateApplied {
		t.Errorf("an anomaly is not favorable: %+v %q", p, r)
	}
}

func TestSystemBelowAgentCPU(t *testing.T) {
	if systemBelowAgentReason(0.5, 0.5) != "" || systemBelowAgentReason(0.6, 0.5) != "" {
		t.Error("equality or above must not fire")
	}
	if r := systemBelowAgentReason(0.4999, 0.5); !strings.HasPrefix(r, reasonSystemBelowAgent+": ") {
		t.Errorf("below must fire: %q", r)
	}
	// End to end: an agent mean above the system delta's upper bound.
	v, err := ohrVerdict(t, func(r *overheadReport) {
		for i := range r.Blocks {
			for j := range r.Blocks[i].Arms {
				if r.Blocks[i].Arms[j].AgentPresent {
					r.Blocks[i].Arms[j].Process.AgentPct = 1.5
				}
			}
		}
	}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if v.Publishable || !hasReason(v.CPUDelta.Unpublishable, reasonSystemBelowAgent+":") || len(v.CPUDelta.Unpublishable) != 1 {
		t.Errorf("publishable %v %v", v.Publishable, v.CPUDelta.Unpublishable)
	}
}

func TestRelabels(t *testing.T) {
	find := func(a reportAnalysis, sub string) []namedStats {
		var out []namedStats
		for _, c := range a.Components {
			if strings.Contains(c.Name, sub) {
				out = append(out, c)
			}
		}
		return out
	}
	fixed := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
	fa, err := analyzeOverheadReport(ohrWrite(t, fixed, nil), seriesBusyDelta)
	if err != nil {
		t.Fatal(err)
	}
	rem := find(fa, "remainder")
	if len(rem) != 3 {
		t.Fatalf("remainder components %d", len(rem))
	}
	for _, c := range rem {
		if !strings.Contains(c.Name, "unattributed, mixed accounting; not interpretable below ~1%") {
			t.Errorf("remainder label %q", c.Name)
		}
	}
	if fa.TWOverflow != nil || strings.Contains(fa.Headline.Name, "not a CPU result") {
		t.Errorf("a fixed load must not carry the closed relabel: %q", fa.Headline.Name)
	}
	closed := ohrReport(overheadOnOff, "closed:64", ohrOnDeltas, []float64{-4, -5, -3, -6, -4.5, -5.5, -4, -5, -4.5, -5})
	ca, err := analyzeOverheadReport(ohrWrite(t, closed, nil), seriesSuccessChange)
	if err != nil {
		t.Fatal(err)
	}
	busy := find(ca, "system busy CPU")
	if len(busy) != 1 || !strings.Contains(busy[0].Name, "≈0 by construction at saturation; not a CPU result") {
		t.Errorf("closed busy label %+v", busy)
	}
	for _, c := range find(ca, "remainder") {
		if !strings.Contains(c.Name, "not interpretable below ~1%") {
			t.Errorf("closed remainder label %q", c.Name)
		}
	}
}

func TestClosedTWOverflowDiagnostic(t *testing.T) {
	rep := ohrReport(overheadOnOff, "closed:64", ohrOnDeltas, []float64{-4, -5, -3, -6, -4.5, -5.5, -4, -5, -4.5, -5})
	for i := range rep.Blocks {
		on, off := ohrArmByLabel(&rep, i, "on"), ohrArmByLabel(&rep, i, "off")
		on.TWOverflowDelta, off.TWOverflowDelta = ptr(uint64(10+i)), ptr(uint64(3))
	}
	// One off arm could not read the counter: it is counted, not summed.
	ohrArmByLabel(&rep, 4, "off").TWOverflowDelta = nil
	ohrArmByLabel(&rep, 4, "off").TWOverflowNote = "unavailable: test"
	a, err := analyzeOverheadReport(ohrWrite(t, rep, nil), seriesSuccessChange)
	if err != nil {
		t.Fatal(err)
	}
	d := a.TWOverflow
	if d == nil || d.TestSum != 145 || d.RefSum != 27 || d.Blocks != 10 || d.NoRecord != 1 {
		t.Fatalf("diagnostic %+v", d)
	}
	if a.Pairs[2].TestTWOverflow == nil || *a.Pairs[2].TestTWOverflow != 12 || a.Pairs[4].RefTWOverflow != nil {
		t.Errorf("per block deltas %+v %+v", a.Pairs[2], a.Pairs[4])
	}
	var b strings.Builder
	writeAnalysis(&b, "on-off", a)
	if !strings.Contains(b.String(), "on arm 145, off arm 27") {
		t.Errorf("summary lacks the diagnostic:\n%s", b.String())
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
	if agent == nil || !near(agent.Stats.Mean, 0.3, 1e-9) || agent.Kind != "level" {
		t.Errorf("agent component %+v", agent)
	}
	if v.Throughput != nil {
		t.Error("no closed pair was given")
	}
}

func TestPublishabilityGatesEachAlone(t *testing.T) {
	// Eight blocks (the most an even-count report can have just above the
	// minimum), seven of them valid after re-gating.
	eight := func(r *overheadReport) {
		r.Blocks = r.Blocks[:8]
		r.Requested = 8
		ohrSetSeed(r, r.Seed)
		r.tally()
	}
	seven := func(r *overheadReport) {
		eight(r)
		ohrArmByLabel(r, 0, "off").AttemptsPerSec = 500
	}
	eightAA := func(r *overheadReport) { *r = ohrAAReport(8) }
	onArm := func(r *overheadReport) *onArmResult { return ohrOnArm(r, 3) }
	cases := []struct {
		name   string
		mutOn  func(*overheadReport)
		mutAA  func(*overheadReport)
		reason string
	}{
		{"n=7", seven, eightAA, "only 7 valid on-off blocks"},
		{"aa excludes 0", nil, func(r *overheadReport) {
			*r = ohrReport(overheadAA, "fixed:1000", []float64{1.0, 1.1, 0.9, 1.05, 0.95, 1.0, 1.02, 0.98, 1.0, 1.0}, nil)
		}, "A/A control CI"},
		{"aa half-width, favorable verdict", nil, func(r *overheadReport) {
			*r = ohrReport(overheadAA, "fixed:1000", ohrWideAA, nil)
		}, reasonAAHalfWidth + ":"},
		{"system delta below agent cpu", func(r *overheadReport) {
			for i := range r.Blocks {
				for j := range r.Blocks[i].Arms {
					if r.Blocks[i].Arms[j].AgentPresent {
						r.Blocks[i].Arms[j].Process.AgentPct = 1.5
					}
				}
			}
		}, nil, reasonSystemBelowAgent + ":"},
		// Two test-second blocks excluded and the on arm short of the rate in the
		// rest: the t bound's rate adjustment weights the blocks, the crossover's
		// the two order groups, and only the crossover bound reaches the budget.
		{"crossover disagrees", xoUnbalanced, func(r *overheadReport) { *r = ohrAAReport(12) }, codeCrossoverDisagrees + ":"},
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
	v, err = ohrVerdict(t, eight, eightAA, false)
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
		{"clocksource jiffies", func(r *overheadReport) { r.Provenance.Host.Clocksource = "jiffies" }, nil, "clocksource"},
		{"clocksource unavailable aa", nil, func(r *overheadReport) { r.Provenance.Host.Clocksource = "unavailable: x" }, "clocksource"},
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
		_, err := ohrBuild(t, onIn, aaIn, nil, nil, nil, 3, false)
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
	_, err := ohrBuild(t, onIn, aaIn, nil, nil, nil, 3, false)
	if err == nil || !strings.Contains(err.Error(), "no steal_limit_pct is set") {
		t.Errorf("got %v", err)
	}
	// Absent in both: still refused.
	aaIn = ohrWrite(t, aa, func(m map[string]any) { delete(m, "steal_limit_pct") })
	if _, err = ohrBuild(t, ohrWrite(t, on, nil), aaIn, nil, nil, nil, 3, false); err == nil {
		t.Error("A/A without steal limit must refuse")
	}
}

func TestRefusalMissingBenchConfig(t *testing.T) {
	on := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
	aa := ohrReport(overheadAA, "fixed:1000", ohrAADeltas, nil)
	aaIn := ohrWrite(t, aa, func(m map[string]any) {
		delete(m["provenance"].(map[string]any)["bench_config"].(map[string]any), "warmup")
	})
	_, err := ohrBuild(t, ohrWrite(t, on, nil), aaIn, nil, nil, nil, 3, false)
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
	v, err := ohrBuild(t, fOn, fAA, &cOn, &cAA, ohrCal(t, 64), 3, false)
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
	v, err = ohrBuild(t, fOn, fAA, &cOn, &cBad, ohrCal(t, 64), 3, false)
	if err != nil || v.Publishable || v.Throughput.Publishable || !v.CPUDelta.Publishable {
		t.Errorf("closed A/A excluding 0: %v %v %+v", err, v.Publishable, v.Throughput)
	}
	// Roles and kinds.
	if _, err := ohrBuild(t, fOn, fAA, &cOn, nil, nil, 3, false); err == nil {
		t.Error("one closed report alone must error")
	}
	if _, err := ohrBuild(t, fOn, fAA, &fOn, &fAA, nil, 3, false); err == nil || !strings.Contains(err.Error(), "not a closed load") {
		t.Errorf("fixed reports as the closed pair: %v", err)
	}
	if _, err := ohrBuild(t, fAA, fOn, nil, nil, nil, 3, false); err == nil {
		t.Error("swapped on-off and A/A must error")
	}
	if _, err := ohrBuild(t, fOn, fAA, nil, nil, nil, 0, false); err == nil {
		t.Error("budget 0 must error")
	}
}

func TestSummaryAndJSON(t *testing.T) {
	v, err := ohrVerdict(t, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	s := v.summary()
	iHead, iPub, iAA, iPairs := strings.Index(s, "CPU delta at fixed:1000"), strings.Index(s, "PUBLISHABLE:"), strings.Index(s, "A/A noise floor"), strings.Index(s, "raw pairs")
	if !(iHead >= 0 && iHead < iPub && iPub < iAA && iAA < iPairs) {
		t.Errorf("summary order wrong: %d %d %d %d\n%s", iHead, iPub, iAA, iPairs, s)
	}
	if _, err := json.Marshal(v); err != nil {
		t.Errorf("verdict does not marshal: %v", err)
	}
}

func TestOverheadReportCmd(t *testing.T) {
	dir := t.TempDir()
	book := newOhrBook(t)
	// write ledgers the report as a complete run, as the overhead command would,
	// then writes it.
	write := func(name string, rep overheadReport) string {
		p := filepath.Join(dir, name)
		run := book.begin(ohrStartFor(rep))
		ohrPatchRef(&rep.LedgerRef, run)
		ohrFillParity(&rep)
		if err := writeJSONAtomic(p, rep); err != nil {
			t.Fatal(err)
		}
		if err := run.finish(endComplete, p, ledgerCounts{Blocks: intPtr(len(rep.Blocks))}, nil); err != nil {
			t.Fatal(err)
		}
		return p
	}
	on := write("on.json", ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil))
	aa := write("aa.json", ohrReport(overheadAA, "fixed:1000", ohrAADeltas, nil))
	out := filepath.Join(dir, "verdict.json")
	// Without a ledger the result is unpublishable; the command still runs.
	noLedger := filepath.Join(dir, "noledger.json")
	if err := runOverheadReportCmd([]string{"--onoff", on, "--aa", aa, "--out", noLedger}); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(noLedger); err != nil || !strings.Contains(string(data), codeLedgerMissing) {
		t.Errorf("a run without --ledger: %v", err)
	}
	if err := runOverheadReportCmd([]string{"--onoff", on, "--aa", aa, "--ledger", filepath.Join(dir, "absent.jsonl"), "--out", filepath.Join(dir, "z.json")}); err == nil {
		t.Error("a --ledger that does not exist must error")
	}
	if err := runOverheadReportCmd([]string{"--onoff", on, "--aa", aa, "--ledger", book.path, "--out", out}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	// No --loss-run was given, so the result is not publishable; the command with
	// one is covered by TestOverheadReportCmdLossRun.
	if err := json.Unmarshal(data, &got); err != nil || got["publishable"] != false || !strings.Contains(string(data), codeLossRunMissing) {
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
	if fileExists(filepath.Join(dir, "x.json")) || fileExists(filepath.Join(dir, "y.json")) || fileExists(filepath.Join(dir, "z.json")) {
		t.Error("a failed run must not write output")
	}
}
