package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ohrCalRun is one valid calibrate run: an off arm at W with the given
// successes per second and idle.
func ohrCalRun(block, w int, succ, idle float64) calibrateRun {
	a := ohrArm("off", 0, false, 100-idle, succ, 0.2)
	a.System.IdlePctOfTotal = idle
	a.WindowAttempts = uint64(succ * 60)
	a.WindowSuccesses = a.WindowAttempts
	return calibrateRun{Block: block, Workers: w, Status: blockValid, Arm: a}
}

// ohrCalReport is a complete calibrate report taken on the fixtures' host,
// ended before the fixtures' runs started. spec gives each W's successes per
// second and idle, three passes each.
func ohrCalReport(spec map[int][2]float64, workers []int) calibrateReport {
	base := ohrReport(overheadOnOff, "closed:64", ohrOnDeltas, nil).reportHeader
	base.Provenance.EndedAt = ohrCalEnded
	base.Provenance.StartedAt = "2026-01-01T10:00:00Z"
	rep := calibrateReport{
		reportHeader:  base,
		SchemaVersion: overheadSchemaVersion, SeedMethod: seedMethod,
		Mode: "overhead", OverheadMode: overheadCalibrate, Load: "closed:" + joinInts(workers),
		WorkerList: workers, NumIPs: 1, MaxIdlePct: 50,
		Gates:         relaxCalibrateGates(protocolGateConstants()),
		ProtocolGates: protocolGateConstants(), BlocksRequested: minCalibrationPasses,
		Runs: []calibrateRun{},
	}
	rep.Complete = true
	for pass := 0; pass < minCalibrationPasses; pass++ {
		for _, w := range workers {
			rep.Runs = append(rep.Runs, ohrCalRun(pass, w, spec[w][0], spec[w][1]))
		}
	}
	rep.refresh()
	return rep
}

// ohrCalDefault is a calibration whose recommendation is w: a thin W below it
// and a larger one with the same throughput.
func ohrCalDefault(w int) calibrateReport {
	return ohrCalReport(map[int][2]float64{
		w / 4: {5000, 30},
		w:     {10000, 0.5},
		2 * w: {10000, 0.4},
	}, []int{w / 4, w, 2 * w})
}

func ohrCalWrite(t *testing.T, rep calibrateReport, mut func(map[string]any)) calibrationInput {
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
	path := filepath.Join(t.TempDir(), "cal.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := loadCalibrationInput(path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// ohrCal is a calibration fixture whose recommendation is w.
func ohrCal(t *testing.T, w int) *calibrationInput {
	t.Helper()
	c := ohrCalWrite(t, ohrCalDefault(w), nil)
	return &c
}

func ohrCalPtr(t *testing.T, rep calibrateReport) *calibrationInput {
	t.Helper()
	c := ohrCalWrite(t, rep, nil)
	return &c
}

// mset sets m[k1]...[kn] = v.
func mset(m map[string]any, v any, keys ...string) {
	for _, k := range keys[:len(keys)-1] {
		m = m[k].(map[string]any)
	}
	m[keys[len(keys)-1]] = v
}

// ohrCalVerdict builds a verdict over fixed fixtures and closed reports at
// closedLoad, with the given calibration.
func ohrCalVerdict(t *testing.T, closedLoad string, cal *calibrationInput, mutClosed func(*overheadReport)) (overheadVerdict, error) {
	t.Helper()
	fo, fa := ohrFixedPair(t, nil, nil)
	on := ohrReport(overheadOnOff, closedLoad, ohrOnDeltas, make([]float64, 10))
	aa := ohrReport(overheadAA, closedLoad, ohrAADeltas, make([]float64, 10))
	if mutClosed != nil {
		mutClosed(&on)
		mutClosed(&aa)
	}
	co, ca := ohrWrite(t, on, nil), ohrWrite(t, aa, nil)
	return buildOverheadVerdict(fo, fa, &co, &ca, cal, 3, false)
}

func TestCalibrationMissingMakesThroughputUnpublishable(t *testing.T) {
	v, err := ohrCalVerdict(t, "closed:64", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v.Publishable || v.Throughput.Publishable || !hasReason(v.Throughput.Unpublishable, codeCalibrationMissing+":") || v.Calibration != nil {
		t.Errorf("publishable %v %v calibration %+v", v.Publishable, v.Throughput.Unpublishable, v.Calibration)
	}
	if !v.CPUDelta.Publishable || !v.Memory.Publishable {
		t.Errorf("a missing calibration blocks only the throughput: cpu %v memory %v", v.CPUDelta.Publishable, v.Memory.Publishable)
	}
	// Fixed-load only needs none.
	fo, fa := ohrFixedPair(t, nil, nil)
	if v, err := buildOverheadVerdict(fo, fa, nil, nil, nil, 3, false); err != nil || !v.Publishable || v.Calibration != nil {
		t.Errorf("fixed only: %v %v", err, v.Publishable)
	}
}

func TestCalibrationRecordedInVerdict(t *testing.T) {
	cal := ohrCal(t, 64)
	// The calibrate report's gates are relaxed by design and are not compared.
	if g := cal.Rep.Gates; g.ClosedMaxIdlePct != 101 || g.ClosedMaxConnectErrFrac != 1 {
		t.Fatalf("fixture gates %+v", g)
	}
	v, err := ohrCalVerdict(t, "closed:64", cal, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Publishable || len(v.Throughput.Unpublishable) != 0 || hasReason(v.Unpublishable, codeGateConstantsNotProtocol) {
		t.Fatalf("publishable %v %v %v", v.Publishable, v.Unpublishable, v.Throughput.Unpublishable)
	}
	c := v.Calibration
	if c == nil || c.RecomputedW == nil || *c.RecomputedW != 64 || c.ClosedW != 64 || len(c.PerWorkerReasons) != 3 || c.Reason == "" {
		t.Fatalf("calibration section %+v", c)
	}
	if c.Limits.IdleBelowPct != 1 || c.Limits.MaxConnectErrFrac != 0 || c.Limits.ThroughputTolerance != 0.02 || c.Limits.MinValidRuns != 3 {
		t.Errorf("limits %+v", c.Limits)
	}
	sum := sha256.Sum256(cal.Raw)
	var found *inputRecord
	for i, in := range v.Inputs {
		if in.Role == roleCalibration {
			found = &v.Inputs[i]
		}
	}
	if found == nil || found.SHA256 != hex.EncodeToString(sum[:]) || found.Bytes != len(cal.Raw) || found.Path != cal.Path || c.Input != *found {
		t.Errorf("calibration input record %+v, want sha256 %x", found, sum)
	}
	if !strings.Contains(v.summary(), "Calibration ") {
		t.Error("summary lacks the calibration line")
	}
}

func TestRecomputedWMatchesCollection(t *testing.T) {
	spec := map[int][2]float64{1: {1000, 80}, 2: {9850, 0.6}, 4: {10000, 0.5}, 8: {9900, 0.4}}
	workers := []int{1, 2, 4, 8}
	rep := ohrCalReport(spec, workers)
	// Collection under the protocol idle limit.
	rep.MaxIdlePct = protocolClosedMaxIdlePct
	rep.refresh()
	if rep.RecommendedW == nil || *rep.RecommendedW != 2 {
		t.Fatalf("collection recommends %v (%s)", rep.RecommendedW, rep.RecommendedReason)
	}
	c := ohrCalWrite(t, rep, nil)
	got := buildCalibrationVerdict(c, 2)
	if got.RecomputedW == nil || *got.RecomputedW != *rep.RecommendedW || got.Reason != rep.RecommendedReason {
		t.Errorf("recomputed %v (%s), collection %v (%s)", got.RecomputedW, got.Reason, rep.RecommendedW, rep.RecommendedReason)
	}
}

// Idle 1.2 is not saturated under the protocol limit of 1, whatever the
// calibration recorded as --max-idle-pct and as its own recommendation.
func TestCalibrationIdleIsProtocolNotRecorded(t *testing.T) {
	rep := ohrCalReport(map[int][2]float64{16: {5000, 30}, 64: {10000, 1.2}, 128: {10000, 1.2}}, []int{16, 64, 128})
	if rep.MaxIdlePct != 50 || rep.RecommendedW == nil || *rep.RecommendedW != 64 {
		t.Fatalf("fixture: max idle %v recommended %v", rep.MaxIdlePct, rep.RecommendedW)
	}
	v, err := ohrCalVerdict(t, "closed:64", ohrCalPtr(t, rep), nil)
	if err != nil {
		t.Fatal(err)
	}
	if v.Throughput.Publishable || !hasReason(v.Throughput.Unpublishable, codeCalibrationNoW+":") || v.Calibration.RecomputedW != nil {
		t.Errorf("idle 1.2: %v %+v", v.Throughput.Unpublishable, v.Calibration)
	}
	if !strings.Contains(strings.Join(v.Calibration.PerWorkerReasons, ";"), "idle 1.2%") {
		t.Errorf("reasons %q", v.Calibration.PerWorkerReasons)
	}
}

func TestCalibrationNoWQualifies(t *testing.T) {
	// Every W idle: no W qualifies, so no closed W can match.
	rep := ohrCalReport(map[int][2]float64{16: {5000, 30}, 64: {10000, 20}}, []int{16, 64})
	v, err := ohrCalVerdict(t, "closed:64", ohrCalPtr(t, rep), nil)
	if err != nil {
		t.Fatal(err)
	}
	if v.Throughput.Publishable || !hasReason(v.Throughput.Unpublishable, codeCalibrationNoW+":") || hasReason(v.Throughput.Unpublishable, codeClosedWNotCalibrated) {
		t.Errorf("%v", v.Throughput.Unpublishable)
	}
	// Fewer than minCalibrationPasses valid runs at every W also leaves none.
	rep = ohrCalDefault(64)
	var kept []calibrateRun
	for _, r := range rep.Runs {
		if r.Block < minCalibrationPasses-1 {
			kept = append(kept, r)
		}
	}
	rep.Runs = kept
	v, err = ohrCalVerdict(t, "closed:64", ohrCalPtr(t, rep), nil)
	if err != nil || v.Throughput.Publishable || !hasReason(v.Throughput.Unpublishable, codeCalibrationNoW+":") {
		t.Errorf("thin calibration: %v %v", err, v.Throughput.Unpublishable)
	}
}

func TestClosedWMustBeCalibrated(t *testing.T) {
	v, err := ohrCalVerdict(t, "closed:32", ohrCal(t, 64), nil)
	if err != nil {
		t.Fatal(err)
	}
	if v.Throughput.Publishable || v.Publishable || !hasReason(v.Throughput.Unpublishable, codeClosedWNotCalibrated+": ") ||
		!strings.Contains(strings.Join(v.Throughput.Unpublishable, ";"), "W=32") || v.Calibration.ClosedW != 32 || *v.Calibration.RecomputedW != 64 {
		t.Errorf("%v %+v", v.Throughput.Unpublishable, v.Calibration)
	}
	// A larger W that also qualifies is still not the recomputed (smallest) one.
	if v, err = ohrCalVerdict(t, "closed:128", ohrCal(t, 64), nil); err != nil || !hasReason(v.Throughput.Unpublishable, codeClosedWNotCalibrated+":") {
		t.Errorf("W=128: %v %v", err, v.Throughput.Unpublishable)
	}
}

// A run recorded valid is judged again: a missing idle key reads as 0 and
// would pass the gate, so the run is not counted.
func TestCalibrationRunsAreRejudged(t *testing.T) {
	cal := ohrCalWrite(t, ohrCalDefault(64), func(m map[string]any) {
		for _, r := range m["runs"].([]any) {
			run := r.(map[string]any)
			if run["workers"].(float64) == 64 {
				delete(run["arm"].(map[string]any)["system_cpu"].(map[string]any), "idle_pct_of_total")
			}
		}
	})
	got := buildCalibrationVerdict(cal, 64)
	if got.RecomputedW == nil || *got.RecomputedW != 128 {
		t.Errorf("recomputed %v (%s), want 128 once W=64 has no judgeable runs", got.RecomputedW, got.Reason)
	}
	// Whole-arm pre-connect errors exclude the run whatever the recorded status.
	rep := ohrCalDefault(64)
	for i := range rep.Runs {
		if rep.Runs[i].Workers == 64 {
			rep.Runs[i].Arm.TotalPreconnectErrors = 1
		}
	}
	got = buildCalibrationVerdict(ohrCalWrite(t, rep, nil), 64)
	if got.RecomputedW == nil || *got.RecomputedW != 128 {
		t.Errorf("preconnect: recomputed %v (%s)", got.RecomputedW, got.Reason)
	}
}

func TestCalibrationRefusals(t *testing.T) {
	// A partial, an old schema and another mode are refused at load.
	for _, c := range []struct {
		name string
		mut  func(map[string]any)
		want string
	}{
		{"partial", func(m map[string]any) { m["complete"] = false }, "not complete"},
		{"schema 1", func(m map[string]any) { m["schema_version"] = 1 }, "schema_version"},
		{"not an overhead report", func(m map[string]any) { m["mode"] = "rate-sweep" }, "not an overhead report"},
	} {
		data, _ := json.Marshal(ohrCalDefault(64))
		var m map[string]any
		_ = json.Unmarshal(data, &m)
		c.mut(m)
		data, _ = json.Marshal(m)
		path := filepath.Join(t.TempDir(), "cal.json")
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := loadCalibrationInput(path); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}

	// The rest are refused when the verdict is built.
	const otherBoot = "11111111-8a82-4507-a0be-6804e6b11cc8"
	for _, c := range []struct {
		name string
		mut  func(map[string]any)
		want string
	}{
		{"overhead_mode on-off", func(m map[string]any) { m["overhead_mode"] = overheadOnOff }, "overhead_mode"},
		{"overhead_mode aa", func(m map[string]any) { m["overhead_mode"] = overheadAA }, "overhead_mode"},
		{"different boot", func(m map[string]any) {
			mset(m, otherBoot, "provenance", "host", "boot_id")
			mset(m, otherBoot, "provenance", "host", "boot_id_end")
		}, "different boots"},
		{"boot changed over the calibration", func(m map[string]any) {
			mset(m, otherBoot, "provenance", "host", "boot_id_end")
		}, "boot_id_end"},
		{"different machine", func(m map[string]any) {
			mset(m, "00000000000000000000000000000001", "provenance", "host", "machine_id")
		}, "different machines"},
		{"different bench revision", func(m map[string]any) {
			mset(m, "def456", "provenance", "bench_binary", "vcs", "revision")
		}, "bench_binary.vcs.revision"},
		{"protocol gates drifted", func(m map[string]any) {
			mset(m, 0.5, "protocol_gates", "closed_max_idle_pct")
		}, "protocol_gates"},
		{"ended after the closed run started", func(m map[string]any) {
			mset(m, "2026-01-02T00:00:01Z", "provenance", "ended_at")
		}, "after this closed report started"},
		{"ended_at missing", func(m map[string]any) {
			delete(m["provenance"].(map[string]any), "ended_at")
		}, "ended_at"},
	} {
		cal := ohrCalWrite(t, ohrCalDefault(64), c.mut)
		if _, err := ohrCalVerdict(t, "closed:64", &cal, nil); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}

	// Ending exactly when the closed run starts is not after it.
	cal := ohrCalWrite(t, ohrCalDefault(64), func(m map[string]any) { mset(m, ohrStartedAt, "provenance", "ended_at") })
	if _, err := ohrCalVerdict(t, "closed:64", &cal, nil); err != nil {
		t.Errorf("ended at the start: %v", err)
	}
	// Either closed report starting before the calibration ended refuses.
	if _, err := ohrCalVerdict(t, "closed:64", ohrCal(t, 64), func(r *overheadReport) {
		if r.OverheadMode == overheadAA {
			r.Provenance.StartedAt = "2026-01-01T10:30:00Z"
		}
	}); err == nil || !strings.Contains(err.Error(), "after this closed report started") {
		t.Errorf("closed A/A started first: %v", err)
	}
	// A calibration without closed reports has nothing to fix.
	fo, fa := ohrFixedPair(t, nil, nil)
	if _, err := buildOverheadVerdict(fo, fa, nil, nil, ohrCal(t, 64), 3, false); err == nil || !strings.Contains(err.Error(), "--calibration") {
		t.Errorf("calibration without closed reports: %v", err)
	}
}

// A calibration built from a modified bench is refused unless --allow-dirty.
func TestCalibrationBenchBuildIsDirty(t *testing.T) {
	cal := ohrCalWrite(t, ohrCalDefault(64), func(m map[string]any) {
		mset(m, "true", "provenance", "bench_binary", "vcs", "modified")
	})
	if _, err := ohrCalVerdict(t, "closed:64", &cal, nil); err == nil || !strings.Contains(err.Error(), "vcs.modified") {
		t.Errorf("dirty calibration build: %v", err)
	}
}
