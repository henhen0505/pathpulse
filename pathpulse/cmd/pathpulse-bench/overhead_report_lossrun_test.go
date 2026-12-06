package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Fixtures here are real rate-sweep reports (rateSweepReport and runResult,
// serialized and loaded back through loadLossRunInput) and are ledgered with the
// real writer, from the same start line the rate-sweep command writes.

const ohrLossTol = 3

// ohrPreregisterLossTolerance stands in for the value the bench protocol will
// pre-register, for the rest of the test. It also stands in a pinned steal
// limit, so the loss tolerance is the only placeholder left (at v <= 0).
func ohrPreregisterLossTolerance(t *testing.T, v int64) {
	t.Helper()
	ohrPinProtocol(t, v, true)
}

// ohrPinProtocol sets the two protocol placeholders for the rest of the test:
// the loss tolerance (<= 0 is the placeholder) and whether the steal limit is
// pinned.
func ohrPinProtocol(t *testing.T, tol int64, stealPinned bool) {
	t.Helper()
	oldTol, oldPinned := protocolLossTolerance, protocolStealLimitPinned
	protocolLossTolerance, protocolStealLimitPinned = tol, stealPinned
	t.Cleanup(func() { protocolLossTolerance, protocolStealLimitPinned = oldTol, oldPinned })
}

// ohrLossRepeat is one repeat at 1000/s: 30,000 dials over 30 s, no errors, no
// TIME_WAIT overflow, no loss.
func ohrLossRepeat(i int) runResult {
	pre, post := cleanMetrics()
	return runResult{
		accountingEvidence: cleanEvidence(30000), GroundTruth: cleanGTLoss(),
		MetricsOuterPre: pre, MetricsOuterPost: post,
		recursionResult: recursionResult{Available: true},
		RunIndex:        i, GeneratorN: 30000, GeneratorDrained: true, TopPolls: 300,
		throughput:                 throughput{SteadyMeasuredSeconds: 30, AchievedAttemptsPerSec: 1000, AchievedSuccessfulPerSec: 1000, OnTarget: true, TopPollIntervalMS: 100},
		twDeltas:                   twDeltas{TWOverflowDelta: ptr(uint64(0)), TWRecycledDelta: ptr(uint64(0)), TWKilledDelta: ptr(uint64(0))},
		cleanResult:                cleanResult{LossStatus: lossNone},
		RingPollIntervalMS:         shippedRingPollMS,
		NoUnexplainedLossSupported: true, NoUnexplainedLossBlockers: []string{},
	}
}

func ohrLossReport() rateSweepReport {
	prov := ohrReport(overheadOnOff, "fixed:1000", nil, nil).Provenance
	prov.BenchConfig = map[string]any{"rates": []int{500, 1000}, "repeats": 3, "quick": false, "top_poll_interval_ms": 100, "loss_tolerance": ohrLossTol}
	prov.DaemonConfig = daemonConfig{
		Flags:              []string{"/usr/local/bin/pathpulse", "run", "--http", "127.0.0.1:7780"},
		RingPollIntervalMS: ptr(uint64(shippedRingPollMS)),
	}
	rep := rateSweepReport{
		reportHeader:  reportHeader{Complete: true, Provenance: prov},
		SchemaVersion: rateSweepSchemaVersion, Mode: "rate-sweep", LossTolerance: ptr(int64(ohrLossTol)),
	}
	for _, rate := range []int{500, 1000} {
		pt := ratePointResult{TargetRatePerSec: rate}
		for i := 0; i < 3; i++ {
			r := ohrLossRepeat(i)
			if rate == 500 {
				r.GeneratorN = 15000
			}
			pt.Runs = append(pt.Runs, r)
		}
		aggregatePoint(&pt)
		rep.Points = append(rep.Points, pt)
	}
	return rep
}

// ohrLossPoint is the report's point at 1000/s.
func ohrLossPoint(rep *rateSweepReport) *ratePointResult {
	for i := range rep.Points {
		if rep.Points[i].TargetRatePerSec == 1000 {
			return &rep.Points[i]
		}
	}
	return nil
}

// ohrLossFile serializes rep (after mut edits the JSON, when given) and returns
// the path.
func ohrLossFile(t *testing.T, rep rateSweepReport, mut func(map[string]any)) string {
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
	path := filepath.Join(t.TempDir(), "sweep.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func ohrLossWrite(t *testing.T, rep rateSweepReport, mut func(map[string]any)) *lossRunInput {
	t.Helper()
	l, err := loadLossRunInput(ohrLossFile(t, rep, mut))
	if err != nil {
		t.Fatal(err)
	}
	return &l
}

func ohrLossDefault(t *testing.T) *lossRunInput {
	t.Helper()
	return ohrLossWrite(t, ohrLossReport(), nil)
}

// ohrLossWith edits the default report, re-aggregates its points as the sweep
// does, and loads it.
func ohrLossWith(t *testing.T, edit func(*rateSweepReport)) *lossRunInput {
	t.Helper()
	rep := ohrLossReport()
	edit(&rep)
	for i := range rep.Points {
		aggregatePoint(&rep.Points[i])
	}
	return ohrLossWrite(t, rep, nil)
}

func ohrLossCfg(l *lossRunInput) rateSweepConfig {
	cfg := rateSweepConfig{Out: l.Path, Provenance: l.Rep.Provenance}
	for _, p := range l.Rep.Points {
		cfg.Rates = append(cfg.Rates, p.TargetRatePerSec)
	}
	cfg.LossTolerance, cfg.HasLossTolerance = ohrLossTol, true
	return cfg
}

// tryRecordLoss ledgers the loss run as a complete rate-sweep with a loss
// tolerance and patches its recorded ledger reference.
func (b *ohrBook) tryRecordLoss(l *lossRunInput) error {
	run, err := beginLedgerRun(b.path, ohrLossCfg(l).ledgerStart())
	if err != nil {
		return err
	}
	ohrPatchRef(&l.Rep.LedgerRef, run)
	runs := 0
	for _, p := range l.Rep.Points {
		runs += len(p.Runs)
	}
	return run.finish(endComplete, l.Path, ledgerCounts{Points: intPtr(len(l.Rep.Points)), Runs: intPtr(runs)}, nil)
}

func (b *ohrBook) recordLoss(l *lossRunInput) {
	b.t.Helper()
	if err := b.tryRecordLoss(l); err != nil {
		b.t.Fatal(err)
	}
}

// ohrLossVerdict runs the whole report over a loss run edited by edit.
func ohrLossVerdict(t *testing.T, edit func(*rateSweepReport)) overheadVerdict {
	t.Helper()
	s := newOhrScenario(t, false)
	s.loss = ohrLossWith(t, edit)
	s.recordAll()
	v, err := s.verdict()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// ohrLossVerdictRaw is ohrLossVerdict over a report whose JSON, not its
// structure, is edited: the point's own aggregates are left as recorded, and a
// key can be removed.
func ohrLossVerdictRaw(t *testing.T, mut func(map[string]any)) overheadVerdict {
	t.Helper()
	s := newOhrScenario(t, false)
	s.loss = ohrLossWrite(t, ohrLossReport(), mut)
	s.recordAll()
	v, err := s.verdict()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// ohrLossRunJSON is the JSON object of repeat run of the 1000/s point.
func ohrLossRunJSON(m map[string]any, run int) map[string]any {
	return m["points"].([]any)[1].(map[string]any)["runs"].([]any)[run].(map[string]any)
}

// lossCodes lists the codes of the loss section's unpublishable reasons.
func lossCodes(v overheadVerdict) []string {
	var out []string
	for _, r := range v.Loss.Unpublishable {
		code, _, _ := strings.Cut(r, ":")
		out = append(out, code)
	}
	return out
}

func wantLossCodes(t *testing.T, name string, v overheadVerdict, want ...string) {
	t.Helper()
	if got := lossCodes(v); !slices.Equal(got, want) {
		t.Errorf("%s: loss reasons %v, want codes %v", name, v.Loss.Unpublishable, want)
	}
	if v.Loss.Publishable != (len(want) == 0) || v.Publishable != (len(want) == 0) {
		t.Errorf("%s: loss publishable %v, verdict publishable %v (%v)", name, v.Loss.Publishable, v.Publishable, v.Unpublishable)
	}
}

func TestLossRunHappyPath(t *testing.T) {
	v := ohrLossVerdict(t, func(*rateSweepReport) {})
	wantLossCodes(t, "happy", v)
	l := v.Loss
	if l.Input == nil || l.Input.Role != roleLossRun || l.RatePerSec != 1000 || len(l.Repeats) != 3 ||
		!l.NoUnexplainedLossSupported || !l.OnTarget || l.LossTolerance == nil || *l.LossTolerance != ohrLossTol || len(l.Blockers) != 0 {
		t.Errorf("loss section %+v", l)
	}
	for _, r := range l.Repeats {
		if r.AttemptsPerSec == nil || *r.AttemptsPerSec != 1000 || r.SuccessesPerSec == nil || *r.SuccessesPerSec != 1000 ||
			r.DialErrors == nil || *r.DialErrors != 0 || r.TWOverflowDelta == nil || *r.TWOverflowDelta != 0 {
			t.Errorf("repeat %+v", r)
		}
	}
	if v.Host.LossTolerance == nil || *v.Host.LossTolerance != ohrLossTol {
		t.Errorf("host.loss_tolerance = %v", v.Host.LossTolerance)
	}
	data, err := json.Marshal(v)
	if err != nil || !strings.Contains(string(data), `"loss_at_fixed_load"`) {
		t.Errorf("verdict JSON: %v", err)
	}
	if !strings.Contains(v.summary(), "Loss at 1000/s") {
		t.Error("the summary does not show the loss section")
	}
}

// The protocol loss tolerance is a placeholder until the VM pilot: with it at 0
// everything else can be publishable and the result still is not.
func TestLossToleranceIsAPlaceholder(t *testing.T) {
	s := newOhrScenario(t, false)
	ohrPreregisterLossTolerance(t, 0)
	s.recordAll()
	v, err := s.verdict()
	if err != nil {
		t.Fatal(err)
	}
	if got := lossCodes(v); len(got) != 1 || got[0] != codeLossToleranceNotSet || v.Loss.Publishable || v.Publishable {
		t.Errorf("placeholder: loss reasons %v, loss publishable %v, verdict publishable %v", v.Loss.Unpublishable, v.Loss.Publishable, v.Publishable)
	}
	// The placeholder also blocks at the top level, as protocol_not_pinned.
	if !v.CPUDelta.Publishable || !v.Memory.Publishable || len(v.Unpublishable) != 1 || !strings.HasPrefix(v.Unpublishable[0], codeProtocolNotPinned+": protocolLossTolerance") {
		t.Errorf("only the loss placeholder should block: cpu %v memory %v reasons %v", v.CPUDelta.Publishable, v.Memory.Publishable, v.Unpublishable)
	}
	if !strings.Contains(v.Loss.Unpublishable[0], "not yet pre-registered") {
		t.Errorf("reason %q", v.Loss.Unpublishable[0])
	}
	if v.Host.LossTolerance == nil || *v.Host.LossTolerance != ohrLossTol {
		t.Errorf("host.loss_tolerance %v still records the run's value", v.Host.LossTolerance)
	}
	if protocolLossTolerance != 0 {
		t.Fatal("test seam leaked")
	}
}

func TestLossToleranceRule(t *testing.T) {
	for _, c := range []struct {
		name     string
		recorded *int64
		proto    int64
		bad      bool
	}{
		{"placeholder", ptr(int64(3)), 0, true},
		{"placeholder and unset", nil, 0, true},
		{"negative placeholder", ptr(int64(0)), -1, true},
		{"unset", nil, 3, true},
		{"different", ptr(int64(4)), 3, true},
		{"zero when pre-registered is 3", ptr(int64(0)), 3, true},
		{"equal", ptr(int64(3)), 3, false},
	} {
		r := lossToleranceReason(c.recorded, c.proto)
		if (r != "") != c.bad || (c.bad && !strings.HasPrefix(r, codeLossToleranceNotSet+": ")) {
			t.Errorf("%s: %q", c.name, r)
		}
	}
	// A different recorded value fails through the whole report as well.
	v := ohrLossVerdict(t, func(r *rateSweepReport) { r.LossTolerance = ptr(int64(9)) })
	wantLossCodes(t, "recorded 9", v, codeLossToleranceNotSet)
	v = ohrLossVerdict(t, func(r *rateSweepReport) { r.LossTolerance = nil })
	wantLossCodes(t, "recorded none", v, codeLossToleranceNotSet)
	if v.Host.LossTolerance != nil {
		t.Errorf("host.loss_tolerance = %v, want null", *v.Host.LossTolerance)
	}
}

func TestLossRunMissing(t *testing.T) {
	s := newOhrScenario(t, false)
	s.loss = nil
	s.recordAll()
	v, err := s.verdict()
	if err != nil {
		t.Fatal(err)
	}
	wantLossCodes(t, "missing", v, codeLossRunMissing)
	if v.Loss.Input != nil || v.Host.LossTolerance != nil || len(v.Inputs) != 3 || v.Loss.Repeats == nil || v.Loss.Blockers == nil {
		t.Errorf("loss section %+v inputs %v", v.Loss, v.Inputs)
	}
}

func TestLossRunLoaderRefusals(t *testing.T) {
	for _, c := range []struct {
		name string
		rep  func(*rateSweepReport)
		mut  func(map[string]any)
		want string
	}{
		{"schema missing", nil, func(m map[string]any) { delete(m, "schema_version") }, "schema_version is missing"},
		{"schema 1", nil, func(m map[string]any) { m["schema_version"] = 1 }, "below 6"},
		{"schema 2", nil, func(m map[string]any) { m["schema_version"] = 2 }, "below 6"},
		{"schema 3", nil, func(m map[string]any) { m["schema_version"] = 3 }, "below 6"},
		{"schema 5", nil, func(m map[string]any) { m["schema_version"] = 5 }, "below 6"},
		{"overhead report", nil, func(m map[string]any) { m["mode"] = "overhead" }, "not a rate-sweep report"},
		{"reconcile report", nil, func(m map[string]any) { m["mode"] = "reconcile" }, "not a rate-sweep report"},
		{"partial", func(r *rateSweepReport) { r.Complete = false }, nil, "not complete"},
		{"no complete field", nil, func(m map[string]any) { delete(m, "complete") }, "no complete field"},
	} {
		rep := ohrLossReport()
		if c.rep != nil {
			c.rep(&rep)
		}
		_, err := loadLossRunInput(ohrLossFile(t, rep, c.mut))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want %q", c.name, err, c.want)
		}
	}
}

func TestLossRunBuildRefusals(t *testing.T) {
	bin := func(rev, goV string) binaryInfo {
		return binaryInfo{VCS: vcsInfo{Revision: rev, Modified: "false"}, GoVersion: goV, Race: raceFalse}
	}
	const otherMachine = "cccccccccccccccccccccccccccccccc"
	for _, c := range []struct {
		name string
		edit func(*rateSweepReport)
		want string
	}{
		{"quick", func(r *rateSweepReport) { r.Quick = true }, "--quick"},
		{"boot id", func(r *rateSweepReport) {
			r.Provenance.Host.BootID, r.Provenance.Host.BootIDEnd = ohrOtherBoot, ohrOtherBoot
		}, "provenance.host.boot_id"},
		{"boot changed during the run", func(r *rateSweepReport) { r.Provenance.Host.BootIDEnd = ohrOtherBoot }, "boot_id_end"},
		{"machine id", func(r *rateSweepReport) { r.Provenance.Host.MachineID = otherMachine }, "provenance.host.machine_id"},
		{"bench revision", func(r *rateSweepReport) { r.Provenance.BenchBinary = bin("def456", "go1.27.1") }, "bench_binary.vcs.revision"},
		{"bench go version", func(r *rateSweepReport) { r.Provenance.BenchBinary = bin("abc123", "go1.26.0") }, "bench_binary.go_version"},
		{"daemon revision", func(r *rateSweepReport) { r.Provenance.DaemonBinary = bin("def456", "go1.27.1") }, "provenance.daemon_binary.vcs.revision"},
		{"daemon go version", func(r *rateSweepReport) { r.Provenance.DaemonBinary = bin("abc123", "go1.26.0") }, "provenance.daemon_binary.go_version"},
	} {
		fo, fa := ohrFixedPair(t, nil, nil)
		loss := ohrLossWith(t, c.edit)
		_, err := ohrBuildLoss(t, fo, fa, nil, nil, nil, loss, 3, false)
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), loss.Path) {
			t.Errorf("%s: error %v, want %q naming %s", c.name, err, c.want, loss.Path)
		}
	}
	// With the on-off reports' builds it is accepted.
	fo, fa := ohrFixedPair(t, nil, nil)
	if _, err := ohrBuildLoss(t, fo, fa, nil, nil, nil, ohrLossDefault(t), 3, false); err != nil {
		t.Errorf("matching inputs: %v", err)
	}
}

func TestLossPoint(t *testing.T) {
	v := ohrLossVerdict(t, func(r *rateSweepReport) { r.Points = r.Points[:1] })
	wantLossCodes(t, "no point at 1000", v, codeLossPointMissing)
	v = ohrLossVerdict(t, func(r *rateSweepReport) { r.Points[1].TargetRatePerSec = 1001 })
	wantLossCodes(t, "1001 is not the rate", v, codeLossPointMissing)
	v = ohrLossVerdict(t, func(r *rateSweepReport) { r.Points[1].Runs = nil })
	wantLossCodes(t, "no repeats", v, codeLossPointMissing)
	v = ohrLossVerdict(t, func(r *rateSweepReport) { r.Points[0].TargetRatePerSec = 1000 })
	wantLossCodes(t, "two points", v, codeLossPointAmbiguous)
}

func TestLossUnexplainedCopiesBlockersVerbatim(t *testing.T) {
	blockers := []string{"hook_gap_positive", "loss_status_present", "recursion_misses_nonzero"}
	v := ohrLossVerdict(t, func(r *rateSweepReport) {
		run := &ohrLossPoint(r).Runs[1]
		run.NoUnexplainedLossSupported = false
		run.NoUnexplainedLossBlockers = blockers
	})
	wantLossCodes(t, "unexplained", v, codeLossUnexplained)
	if !reflect.DeepEqual(v.Loss.Blockers, blockers) || v.Loss.NoUnexplainedLossSupported {
		t.Errorf("blockers %v supported %v", v.Loss.Blockers, v.Loss.NoUnexplainedLossSupported)
	}
	if !strings.Contains(v.Loss.Unpublishable[0], strings.Join(blockers, ", ")) {
		t.Errorf("the reason does not name the blockers: %s", v.Loss.Unpublishable[0])
	}
	// A repeat whose flag is false is enough even if the point's recorded flag
	// says true.
	v = ohrLossVerdictRaw(t, func(m map[string]any) { ohrLossRunJSON(m, 2)["no_unexplained_loss_supported"] = false })
	wantLossCodes(t, "one repeat", v, codeLossUnexplained)
	v = ohrLossVerdictRaw(t, func(m map[string]any) { delete(ohrLossRunJSON(m, 2), "no_unexplained_loss_supported") })
	wantLossCodes(t, "flag absent from a repeat", v, codeLossUnexplained)
}

func TestLossPointOffTarget(t *testing.T) {
	v := ohrLossVerdict(t, func(r *rateSweepReport) { ohrLossPoint(r).Runs[0].OnTarget = false })
	wantLossCodes(t, "off target", v, codeLossPointOffTarget)
	if v.Loss.OnTarget {
		t.Error("on_target is true")
	}
}

func TestLossRunRateIsRecomputedFromRawCounts(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*runResult)
		bad  bool
	}{
		{"0.985 R", func(r *runResult) { r.GeneratorN = 29550 }, true},
		{"1.015 R", func(r *runResult) { r.GeneratorN = 30450 }, true},
		{"0.995 R", func(r *runResult) { r.GeneratorN = 29850 }, false},
		{"1.009 R", func(r *runResult) { r.GeneratorN = 30270 }, false},
		// The recorded achieved rates are not trusted: raw counts say 0.985 R.
		{"recorded rates say fine", func(r *runResult) { r.GeneratorN = 29550; r.AchievedAttemptsPerSec = 1000 }, true},
		// Successes can miss while attempts do not (and the dial errors fail too).
		{"successes miss", func(r *runResult) { r.GeneratorDialErrors = 600 }, true},
	} {
		v := ohrLossVerdict(t, func(r *rateSweepReport) { c.edit(&ohrLossPoint(r).Runs[1]) })
		want := []string(nil)
		if c.bad {
			want = []string{codeLossRunRate}
			if c.name == "successes miss" {
				want = append(want, codeLossRunDialErrors)
			}
		}
		wantLossCodes(t, c.name, v, want...)
	}
	v := ohrLossVerdict(t, func(r *rateSweepReport) { ohrLossPoint(r).Runs[1].GeneratorN = 29550 })
	if got := *v.Loss.Repeats[1].AttemptsPerSec; got < 984.99 || got > 985.01 {
		t.Errorf("recomputed attempts/s %v", got)
	}
	if !strings.Contains(v.Loss.Unpublishable[0], "repeat 1") {
		t.Errorf("reason %q does not name the repeat", v.Loss.Unpublishable[0])
	}
	// The other point is not held to the loss rate.
	v = ohrLossVerdict(t, func(r *rateSweepReport) { r.Points[0].Runs[0].GeneratorN = 1 })
	wantLossCodes(t, "other point", v)
}

func TestLossRunMissingRawFields(t *testing.T) {
	for _, c := range []struct {
		field string
		want  []string
	}{
		{"generator_n", []string{codeLossRunRate}},
		{"steady_measured_seconds", []string{codeLossRunRate}},
		{"generator_dial_errors", []string{codeLossRunRate, codeLossRunDialErrors}},
		{"generator_preconnect_errors", []string{codeLossRunDialErrors}},
	} {
		v := ohrLossVerdictRaw(t, func(m map[string]any) { delete(ohrLossRunJSON(m, 0), c.field) })
		wantLossCodes(t, "missing "+c.field, v, c.want...)
		if !strings.Contains(strings.Join(v.Loss.Unpublishable, ";"), "lacks") {
			t.Errorf("%s: %v", c.field, v.Loss.Unpublishable)
		}
	}
	// Zero measured seconds cannot be divided by.
	v := ohrLossVerdict(t, func(r *rateSweepReport) { ohrLossPoint(r).Runs[0].SteadyMeasuredSeconds = 0 })
	wantLossCodes(t, "zero seconds", v, codeLossRunRate)
}

func TestLossRunDialErrors(t *testing.T) {
	// One window dial error moves the rate by 0.003%, so only the dial gate fires.
	v := ohrLossVerdict(t, func(r *rateSweepReport) { ohrLossPoint(r).Runs[2].GeneratorDialErrors = 1 })
	wantLossCodes(t, "window dial error", v, codeLossRunDialErrors)
	if got := *v.Loss.Repeats[2].DialErrors; got != 1 {
		t.Errorf("recorded dial errors %d", got)
	}
	v = ohrLossVerdict(t, func(r *rateSweepReport) { ohrLossPoint(r).Runs[0].GeneratorPreconnectErrors = 2 })
	wantLossCodes(t, "pre-connect error over the repeat", v, codeLossRunDialErrors)
	if !strings.Contains(v.Loss.Unpublishable[0], "2 pre-connect errors") {
		t.Errorf("reason %q", v.Loss.Unpublishable[0])
	}
}

func TestLossRunTWOverflow(t *testing.T) {
	v := ohrLossVerdict(t, func(r *rateSweepReport) { ohrLossPoint(r).Runs[1].TWOverflowDelta = ptr(uint64(7)) })
	wantLossCodes(t, "overflow", v, codeLossRunTWOverflow)
	if got := *v.Loss.Repeats[1].TWOverflowDelta; got != 7 {
		t.Errorf("overflow %d", got)
	}
	v = ohrLossVerdict(t, func(r *rateSweepReport) {
		run := &ohrLossPoint(r).Runs[0]
		run.TWOverflowDelta, run.TWOverflowNote = nil, "unavailable: no netstat"
	})
	wantLossCodes(t, "nil delta", v, codeLossRunTWOverflow)
	if v.Loss.Repeats[0].TWOverflowDelta != nil || !strings.Contains(v.Loss.Unpublishable[0], "no netstat") {
		t.Errorf("%+v %v", v.Loss.Repeats[0], v.Loss.Unpublishable)
	}
	// The span is stated in the section.
	if !strings.Contains(v.Loss.TWOverflowScope, "no settle wait before a repeat") {
		t.Errorf("scope %q", v.Loss.TWOverflowScope)
	}
	// Another point's overflow is not the loss point's.
	v = ohrLossVerdict(t, func(r *rateSweepReport) { r.Points[0].Runs[0].TWOverflowDelta = ptr(uint64(7)) })
	wantLossCodes(t, "other point", v)
	// An absent key reads as nil.
	v = ohrLossVerdictRaw(t, func(m map[string]any) { delete(ohrLossRunJSON(m, 0), "tcp_tw_overflow_delta") })
	wantLossCodes(t, "absent key", v, codeLossRunTWOverflow)
}

func TestLossRunBPFStats(t *testing.T) {
	for _, val := range []string{"1", "", "unavailable: no sysctl"} {
		v := ohrLossVerdict(t, func(r *rateSweepReport) { r.Provenance.Host.BPFStatsEnabled = val })
		wantLossCodes(t, "bpf_stats "+val, v, codeLossRunBPFStats)
	}
}

func TestLossRunDaemonConfigIsDirty(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*daemonConfig)
		want string
	}{
		{"window", func(c *daemonConfig) { c.Flags = append(c.Flags, "--window", "5s") }, "--window"},
		{"ring poll interval", func(c *daemonConfig) { c.Flags = append(c.Flags, "--ring-poll-interval=10ms") }, "--ring-poll-interval"},
		{"collector url", func(c *daemonConfig) {
			c.Flags = append(c.Flags, "--collector-url", "http://c.example/")
			c.CollectorEnabled = true
		}, "--collector-url"},
		{"collector enabled", func(c *daemonConfig) { c.CollectorEnabled = true }, "collector_enabled is true"},
		{"ring poll 100 ms", func(c *daemonConfig) { c.RingPollIntervalMS = ptr(uint64(100)) }, "not the shipped 50"},
		{"ring poll not recorded", func(c *daemonConfig) { c.RingPollIntervalMS = nil }, "ring_poll_interval_ms is not recorded"},
		{"flags unavailable", func(c *daemonConfig) { c.Flags, c.FlagsUnavailable = []string{}, "unavailable: permission denied" }, "daemon_config.flags is empty"},
	} {
		fo, fa := ohrFixedPair(t, nil, nil)
		loss := ohrLossWith(t, func(r *rateSweepReport) { c.edit(&r.Provenance.DaemonConfig) })
		if _, err := ohrBuildLoss(t, fo, fa, nil, nil, nil, loss, 3, false); err == nil || !strings.Contains(err.Error(), "loss run daemon") || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want dirty %q", c.name, err, c.want)
		}
		v, err := ohrBuildLoss(t, fo, fa, nil, nil, nil, loss, 3, true)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if v.Publishable || !hasReason(v.DirtyFindings, c.want) {
			t.Errorf("%s: publishable %v, dirty %v", c.name, v.Publishable, v.DirtyFindings)
		}
	}
	// A modified or unstamped daemon build is dirty too.
	fo, fa := ohrFixedPair(t, nil, nil)
	loss := ohrLossWith(t, func(r *rateSweepReport) { r.Provenance.DaemonBinary.Race = raceTrue })
	if _, err := ohrBuildLoss(t, fo, fa, nil, nil, nil, loss, 3, false); err == nil || !strings.Contains(err.Error(), "race") {
		t.Errorf("race daemon: %v", err)
	}
}

func TestLossRunLedgerRole(t *testing.T) {
	priorStart := func(s *ohrScenario) ledgerStart {
		cfg := ohrLossCfg(s.loss)
		cfg.Out = "earlier.json"
		return cfg.ledgerStart()
	}
	t.Run("an earlier run that recorded a repeat spent the role", func(t *testing.T) {
		s := newOhrScenario(t, false)
		prior := s.book.begin(priorStart(s))
		if err := prior.finish(endPartial, "", ledgerCounts{Points: intPtr(0), Runs: intPtr(1)}, errors.New("interrupted")); err != nil {
			t.Fatal(err)
		}
		s.recordAll()
		v, err := s.verdict()
		if err != nil {
			t.Fatal(err)
		}
		ohrWantReason(t, v.Unpublishable, codeRoleSpent)
		if !hasReason(v.Unpublishable, "("+roleLossRun+")") || !hasReason(v.Unpublishable, prior.runID) || v.Publishable {
			t.Errorf("reasons %v", v.Unpublishable)
		}
	})
	t.Run("an earlier run that never ended is a hidden run", func(t *testing.T) {
		s := newOhrScenario(t, false)
		killed := s.book.begin(priorStart(s))
		_ = killed.l.f.Close()
		s.recordAll()
		v, err := s.verdict()
		if err != nil {
			t.Fatal(err)
		}
		ohrWantReason(t, v.Unpublishable, codeRunWithoutEnd)
	})
	t.Run("an earlier run that recorded nothing does not", func(t *testing.T) {
		s := newOhrScenario(t, false)
		prior := s.book.begin(priorStart(s))
		if err := prior.finish(endError, "", ledgerCounts{Points: intPtr(0), Runs: intPtr(0)}, errors.New("could not start")); err != nil {
			t.Fatal(err)
		}
		s.recordAll()
		if reasons := s.reasons(); len(reasons) != 0 {
			t.Errorf("reasons %v", reasons)
		}
	})
	t.Run("a sweep without a loss tolerance is not the role", func(t *testing.T) {
		s := newOhrScenario(t, false)
		cfg := ohrLossCfg(s.loss)
		cfg.HasLossTolerance = false
		prior := s.book.begin(cfg.ledgerStart())
		if err := prior.finish(endComplete, "", ledgerCounts{Points: intPtr(2), Runs: intPtr(6)}, nil); err != nil {
			t.Fatal(err)
		}
		s.recordAll()
		if reasons := s.reasons(); len(reasons) != 0 {
			t.Errorf("reasons %v", reasons)
		}
	})
	t.Run("a loss run missing from the ledger is refused", func(t *testing.T) {
		s := newOhrScenario(t, false)
		loss := s.loss
		s.loss = nil
		s.recordAll()
		s.loss = loss
		if _, err := s.verdict(); err == nil || !strings.Contains(err.Error(), "not found in the ledger") {
			t.Errorf("error %v", err)
		}
	})
	t.Run("a loss run whose bytes differ from the ledger's is refused", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.recordAll()
		s.loss.Raw = append(slices.Clone(s.loss.Raw), ' ')
		if _, err := s.verdict(); err == nil || !strings.Contains(err.Error(), "sha256") {
			t.Errorf("error %v", err)
		}
	})
}

// The rate-sweep TIME_WAIT precondition: a loss run refuses before its ledger
// start line, so a misconfigured host does not spend the role.
func TestRateSweepLossRunTWPrecondition(t *testing.T) {
	ran := 0
	runPoint := func(context.Context, rateSweepConfig, int, int, string) (runResult, error) {
		ran++
		return fakeRun(1), nil
	}
	reading := func(v string) func(string) ([]byte, error) {
		return withTSC(func(name string) ([]byte, error) {
			if name != tcpMaxTWBucketsPath {
				t.Errorf("read %s", name)
			}
			return []byte(v), nil
		})
	}
	setup := func(t *testing.T, loss bool, read func(string) ([]byte, error)) (rateSweepConfig, string) {
		out := filepath.Join(t.TempDir(), "r.json")
		cfg := rateCfg(out, runPoint)
		cfg.Rates = []int{100, 1000}
		cfg.readFile = read
		if loss {
			cfg.LossTolerance, cfg.HasLossTolerance = ohrLossTol, true
		}
		return cfg, out
	}
	for _, c := range []struct {
		name string
		read func(string) ([]byte, error)
		want string
	}{
		{"cap below 2*R*60 for the max rate", reading("100000\n"), "net.ipv4.tcp_max_tw_buckets is 100000, below the 120000"},
		{"unreadable", withTSC(func(string) ([]byte, error) { return nil, os.ErrPermission }), "unreadable"},
		{"not a number", reading("many\n"), "unreadable"},
	} {
		cfg, out := setup(t, true, c.read)
		_, err := runRateSweep(context.Background(), cfg)
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "loss run") {
			t.Errorf("%s: error %v, want %q", c.name, err, c.want)
		}
		if fileExists(cfg.LedgerPath) || fileExists(out) || fileExists(partialPath(out)) || ran != 0 {
			t.Errorf("%s: a refused loss run left a ledger %v, report %v, or ran %d repeats", c.name, fileExists(cfg.LedgerPath), fileExists(out), ran)
		}
	}
	// The cap is judged at the sweep's highest rate, whatever its order.
	cfg, _ := setup(t, true, reading("120000\n"))
	cfg.Rates = []int{1000, 100}
	if _, err := runRateSweep(context.Background(), cfg); err != nil {
		t.Errorf("a cap of exactly 2*R*60: %v", err)
	}
	// Without a loss tolerance it is not a loss run and nothing is checked.
	cfg, _ = setup(t, false, func(string) ([]byte, error) { return nil, os.ErrPermission })
	if _, err := runRateSweep(context.Background(), cfg); err != nil {
		t.Errorf("a plain rate-sweep must not need the sysctl: %v", err)
	}
}

func TestRateSweepReportRecordsSchemaAndObserver(t *testing.T) {
	runPoint := func(context.Context, rateSweepConfig, int, int, string) (runResult, error) { return fakeRun(1), nil }
	out := filepath.Join(t.TempDir(), "r.json")
	cfg := rateCfg(out, runPoint)
	cfg.Provenance.BenchConfig = rateBenchConfig(cfg)
	if _, err := runRateSweep(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var head struct {
		SchemaVersion *int `json:"schema_version"`
		Provenance    struct {
			BenchConfig map[string]any `json:"bench_config"`
		} `json:"provenance"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		t.Fatal(err)
	}
	if head.SchemaVersion == nil || *head.SchemaVersion != rateSweepSchemaVersion {
		t.Errorf("schema_version = %v", head.SchemaVersion)
	}
	if got := head.Provenance.BenchConfig["top_poll_interval_ms"]; got != float64(100) {
		t.Errorf("top_poll_interval_ms = %v", got)
	}
	// The loader accepts what the sweep wrote, once it is a loss run's.
	if err := probeSchemaVersion(out, data, rateSweepSchemaVersion); err != nil {
		t.Error(err)
	}
}

// overhead-report with --loss-run end to end.
func TestOverheadReportCmdLossRun(t *testing.T) {
	ohrPreregisterLossTolerance(t, ohrLossTol)
	dir := t.TempDir()
	book := newOhrBook(t)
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

	lossRep := ohrLossReport()
	lossPath := filepath.Join(dir, "sweep.json")
	cfg := ohrLossCfg(&lossRunInput{Path: lossPath, Rep: lossRep})
	run := book.begin(cfg.ledgerStart())
	ohrPatchRef(&lossRep.LedgerRef, run)
	if err := writeJSONAtomic(lossPath, lossRep); err != nil {
		t.Fatal(err)
	}
	if err := run.finish(endComplete, lossPath, ledgerCounts{Points: intPtr(2), Runs: intPtr(6)}, nil); err != nil {
		t.Fatal(err)
	}

	cost := ohrCostDefault(t)
	costRun := book.begin(ohrCostCfg(cost).ledgerStart())
	ohrPatchRef(&cost.Rep.LedgerRef, costRun)
	costPath := filepath.Join(dir, "cost.json")
	if err := writeJSONAtomic(costPath, cost.Rep); err != nil {
		t.Fatal(err)
	}
	if err := costRun.finish(endComplete, costPath, ledgerCounts{Points: intPtr(1), Runs: intPtr(3)}, nil); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(dir, "verdict.json")
	if err := runOverheadReportCmd([]string{"--onoff", on, "--aa", aa, "--loss-run", lossPath, "--bpf-cost-calibration", costPath, "--ledger", book.path, "--out", out}); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Publishable bool `json:"publishable"`
		Loss        struct {
			Publishable bool `json:"publishable"`
			Input       struct {
				Role string `json:"role"`
			} `json:"input"`
		} `json:"loss_at_fixed_load"`
		Inputs []struct {
			Role string `json:"role"`
		} `json:"inputs"`
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if !got.Publishable || !got.Loss.Publishable || got.Loss.Input.Role != roleLossRun || got.Inputs[len(got.Inputs)-1].Role != roleBPFCost || got.Inputs[len(got.Inputs)-2].Role != roleLossRun {
		t.Errorf("verdict %s", data)
	}
	// A loss run that is not a rate-sweep report, or an old one, is refused by the command.
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"mode":"overhead","complete":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runOverheadReportCmd([]string{"--onoff", on, "--aa", aa, "--loss-run", bad, "--ledger", book.path, "--out", filepath.Join(dir, "v2.json")}); err == nil || !strings.Contains(err.Error(), "not a rate-sweep report") {
		t.Errorf("error %v", err)
	}
	if err := runOverheadReportCmd([]string{"--onoff", on, "--aa", aa, "--loss-run", filepath.Join(dir, "absent.json"), "--out", filepath.Join(dir, "v3.json")}); err == nil {
		t.Error("a --loss-run that does not exist must error")
	}
	if fileExists(filepath.Join(dir, "v2.json")) || fileExists(filepath.Join(dir, "v3.json")) {
		t.Error("a failed run must not write output")
	}
}
