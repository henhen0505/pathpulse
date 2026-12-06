package main

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Fixtures here write the ledger with the real writer (beginLedgerRun and
// ledgerRun.finish) and build each start line from the same code the commands
// use, so the report's reading of the format cannot drift from the writer.

const ohrOtherBoot = "11111111-2222-3333-4444-555555555555"

type ohrBook struct {
	t    *testing.T
	path string
}

func newOhrBook(t *testing.T) *ohrBook {
	t.Helper()
	return &ohrBook{t: t, path: filepath.Join(t.TempDir(), "ledger.jsonl")}
}

func (b *ohrBook) begin(s ledgerStart) *ledgerRun {
	b.t.Helper()
	run, err := beginLedgerRun(b.path, s)
	if err != nil {
		b.t.Fatal(err)
	}
	return run
}

func ohrPatchRef(dst *LedgerRef, run *ledgerRun) {
	ref := run.ref()
	ref.LedgerPath = defaultLedgerPath
	*dst = ref
}

// ohrStartFor is the start line the overhead command writes for a report.
func ohrStartFor(rep overheadReport) ledgerStart {
	cfg := overheadConfig{Mode: rep.OverheadMode, Seed: rep.Seed, SeedSource: rep.SeedSource, Blocks: rep.Requested, Provenance: rep.Provenance}
	cfg.Load, _ = parseLoadSpec(rep.Load)
	return cfg.ledgerStart()
}

func ohrCalStartFor(rep calibrateReport) ledgerStart {
	cfg := overheadConfig{Mode: overheadCalibrate, Workers: rep.WorkerList, Seed: 1, SeedSource: seedDerived, Blocks: rep.BlocksRequested, Provenance: rep.Provenance}
	return cfg.ledgerStart()
}

// ohrRoleStart is a start line for an unrelated run of the given mode and load
// on the fixtures' host.
func ohrRoleStart(mode, load string) ledgerStart {
	cfg := overheadConfig{Mode: mode, Seed: 1, SeedSource: seedDerived, Blocks: 10, Provenance: ohrReport(overheadOnOff, "fixed:1000", nil, nil).Provenance}
	if mode == overheadCalibrate {
		cfg.Workers = []int{1, 2}
	} else {
		cfg.Load, _ = parseLoadSpec(load)
	}
	return cfg.ledgerStart()
}

// tryRecord ledgers an input as a complete run and patches its recorded
// ledger reference.
func (b *ohrBook) tryRecord(in *overheadInput) error {
	run, err := beginLedgerRun(b.path, ohrStartFor(in.Rep))
	if err != nil {
		return err
	}
	ohrPatchRef(&in.Rep.LedgerRef, run)
	return run.finish(endComplete, in.Path, ledgerCounts{Blocks: intPtr(len(in.Rep.Blocks))}, nil)
}

func (b *ohrBook) record(in *overheadInput) {
	b.t.Helper()
	if err := b.tryRecord(in); err != nil {
		b.t.Fatal(err)
	}
}

func (b *ohrBook) tryRecordCal(c *calibrationInput) error {
	run, err := beginLedgerRun(b.path, ohrCalStartFor(c.Rep))
	if err != nil {
		return err
	}
	ohrPatchRef(&c.Rep.LedgerRef, run)
	passes := len(c.Rep.Runs) / max(len(c.Rep.WorkerList), 1)
	return run.finish(endComplete, c.Path, ledgerCounts{Blocks: intPtr(passes), Passes: intPtr(passes), Runs: intPtr(len(c.Rep.Runs))}, nil)
}

func (b *ohrBook) recordCal(c *calibrationInput) {
	b.t.Helper()
	if err := b.tryRecordCal(c); err != nil {
		b.t.Fatal(err)
	}
}

// ended writes a run with no report that ended with status after blocks blocks.
func (b *ohrBook) ended(s ledgerStart, status string, blocks int) *ledgerRun {
	b.t.Helper()
	run := b.begin(s)
	if err := run.finish(status, "", ledgerCounts{Blocks: intPtr(blocks)}, errors.New("stopped")); err != nil {
		b.t.Fatal(err)
	}
	return run
}

// crashed writes a start line and no end line.
func (b *ohrBook) crashed(s ledgerStart) *ledgerRun {
	b.t.Helper()
	run := b.begin(s)
	_ = run.l.f.Close()
	return run
}

func (b *ohrBook) load() *ledgerInput {
	b.t.Helper()
	l, err := loadLedgerInput(b.path)
	if err != nil {
		b.t.Fatal(err)
	}
	return &l
}

// ohrBuild builds a verdict over inputs that were each run once, in the
// protocol order (calibration, closed, fixed), on one ledger. An input set the
// ledger cannot hold (two machines) is passed on without one.
func ohrBuild(t *testing.T, fo, fa overheadInput, co, ca *overheadInput, cal *calibrationInput, budget float64, allowDirty bool) (overheadVerdict, error) {
	t.Helper()
	return ohrBuildLoss(t, fo, fa, co, ca, cal, ohrLossDefault(t), budget, allowDirty)
}

// ohrBuildLoss is ohrBuild with the given loss run (nil for none), recorded
// last. The pre-registered loss tolerance stands in as ohrLossTol.
func ohrBuildLoss(t *testing.T, fo, fa overheadInput, co, ca *overheadInput, cal *calibrationInput, loss *lossRunInput, budget float64, allowDirty bool) (overheadVerdict, error) {
	t.Helper()
	return ohrBuildLossCost(t, fo, fa, co, ca, cal, loss, ohrCostDefault(t), budget, allowDirty)
}

// ohrBuildLossCost is ohrBuildLoss with the given cost calibration (nil for
// none). Tests that change a host record on every input change it on the cost
// calibration too.
func ohrBuildLossCost(t *testing.T, fo, fa overheadInput, co, ca *overheadInput, cal *calibrationInput, loss *lossRunInput, cost *bpfCostInput, budget float64, allowDirty bool) (overheadVerdict, error) {
	t.Helper()
	ohrPreregisterLossTolerance(t, ohrLossTol)
	b := newOhrBook(t)
	ok := true
	if cal != nil {
		ok = b.tryRecordCal(cal) == nil
	}
	for _, in := range []*overheadInput{co, ca, &fo, &fa} {
		if in != nil && ok {
			ok = b.tryRecord(in) == nil
		}
	}
	if loss != nil && ok {
		ok = b.tryRecordLoss(loss) == nil
	}
	if cost != nil && ok {
		ok = b.tryRecordCost(cost) == nil
	}
	var led *ledgerInput
	if ok {
		led = b.load()
	}
	return buildOverheadVerdict(fo, fa, co, ca, cal, loss, cost, led, budget, allowDirty)
}

// ohrScenario is a fixed pair, optionally with a closed pair and calibration,
// none of them ledgered yet.
type ohrScenario struct {
	t      *testing.T
	book   *ohrBook
	fo, fa overheadInput
	co, ca *overheadInput
	cal    *calibrationInput
	loss   *lossRunInput
	cost   *bpfCostInput
}

func newOhrScenario(t *testing.T, closed bool) *ohrScenario {
	t.Helper()
	ohrPreregisterLossTolerance(t, ohrLossTol)
	s := &ohrScenario{t: t, book: newOhrBook(t), loss: ohrLossDefault(t), cost: ohrCostDefault(t)}
	s.fo, s.fa = ohrFixedPair(t, nil, nil)
	if closed {
		on := ohrWrite(t, ohrReport(overheadOnOff, "closed:64", ohrOnDeltas, make([]float64, 10)), nil)
		aa := ohrWrite(t, ohrReport(overheadAA, "closed:64", ohrAADeltas, make([]float64, 10)), nil)
		s.co, s.ca, s.cal = &on, &aa, ohrCal(t, 64)
	}
	return s
}

// recordAll ledgers every input once, in the protocol order.
func (s *ohrScenario) recordAll() {
	s.t.Helper()
	if s.cal != nil {
		s.book.recordCal(s.cal)
	}
	for _, in := range []*overheadInput{s.co, s.ca, &s.fo, &s.fa} {
		if in != nil {
			s.book.record(in)
		}
	}
	if s.loss != nil {
		s.book.recordLoss(s.loss)
	}
	if s.cost != nil {
		s.book.recordCost(s.cost)
	}
}

func (s *ohrScenario) verdict() (overheadVerdict, error) {
	s.t.Helper()
	return buildOverheadVerdict(s.fo, s.fa, s.co, s.ca, s.cal, s.loss, s.cost, s.book.load(), 3, false)
}

// reasons runs the scenario and returns the verdict's unpublishable reasons.
func (s *ohrScenario) reasons() []string {
	s.t.Helper()
	v, err := s.verdict()
	if err != nil {
		s.t.Fatal(err)
	}
	return v.Unpublishable
}

func ohrRefuses(t *testing.T, s *ohrScenario, want string) {
	t.Helper()
	if _, err := s.verdict(); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("error = %v, want a refusal containing %q", err, want)
	}
}

func ohrWantReason(t *testing.T, rs []string, code string) {
	t.Helper()
	if !hasReason(rs, code+":") {
		t.Errorf("reasons %v lack %s", rs, code)
	}
}

func ohrNoReasonWith(t *testing.T, rs []string, sub string) {
	t.Helper()
	if hasReason(rs, sub) {
		t.Errorf("reasons %v contain %q", rs, sub)
	}
}

func TestLedgerMissingIsUnpublishable(t *testing.T) {
	fo, fa := ohrFixedPair(t, nil, nil)
	v, err := buildOverheadVerdict(fo, fa, nil, nil, nil, nil, nil, nil, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	if v.Publishable || !hasReason(v.Unpublishable, codeLedgerMissing+":") || v.Ledger != nil {
		t.Errorf("publishable %v reasons %v ledger %+v", v.Publishable, v.Unpublishable, v.Ledger)
	}
}

func TestLedgerHashedAndPublishable(t *testing.T) {
	s := newOhrScenario(t, false)
	s.recordAll()
	v, err := s.verdict()
	if err != nil {
		t.Fatal(err)
	}
	sum, n := fileSHA(t, s.book.path)
	if !v.Publishable || v.Ledger == nil || v.Ledger.Role != roleLedger || v.Ledger.SHA256 != sum || v.Ledger.Bytes != n || v.Ledger.Path != s.book.path {
		t.Errorf("publishable %v (%v), ledger record %+v, want sha %s bytes %d", v.Publishable, v.Unpublishable, v.Ledger, sum, n)
	}
	if !strings.Contains(v.summary(), "Ledger: "+s.book.path+" sha256 "+sum) {
		t.Error("the summary does not show the ledger hash")
	}
}

func TestLedgerParseRefusals(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	hdr := `{"type":"ledger","ledger_id":"` + id + `","machine_id":"` + ohrMachineID + `","created_at":"2026-01-01T00:00:00Z"}` + "\n"
	start := func(run, ts string) string {
		return `{"type":"start","run_id":"` + run + `","ledger_id":"` + id + `","subcommand":"overhead","mode":"aa","time":"` + ts + `"}` + "\n"
	}
	end := func(run, ts string) string {
		return `{"type":"end","run_id":"` + run + `","ledger_id":"` + id + `","status":"complete","time":"` + ts + `"}` + "\n"
	}
	for _, c := range []struct{ name, text, want string }{
		{"empty", "", "empty"},
		{"not json", "not json\n", "not a valid header"},
		{"wrong type", strings.Replace(hdr, `"ledger"`, `"start"`, 1), "want \"ledger\""},
		{"short ledger id", strings.Replace(hdr, id, "abc", 1), "32 hex"},
		{"no created_at", strings.Replace(hdr, "2026-01-01T00:00:00Z", "yesterday", 1), "created_at"},
		{"first line is a start", start("r1", "2026-01-01T00:00:01Z"), `has type "start"`},
		{"corrupt line", hdr + "{oops\n", "line 1"},
		{"unknown type", hdr + `{"type":"mystery"}` + "\n", "type \"mystery\""},
		{"other ledger id", hdr + strings.Replace(start("r1", "2026-01-01T00:00:01Z"), id, strings.Repeat("a", 32), 1), "ledger_id"},
		{"bad time", hdr + start("r1", "soon"), "time"},
		{"no run id", hdr + start("", "2026-01-01T00:00:01Z"), "run_id"},
		{"second start", hdr + start("r1", "2026-01-01T00:00:01Z") + start("r1", "2026-01-01T00:00:02Z"), "second start"},
		{"end without start", hdr + end("r1", "2026-01-01T00:00:02Z"), "no earlier start"},
		{"second end", hdr + start("r1", "2026-01-01T00:00:01Z") + end("r1", "2026-01-01T00:00:02Z") + end("r1", "2026-01-01T00:00:03Z"), "second end"},
	} {
		_, err := parseLedger([]byte(c.text))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error = %v, want %q", c.name, err, c.want)
		}
	}
	if l, err := parseLedger([]byte(hdr + start("r1", "2026-01-01T00:00:01Z") + end("r1", "2026-01-01T00:00:02Z"))); err != nil || len(l.Runs) != 1 || l.Runs[0].End == nil {
		t.Errorf("a valid ledger: %v %+v", err, l)
	}
	path := filepath.Join(t.TempDir(), "bad.jsonl")
	if err := os.WriteFile(path, []byte("garbage\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadLedgerInput(path); err == nil || !strings.Contains(err.Error(), "refusing to use it") {
		t.Errorf("loadLedgerInput on a corrupt header: %v", err)
	}
	if _, err := loadLedgerInput(filepath.Join(t.TempDir(), "absent.jsonl")); err == nil {
		t.Error("a ledger path that does not exist loaded")
	}
}

func TestLedgerIDMustMatchEveryInput(t *testing.T) {
	s := newOhrScenario(t, false)
	s.recordAll()
	s.fa.Rep.LedgerID = strings.Repeat("a", 32)
	ohrRefuses(t, s, "recorded ledger_id")
	s.fa.Rep.LedgerID = ""
	ohrRefuses(t, s, "recorded ledger_id")
}

func TestLedgerPathMustBeDefault(t *testing.T) {
	s := newOhrScenario(t, false)
	s.recordAll()
	s.fo.Rep.LedgerPath = "/tmp/elsewhere/ledger.jsonl"
	rs := s.reasons()
	ohrWantReason(t, rs, codeLedgerPathNotDefault)
	if !hasReason(rs, "/tmp/elsewhere/ledger.jsonl") {
		t.Errorf("the reason does not name the path: %v", rs)
	}
	// The ledger file given to overhead-report may sit anywhere.
	s2 := newOhrScenario(t, false)
	s2.recordAll()
	if s2.book.path == defaultLedgerPath {
		t.Fatal("the fixture ledger is at the default path")
	}
	if rs := s2.reasons(); len(rs) != 0 {
		t.Errorf("a ledger copy at another path: %v", rs)
	}
}

func TestLedgerInputMatching(t *testing.T) {
	const notFound = "input not found in the ledger as a complete run"
	t.Run("unknown run id", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.recordAll()
		s.fo.Rep.RunID = strings.Repeat("c", 32)
		ohrRefuses(t, s, notFound)
	})
	t.Run("no run id", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.recordAll()
		s.fo.Rep.RunID = ""
		ohrRefuses(t, s, notFound)
	})
	t.Run("wrong hash", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.recordAll()
		s.fo.Raw = append(slices.Clone(s.fo.Raw), ' ')
		ohrRefuses(t, s, "hash to")
	})
	t.Run("matches on hash and run id, not path", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.recordAll()
		s.fo.Path = filepath.Join(t.TempDir(), "renamed.json")
		if rs := s.reasons(); len(rs) != 0 {
			t.Errorf("a renamed input: %v", rs)
		}
	})
	t.Run("partial", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.book.record(&s.fa)
		run := s.book.begin(ohrStartFor(s.fo.Rep))
		ohrPatchRef(&s.fo.Rep.LedgerRef, run)
		if err := run.finish(endPartial, s.fo.Path, ledgerCounts{Blocks: intPtr(10)}, errors.New("stopped")); err != nil {
			t.Fatal(err)
		}
		ohrRefuses(t, s, `ended "partial"`)
	})
	t.Run("start without end", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.book.record(&s.fa)
		run := s.book.crashed(ohrStartFor(s.fo.Rep))
		ohrPatchRef(&s.fo.Rep.LedgerRef, run)
		ohrRefuses(t, s, "no end line")
	})
	t.Run("one run for two inputs", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.recordAll()
		s.fa.Rep.RunID, s.fa.Raw = s.fo.Rep.RunID, s.fo.Raw
		ohrRefuses(t, s, "is also the run of")
	})
	t.Run("report and start line disagree", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.recordAll()
		s.fo.Rep.Load = "fixed:2000"
		ohrRefuses(t, s, `started with load "fixed:1000"`)
	})
}

func TestRoleSpentByEarlierCrashedRunOnAnotherBoot(t *testing.T) {
	s := newOhrScenario(t, false)
	crashed := ohrStartFor(s.fo.Rep)
	crashed.BootID = ohrOtherBoot
	prior := s.book.ended(crashed, endPartial, 1)
	s.recordAll()
	rs := s.reasons()
	ohrWantReason(t, rs, codeRoleSpent)
	if !hasReason(rs, prior.runID) {
		t.Errorf("the reason does not name run %s: %v", prior.runID, rs)
	}
	ohrNoReasonWith(t, rs, codeRunWithoutEnd)
}

func TestRoleNotSpentByRunWithNoBlocks(t *testing.T) {
	s := newOhrScenario(t, false)
	s.book.ended(ohrStartFor(s.fo.Rep), endError, 0)
	s.recordAll()
	if rs := s.reasons(); len(rs) != 0 {
		t.Errorf("a prior run that finished no block spent the role: %v", rs)
	}
}

func TestRoleSpentByLaterRerun(t *testing.T) {
	s := newOhrScenario(t, false)
	s.recordAll()
	later := s.book.ended(ohrStartFor(s.fa.Rep), endPartial, 1)
	rs := s.reasons()
	ohrWantReason(t, rs, codeRoleSpent)
	if !hasReason(rs, later.runID) {
		t.Errorf("the reason does not name run %s: %v", later.runID, rs)
	}
}

func TestOtherRolesDoNotSpendTheRole(t *testing.T) {
	s := newOhrScenario(t, false)
	s.book.ended(ohrRoleStart(overheadOnOff, "fixed:200"), endComplete, 10)
	s.book.ended(ohrRoleStart(overheadAA, "fixed:300"), endComplete, 10)
	s.recordAll()
	if rs := s.reasons(); len(rs) != 0 {
		t.Errorf("runs of other roles: %v", rs)
	}
}

func TestCalibrateRerunIsAllowed(t *testing.T) {
	s := newOhrScenario(t, true)
	// An earlier complete calibrate run, and one after the closed runs.
	s.book.ended(ohrCalStartFor(s.cal.Rep), endComplete, 3)
	s.recordAll()
	s.book.ended(ohrCalStartFor(s.cal.Rep), endComplete, 3)
	if rs := s.reasons(); len(rs) != 0 {
		t.Errorf("calibrate reruns: %v", rs)
	}
}

func TestRunWithoutEnd(t *testing.T) {
	t.Run("claim role", func(t *testing.T) {
		s := newOhrScenario(t, false)
		killed := s.book.crashed(ohrStartFor(s.fo.Rep))
		s.recordAll()
		rs := s.reasons()
		ohrWantReason(t, rs, codeRunWithoutEnd)
		if !hasReason(rs, killed.runID) {
			t.Errorf("the reason does not name run %s: %v", killed.runID, rs)
		}
		ohrNoReasonWith(t, rs, codeRoleSpent)
	})
	t.Run("killed calibrate is not a hidden run", func(t *testing.T) {
		// A calibrate run cannot select on the agent's effect, so a killed one hides
		// nothing: not run_without_end, and no dead end for the instance. A run on
		// an earlier boot is not open past the reboot.
		s := newOhrScenario(t, true)
		start := ohrCalStartFor(s.cal.Rep)
		start.Load = "closed:1,2,3"
		start.BootID = ohrOtherBoot
		s.book.crashed(start)
		s.recordAll()
		if rs := s.reasons(); len(rs) != 0 {
			t.Errorf("a killed calibrate of another worker list: %v", rs)
		}
	})
	t.Run("killed calibrate still counts for overlap", func(t *testing.T) {
		s := newOhrScenario(t, true)
		start := ohrCalStartFor(s.cal.Rep)
		start.Load = "closed:1,2,3"
		killed := s.book.crashed(start)
		s.recordAll()
		rs := s.reasons()
		ohrWantReason(t, rs, codeOverlappingRuns)
		ohrNoReasonWith(t, rs, codeRunWithoutEnd)
		if !hasReason(rs, killed.runID) {
			t.Errorf("the overlap does not name the killed calibrate %s: %v", killed.runID, rs)
		}
	})
	t.Run("unrelated role", func(t *testing.T) {
		s := newOhrScenario(t, false)
		killed := ohrRoleStart(overheadOnOff, "fixed:200")
		killed.BootID = ohrOtherBoot
		s.book.crashed(killed)
		s.recordAll()
		if rs := s.reasons(); len(rs) != 0 {
			t.Errorf("a killed run of another role, on an earlier boot: %v", rs)
		}
	})
}

func TestOverlappingRuns(t *testing.T) {
	t.Run("interleaved", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.recordAll()
		a := s.book.begin(ohrRoleStart(overheadAA, "fixed:200"))
		b := s.book.begin(ohrRoleStart(overheadAA, "fixed:300"))
		for _, r := range []*ledgerRun{a, b} {
			if err := r.finish(endError, "", ledgerCounts{Blocks: intPtr(0)}, errors.New("stopped")); err != nil {
				t.Fatal(err)
			}
		}
		rs := s.reasons()
		ohrWantReason(t, rs, codeOverlappingRuns)
		if !hasReason(rs, a.runID) || !hasReason(rs, b.runID) {
			t.Errorf("the reason does not name both runs: %v", rs)
		}
	})
	t.Run("open-ended start", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.recordAll()
		// B starts, A starts and is never ended, B ends: A starts inside B.
		b := s.book.begin(ohrRoleStart(overheadAA, "fixed:300"))
		open := s.book.crashed(ohrRoleStart(overheadAA, "fixed:200"))
		if err := b.finish(endError, "", ledgerCounts{Blocks: intPtr(0)}, errors.New("stopped")); err != nil {
			t.Fatal(err)
		}
		rs := s.reasons()
		ohrWantReason(t, rs, codeOverlappingRuns)
		if !hasReason(rs, open.runID) {
			t.Errorf("the reason does not name the open run %s: %v", open.runID, rs)
		}
	})
	t.Run("back to back runs do not overlap", func(t *testing.T) {
		s := newOhrScenario(t, true)
		s.recordAll()
		ohrNoReasonWith(t, s.reasons(), codeOverlappingRuns)
	})
	t.Run("an unended run is open until a later boot", func(t *testing.T) {
		// X is killed and never ended, then the claim run C starts and ends while X
		// could still be running: the later lines are on X's boot, so it counts as
		// overlapping C, by line position and by the clock.
		s := newOhrScenario(t, false)
		killed := s.book.crashed(ohrRoleStart(overheadAA, "fixed:200"))
		s.recordAll()
		rs := s.reasons()
		ohrWantReason(t, rs, codeOverlappingRuns)
		if !hasReason(rs, killed.runID) || !hasReason(rs, "no end line") {
			t.Errorf("the reason does not name the unended run %s: %v", killed.runID, rs)
		}
	})
	t.Run("an unended run is not open past a line of another boot", func(t *testing.T) {
		// A reboot proves X died. The first later line is on another boot, so X is
		// open for zero lines and the runs after it do not overlap it.
		s := newOhrScenario(t, false)
		killed := ohrRoleStart(overheadAA, "fixed:200")
		killed.BootID = ohrOtherBoot
		s.book.crashed(killed)
		s.recordAll()
		ohrNoReasonWith(t, s.reasons(), codeOverlappingRuns)
	})
	t.Run("a later start inside an earlier run's lines overlaps whatever the clock says", func(t *testing.T) {
		// Line position needs no clock: a start line between another run's start
		// and end lines is a concurrent run even if the timestamps do not show it.
		s := newOhrScenario(t, false)
		s.recordAll()
		b := s.book.begin(ohrRoleStart(overheadAA, "fixed:300"))
		a := s.book.begin(ohrRoleStart(overheadAA, "fixed:200"))
		for _, r := range []*ledgerRun{a, b} {
			if err := r.finish(endError, "", ledgerCounts{Blocks: intPtr(0)}, errors.New("stopped")); err != nil {
				t.Fatal(err)
			}
		}
		raw, err := os.ReadFile(s.book.path)
		if err != nil {
			t.Fatal(err)
		}
		// Give every line the same instant: intervals then only touch.
		lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
		for i, line := range lines {
			lines[i] = ohrTimeRE.ReplaceAllString(line, `"time":"2026-01-02T00:00:00Z"`)
		}
		led, err := parseLedger([]byte(strings.Join(lines, "\n") + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		f := checkLedger(led, []ledgerSubject{ledgerSubjectFor(roleFixedOnOff, s.fo), ledgerSubjectFor(roleFixedAA, s.fa)})
		ohrWantReason(t, f.Unpublishable, codeOverlappingRuns)
		if !hasReason(f.Unpublishable, a.runID) || !hasReason(f.Unpublishable, b.runID) {
			t.Errorf("the reason does not name both runs: %v", f.Unpublishable)
		}
	})
}

var ohrTimeRE = regexp.MustCompile(`"time":"[^"]*"`)

func TestCalibrationOrder(t *testing.T) {
	t.Run("closed input started before the calibration ended", func(t *testing.T) {
		s := newOhrScenario(t, true)
		s.book.record(s.co)
		s.book.record(s.ca)
		s.book.recordCal(s.cal)
		s.book.record(&s.fo)
		s.book.record(&s.fa)
		s.book.recordLoss(s.loss)
		s.book.recordCost(s.cost)
		rs := s.reasons()
		ohrWantReason(t, rs, codeCalibrationOrder)
		if !hasReason(rs, "a closed on-off input") {
			t.Errorf("the reason does not mark the input: %v", rs)
		}
	})
	t.Run("a closed on-off run of another role before the calibration", func(t *testing.T) {
		s := newOhrScenario(t, true)
		s.book.ended(ohrRoleStart(overheadOnOff, "closed:32"), endError, 0)
		s.recordAll()
		rs := s.reasons()
		ohrWantReason(t, rs, codeCalibrationOrder)
		ohrNoReasonWith(t, rs, codeRoleSpent)
	})
	t.Run("a later complete calibrate before the closed runs", func(t *testing.T) {
		s := newOhrScenario(t, true)
		s.book.recordCal(s.cal)
		later := s.book.ended(ohrCalStartFor(s.cal.Rep), endComplete, 3)
		for _, in := range []*overheadInput{s.co, s.ca, &s.fo, &s.fa} {
			s.book.record(in)
		}
		s.book.recordLoss(s.loss)
		s.book.recordCost(s.cost)
		rs := s.reasons()
		ohrWantReason(t, rs, codeCalibrationOrder)
		if !hasReason(rs, later.runID) {
			t.Errorf("the reason does not name the later calibrate %s: %v", later.runID, rs)
		}
	})
	t.Run("an incomplete calibrate in between is not a calibration", func(t *testing.T) {
		s := newOhrScenario(t, true)
		s.book.recordCal(s.cal)
		s.book.ended(ohrCalStartFor(s.cal.Rep), endPartial, 1)
		for _, in := range []*overheadInput{s.co, s.ca, &s.fo, &s.fa} {
			s.book.record(in)
		}
		s.book.recordLoss(s.loss)
		s.book.recordCost(s.cost)
		ohrNoReasonWith(t, s.reasons(), codeCalibrationOrder)
	})
	t.Run("in order", func(t *testing.T) {
		s := newOhrScenario(t, true)
		s.recordAll()
		if rs := s.reasons(); len(rs) != 0 {
			t.Errorf("protocol order: %v", rs)
		}
	})
}

func TestCalibrationNumIPsMustMatchClosedReports(t *testing.T) {
	s := newOhrScenario(t, true)
	s.cal.Rep.NumIPs = 2
	s.recordAll()
	ohrRefuses(t, s, "different port space")
	// Equal counts pass.
	s2 := newOhrScenario(t, true)
	s2.recordAll()
	if _, err := s2.verdict(); err != nil {
		t.Errorf("equal num_ips: %v", err)
	}
}

// ohrReplaceNth replaces the n-th (1-based) occurrence of old in s.
func ohrReplaceNth(s, old, repl string, n int) string {
	idx := 0
	for i := 0; i < n; i++ {
		j := strings.Index(s[idx:], old)
		if j < 0 {
			return s
		}
		idx += j
		if i < n-1 {
			idx += len(old)
		}
	}
	return s[:idx] + repl + s[idx+len(old):]
}

func TestLedgerMachineIDs(t *testing.T) {
	other := strings.Repeat("a", 32)
	// The machine id occurs once in the header, then in each run's start and end
	// lines: occurrence 1 is the header, 2 the first start, 3 its end.
	for _, c := range []struct {
		name string
		n    int
		id   string
	}{
		{"unavailable in the header", 1, "unavailable: no /etc/machine-id"},
		{"unavailable in a start line", 2, "unavailable: no /etc/machine-id"},
		{"unavailable in an end line", 3, "unavailable: no /etc/machine-id"},
		{"uninitialized placeholder", 3, "uninitialized"},
		{"another machine in the header", 1, other},
		{"another machine in a start line", 4, other},
		{"empty in an end line", 5, ""},
	} {
		s := newOhrScenario(t, false)
		s.recordAll()
		raw, err := os.ReadFile(s.book.path)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(string(raw), ohrMachineID); got != 1+4*2 {
			t.Fatalf("machine id occurs %d times, want 9", got)
		}
		led, err := parseLedger([]byte(ohrReplaceNth(string(raw), ohrMachineID, c.id, c.n)))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		v, err := buildOverheadVerdict(s.fo, s.fa, nil, nil, nil, s.loss, s.cost, &led, 3, false)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if v.Publishable || !hasReason(v.Unpublishable, codeLedgerMachineIDInvalid+":") {
			t.Errorf("%s: publishable %v reasons %v", c.name, v.Publishable, v.Unpublishable)
		}
	}
}

func TestLedgerWithoutTheInputsRunsRefuses(t *testing.T) {
	s := newOhrScenario(t, false)
	other := newOhrBook(t)
	other.ended(ohrRoleStart(overheadAA, "fixed:200"), endError, 0)
	s.recordAll()
	if _, err := buildOverheadVerdict(s.fo, s.fa, nil, nil, nil, s.loss, s.cost, other.load(), 3, false); err == nil {
		t.Error("another machine's ledger was accepted")
	}
}

// TestLossRunRole covers the role logic the loss-run input (a rate-sweep with a
// loss tolerance) will use.
func TestLossRunRole(t *testing.T) {
	sweep := func(tol *int64) ledgerStart {
		return ledgerStart{Subcommand: "rate-sweep", Mode: "rate-sweep", Rates: []int{1000}, BootID: ohrBootID, MachineID: ohrMachineID, LossTolerance: tol}
	}
	if k := ledgerRoleKey(&ledgerStart{Subcommand: "rate-sweep", Mode: "rate-sweep", LossTolerance: ptr(int64(5)), Rates: []int{2000}}); k != roleLossRun {
		t.Errorf("a rate-sweep with a loss tolerance has role %q", k)
	}
	if k := ledgerRoleKey(&ledgerStart{Subcommand: "rate-sweep", Mode: "rate-sweep"}); k == roleLossRun {
		t.Errorf("a rate-sweep without a tolerance is the loss run")
	}
	claim := func(t *testing.T, b *ohrBook) ledgerSubject {
		t.Helper()
		path := filepath.Join(t.TempDir(), "sweep.json")
		if err := os.WriteFile(path, []byte(`{"mode":"rate-sweep"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		run := b.begin(sweep(ptr(int64(5))))
		if err := run.finish(endComplete, path, ledgerCounts{Points: intPtr(1), Runs: intPtr(3)}, nil); err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(path)
		ref := run.ref()
		ref.LedgerPath = defaultLedgerPath
		return ledgerSubject{Role: roleLossRun, Path: path, Raw: raw, Ref: ref, MachineID: ohrMachineID}
	}
	counts := func(runs int) ledgerCounts { return ledgerCounts{Points: intPtr(0), Runs: intPtr(runs)} }

	t.Run("a peeked repeat spends the role", func(t *testing.T) {
		b := newOhrBook(t)
		prior := b.begin(sweep(ptr(int64(5))))
		if err := prior.finish(endPartial, "", counts(1), errors.New("interrupted")); err != nil {
			t.Fatal(err)
		}
		subj := claim(t, b)
		f := checkLedger(*b.load(), []ledgerSubject{subj})
		if len(f.Refusals) != 0 || !hasReason(f.Unpublishable, codeRoleSpent+":") || !hasReason(f.Unpublishable, prior.runID) {
			t.Errorf("%+v", f)
		}
	})
	t.Run("no repeat finished does not", func(t *testing.T) {
		b := newOhrBook(t)
		prior := b.begin(sweep(ptr(int64(5))))
		if err := prior.finish(endError, "", counts(0), errors.New("could not start")); err != nil {
			t.Fatal(err)
		}
		subj := claim(t, b)
		if f := checkLedger(*b.load(), []ledgerSubject{subj}); len(f.Refusals)+len(f.Unpublishable) != 0 {
			t.Errorf("%+v", f)
		}
	})
	t.Run("a killed loss run is a hidden run", func(t *testing.T) {
		b := newOhrBook(t)
		killed := b.begin(sweep(ptr(int64(5))))
		_ = killed.l.f.Close()
		subj := claim(t, b)
		f := checkLedger(*b.load(), []ledgerSubject{subj})
		if !hasReason(f.Unpublishable, codeRunWithoutEnd+":") || !hasReason(f.Unpublishable, killed.runID) {
			t.Errorf("%+v", f)
		}
	})
	t.Run("a sweep without a tolerance is another role", func(t *testing.T) {
		b := newOhrBook(t)
		plain := b.begin(sweep(nil))
		if err := plain.finish(endComplete, "", ledgerCounts{Points: intPtr(2), Runs: intPtr(6)}, nil); err != nil {
			t.Fatal(err)
		}
		subj := claim(t, b)
		if f := checkLedger(*b.load(), []ledgerSubject{subj}); len(f.Refusals)+len(f.Unpublishable) != 0 {
			t.Errorf("%+v", f)
		}
	})
}
