package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// incFix is a replaced instance whose evidence is its ledger: runs are written
// to a real ledger through the same code the commands use, with their report
// files stored next to the instance log.
type incFix struct {
	t    *testing.T
	f    *sumFixture
	book *ohrBook
	host verdictHost
	ev   []evidenceRef
	n    int
	// afterRef edits a partial overhead report's header once its ledger
	// reference is set.
	afterRef func(*reportHeader)
}

func newIncFix(t *testing.T, closed bool) *incFix {
	t.Helper()
	f := newSumFixture(t, closed)
	return &incFix{t: t, f: f, book: newOhrBook(t), host: f.ins[0].V.Host}
}

func (x *incFix) onSetup(h *hostInfo) {
	h.KernelRelease, h.PreemptMode = x.host.KernelRelease, x.host.PreemptMode
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// writeReport stores raw as report evidence and returns its path on disk, for
// the ledger to hash.
func (x *incFix) writeReport(raw []byte) string {
	x.n++
	name := fmt.Sprintf("report-%d.json", x.n)
	x.ev = append(x.ev, x.f.writeEvidence(evidenceReport, name, raw))
	return filepath.Join(filepath.Dir(x.f.logPath), name)
}

func (x *incFix) completeOverhead(mode, load string, mut func(*overheadReport)) {
	x.t.Helper()
	rep := ohrReport(mode, load, ohrOnDeltas[:4], nil)
	x.onSetup(&rep.Provenance.Host)
	if mut != nil {
		mut(&rep)
	}
	run := x.book.begin(ohrStartFor(rep))
	ohrPatchRef(&rep.LedgerRef, run)
	ohrFillParity(&rep)
	path := x.writeReport(mustJSON(x.t, rep))
	if err := run.finish(endComplete, path, ledgerCounts{Blocks: intPtr(len(rep.Blocks))}, nil); err != nil {
		x.t.Fatal(err)
	}
}

func (x *incFix) completeLoss(mut func(*rateSweepReport)) {
	x.t.Helper()
	rep := ohrLossReport()
	x.onSetup(&rep.Provenance.Host)
	if mut != nil {
		mut(&rep)
	}
	run := x.book.begin(lossStart(rep))
	ohrPatchRef(&rep.LedgerRef, run)
	path := x.writeReport(mustJSON(x.t, rep))
	if err := run.finish(endComplete, path, ledgerCounts{Points: intPtr(len(rep.Points)), Runs: intPtr(6)}, nil); err != nil {
		x.t.Fatal(err)
	}
}

// costReport is a cost calibration on the instance's setup, edited by mut.
func (x *incFix) costReport(mut func(*rateSweepReport)) rateSweepReport {
	x.t.Helper()
	rep := ohrCostReport()
	x.onSetup(&rep.Provenance.Host)
	if mut != nil {
		mut(&rep)
	}
	return rep
}

func (x *incFix) completeCost(mut func(*rateSweepReport)) {
	x.t.Helper()
	rep := x.costReport(mut)
	run := x.book.begin(costStart(rep))
	ohrPatchRef(&rep.LedgerRef, run)
	path := x.writeReport(mustJSON(x.t, rep))
	if err := run.finish(endComplete, path, ledgerCounts{Points: intPtr(len(rep.Points)), Runs: intPtr(3)}, nil); err != nil {
		x.t.Fatal(err)
	}
}

// partialCost ledgers an interrupted cost calibration, stopped between repeats
// with the daemon answering.
func (x *incFix) partialCost(mut func(*rateSweepReport)) {
	x.t.Helper()
	rep := x.costReport(func(r *rateSweepReport) {
		r.Complete = false
		r.Points[0].Runs = r.Points[0].Runs[:1]
		r.FailCode, r.FailSignal = failInterrupted, "interrupt"
		no := false
		r.FailRepeatInFlight = &no
		r.FailDaemonHealth = &daemonHealth{OK: true}
		if mut != nil {
			mut(r)
		}
	})
	run := x.book.begin(costStart(rep))
	ohrPatchRef(&rep.LedgerRef, run)
	path := x.writeReport(mustJSON(x.t, rep))
	if err := run.finish(endPartial, path, ledgerCounts{Points: intPtr(0), Runs: intPtr(1)}, errors.New("context canceled")); err != nil {
		x.t.Fatal(err)
	}
}

func costStart(rep rateSweepReport) ledgerStart {
	cfg := rateSweepConfig{Rates: []int{1000}, CostCalibration: true, Provenance: rep.Provenance}
	return cfg.ledgerStart()
}

func (x *incFix) costStartLine() ledgerStart { return costStart(x.costReport(nil)) }
func lossStart(rep rateSweepReport) ledgerStart {
	cfg := rateSweepConfig{Rates: []int{500, 1000}, HasLossTolerance: true, LossTolerance: ohrLossTol, Provenance: rep.Provenance}
	return cfg.ledgerStart()
}

func inFlightArm(label string, agent bool, phase string) *armResult {
	return &armResult{
		Label: label, Position: 1, AgentPresent: agent, InvalidReasons: []invalidReason{},
		Incomplete: &armIncomplete{Phase: phase, Error: "context canceled"},
	}
}

// partialBlock is the interrupted block of a default partial: the first arm
// done, the second arm in flight in its warmup and agent-free.
func partialBlock(mode string) *incompleteBlock {
	if mode == overheadAA {
		return &incompleteBlock{Index: 4, Order: []string{"a", "b"}, Arms: []armResult{ohrArm("a", 0, false, 10.5, 1000, 0.2)}, InFlight: inFlightArm("b", false, phaseWarmup)}
	}
	return &incompleteBlock{Index: 4, Order: []string{"on", "off"}, Arms: []armResult{ohrArm("on", 0, true, 10.5, 1000, 0.2)}, InFlight: inFlightArm("off", false, phaseWarmup)}
}

// partialOverhead ledgers an interrupted run with an acceptable default
// partial: four blocks, interrupted by SIGTERM with an agent-free arm in
// flight and the failure-path absent check passed.
func (x *incFix) partialOverhead(mode, load string, mut func(*overheadReport)) {
	x.t.Helper()
	rep := ohrReport(mode, load, ohrOnDeltas[:4], nil)
	rep.Complete = false
	rep.FailCode, rep.FailSignal = failInterrupted, "terminated"
	rep.FailAbsent = &absentResult{OK: true}
	rep.IncompleteBlock = partialBlock(mode)
	x.onSetup(&rep.Provenance.Host)
	if mut != nil {
		mut(&rep)
	}
	run := x.book.begin(ohrStartFor(rep))
	ohrPatchRef(&rep.LedgerRef, run)
	if x.afterRef != nil {
		x.afterRef(&rep.reportHeader)
	}
	ohrFillParity(&rep)
	path := x.writeReport(mustJSON(x.t, rep))
	if err := run.finish(endPartial, path, ledgerCounts{Blocks: intPtr(len(rep.Blocks))}, errors.New("context canceled")); err != nil {
		x.t.Fatal(err)
	}
}

// partialLoss ledgers an interrupted loss run, stopped between repeats with the
// daemon answering.
func (x *incFix) partialLoss(mut func(*rateSweepReport)) {
	x.t.Helper()
	rep := ohrLossReport()
	rep.Complete = false
	rep.Points = rep.Points[:1]
	rep.FailCode, rep.FailSignal = failInterrupted, "interrupt"
	no := false
	rep.FailRepeatInFlight = &no
	rep.FailDaemonHealth = &daemonHealth{OK: true}
	x.onSetup(&rep.Provenance.Host)
	if mut != nil {
		mut(&rep)
	}
	run := x.book.begin(lossStart(rep))
	ohrPatchRef(&rep.LedgerRef, run)
	path := x.writeReport(mustJSON(x.t, rep))
	if err := run.finish(endPartial, path, ledgerCounts{Points: intPtr(len(rep.Points)), Runs: intPtr(3)}, errors.New("context canceled")); err != nil {
		x.t.Fatal(err)
	}
}

// noEnd ledgers a run with a start line and no end line.
func (x *incFix) noEnd(start ledgerStart) { x.book.crashed(start) }

func (x *incFix) aaStart() ledgerStart {
	rep := ohrReport(overheadAA, "fixed:1000", ohrAADeltas[:4], nil)
	x.onSetup(&rep.Provenance.Host)
	return ohrStartFor(rep)
}

func (x *incFix) onOffStart() ledgerStart {
	rep := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas[:4], nil)
	x.onSetup(&rep.Provenance.Host)
	return ohrStartFor(rep)
}

func (x *incFix) lossStartLine() ledgerStart {
	rep := ohrLossReport()
	x.onSetup(&rep.Provenance.Host)
	return lossStart(rep)
}

// entry logs the replaced instance with the ledger and every report written.
func (x *incFix) entry(reasons ...string) int {
	x.t.Helper()
	raw, err := os.ReadFile(x.book.path)
	if err != nil {
		x.t.Fatal(err)
	}
	if len(reasons) == 0 {
		reasons = []string{codeClaimRunIncomplete + ": interrupted"}
	}
	led := x.book.load()
	idx := x.f.addReplaced(instanceLogEntry{Reasons: reasons, LedgerID: led.Header.LedgerID})
	x.f.entries[idx].Evidence = append(append([]evidenceRef{}, x.ev...), x.f.writeEvidence(evidenceLedger, "ledger-copy.jsonl", raw))
	return idx
}

// accepted logs the entry and requires the summary to take it, returning the
// replaced record.
func (x *incFix) accepted(reasons ...string) replacedRecord {
	x.t.Helper()
	x.entry(reasons...)
	if rs := x.f.refusals(); len(rs) != 0 {
		x.t.Fatalf("refused: %q", rs)
	}
	s, err := x.f.build()
	if err != nil {
		x.t.Fatal(err)
	}
	if len(s.Replaced) != 1 {
		x.t.Fatalf("replaced = %+v", s.Replaced)
	}
	return s.Replaced[0]
}

// refused logs the entry and requires a refusal containing want.
func (x *incFix) refused(name, want string, reasons ...string) {
	x.t.Helper()
	x.entry(reasons...)
	wantRefusal(x.t, name, x.f.refusals(), want)
}

func TestPathCAcceptances(t *testing.T) {
	t.Run("agent-free run with no end line", func(t *testing.T) {
		x := newIncFix(t, false)
		x.noEnd(x.aaStart())
		rec := x.accepted()
		cr := rec.ClaimRuns
		if rec.EvidencePath != pathIncompleteRun || cr == nil || len(cr.IncompleteRuns) != 1 || cr.IncompleteRuns[0].Role != roleFixedAA || cr.IncompleteRuns[0].EndStatus != "none" || len(cr.CompletedRoles) != 0 {
			t.Errorf("record = %+v claim runs %+v", rec, cr)
		}
	})
	t.Run("interrupted on-off with an agent-free arm past its precheck", func(t *testing.T) {
		x := newIncFix(t, false)
		x.partialOverhead(overheadOnOff, "fixed:1000", nil)
		rec := x.accepted()
		ir := rec.ClaimRuns.IncompleteRuns[0]
		if ir.Role != roleFixedOnOff || ir.EndStatus != endPartial || ir.FailCode != failInterrupted || ir.Signal != "terminated" ||
			ir.InFlight != "arm off" || ir.Phase != phaseWarmup || ir.Absent != "ok" {
			t.Errorf("incomplete run record = %+v", ir)
		}
	})
	t.Run("interrupted between blocks", func(t *testing.T) {
		x := newIncFix(t, false)
		x.partialOverhead(overheadAA, "fixed:1000", func(r *overheadReport) { r.IncompleteBlock = nil })
		rec := x.accepted()
		if ir := rec.ClaimRuns.IncompleteRuns[0]; ir.InFlight != "none" || ir.Phase != "" || ir.Absent != "ok" {
			t.Errorf("record = %+v", ir)
		}
	})
	t.Run("interrupted loss run between repeats", func(t *testing.T) {
		x := newIncFix(t, false)
		x.partialLoss(nil)
		rec := x.accepted()
		ir := rec.ClaimRuns.IncompleteRuns[0]
		if ir.Role != roleLossRun || ir.FailCode != failInterrupted || ir.Signal != "interrupt" || ir.InFlight != "none" || ir.Absent != "ok" {
			t.Errorf("record = %+v", ir)
		}
	})
	t.Run("calibrate is not an incomplete claim role", func(t *testing.T) {
		x := newIncFix(t, false)
		cfg := overheadConfig{Mode: overheadCalibrate, Workers: []int{1, 2}, Seed: 1, SeedSource: seedDerived, Blocks: 3, Provenance: ohrReport(overheadOnOff, "fixed:1000", nil, nil).Provenance}
		x.noEnd(cfg.ledgerStart())
		x.noEnd(x.aaStart())
		rec := x.accepted()
		if cr := rec.ClaimRuns; len(cr.IncompleteRuns) != 1 || cr.IncompleteRuns[0].Role != roleFixedAA {
			t.Errorf("claim runs = %+v, want only the A/A run", cr)
		}
	})
	t.Run("disclosure in the text summary", func(t *testing.T) {
		x := newIncFix(t, false)
		x.partialOverhead(overheadOnOff, "fixed:1000", nil)
		x.accepted()
		s, err := x.f.build()
		if err != nil {
			t.Fatal(err)
		}
		text := s.summary()
		for _, want := range []string{"incomplete fixed-onoff run", "fail_code \"interrupted\"", "signal \"terminated\"", "in flight \"arm off\"", "phase \"warmup\"", "absent check \"ok\"", "completed claim roles"} {
			if !strings.Contains(text, want) {
				t.Errorf("summary lacks %q:\n%s", want, text)
			}
		}
	})
}

func TestPathCRefusals(t *testing.T) {
	agentReason := func(a *armResult) invalidReason {
		return newInvalidReason(codeDaemonUncleanExit, a, "daemon did not exit cleanly")
	}
	for _, c := range []struct {
		name  string
		build func(x *incFix)
		want  string
	}{
		{"every claim role complete", func(x *incFix) {
			x.completeOverhead(overheadOnOff, "fixed:1000", nil)
			x.completeOverhead(overheadAA, "fixed:1000", nil)
			x.completeLoss(nil)
			x.completeCost(nil)
		}, "every claim role has a complete run"},
		{"no incomplete run", func(x *incFix) { x.completeOverhead(overheadAA, "fixed:1000", nil) }, "no incomplete claim run"},
		{"fail_code precheck_failed", func(x *incFix) {
			x.partialOverhead(overheadOnOff, "fixed:1000", func(r *overheadReport) { r.FailCode, r.FailSignal = failPrecheckFailed, "" })
		}, "only interrupted can be set aside"},
		{"fail_code run_error", func(x *incFix) {
			x.partialOverhead(overheadOnOff, "fixed:1000", func(r *overheadReport) { r.FailCode, r.FailSignal = failRunError, "" })
		}, "fail_code is \"run_error\""},
		{"fail_code absent", func(x *incFix) {
			x.partialOverhead(overheadOnOff, "fixed:1000", func(r *overheadReport) { r.FailCode, r.FailSignal = "", "" })
		}, "records no fail_code"},
		{"loss fail_code absent", func(x *incFix) {
			x.partialLoss(func(r *rateSweepReport) { r.FailCode = "" })
		}, "records no fail_code"},
		{"end status error", func(x *incFix) {
			x.book.ended(x.aaStart(), endError, 1)
		}, "end status \"error\""},
		{"agent reason in a complete on-off report", func(x *incFix) {
			x.completeOverhead(overheadOnOff, "fixed:1000", func(r *overheadReport) {
				a := &r.Blocks[0].Arms[0]
				if a.Label != "on" {
					a = &r.Blocks[0].Arms[1]
				}
				a.InvalidReasons = []invalidReason{agentReason(a)}
				r.Blocks[0].Status = blockInvalid
			})
			x.noEnd(x.aaStart())
		}, "is agent-caused"},
		{"agent reason in the in-flight arm", func(x *incFix) {
			x.partialOverhead(overheadOnOff, "fixed:1000", func(r *overheadReport) {
				a := r.IncompleteBlock.InFlight
				a.InvalidReasons = []invalidReason{newInvalidReason(codeAgentAppeared, a, "a daemon is running")}
			})
		}, "in-flight "},
		{"agent reason in a completed arm of the interrupted block", func(x *incFix) {
			x.partialOverhead(overheadOnOff, "fixed:1000", func(r *overheadReport) {
				a := &r.IncompleteBlock.Arms[0]
				a.InvalidReasons = []invalidReason{agentReason(a)}
			})
		}, "is agent-caused"},
		{"loss repeat with unexplained loss, partial", func(x *incFix) {
			x.partialLoss(func(r *rateSweepReport) { r.Points[0].Runs[1].NoUnexplainedLossSupported = false })
		}, "no_unexplained_loss_supported false"},
		{"loss repeat with unexplained loss, complete", func(x *incFix) {
			x.completeLoss(func(r *rateSweepReport) { r.Points[1].Runs[0].NoUnexplainedLossSupported = false })
			x.noEnd(x.aaStart())
		}, "no_unexplained_loss_supported false"},
		{"report from another run", func(x *incFix) {
			x.afterRef = func(h *reportHeader) { h.RunID = strings.Repeat("a", 32) }
			x.partialOverhead(overheadOnOff, "fixed:1000", nil)
		}, "has run_id"},
		{"partial from another machine", func(x *incFix) {
			x.afterRef = func(h *reportHeader) { h.Provenance.Host.MachineID = strings.Repeat("c", 32) }
			x.partialOverhead(overheadOnOff, "fixed:1000", nil)
		}, "is from machine"},
		{"partial from another kernel", func(x *incFix) {
			x.partialOverhead(overheadOnOff, "fixed:1000", func(r *overheadReport) { r.Provenance.Host.KernelRelease = "9.9.9" })
		}, "ran kernel"},
		{"partial says complete", func(x *incFix) {
			x.partialOverhead(overheadOnOff, "fixed:1000", func(r *overheadReport) { r.Complete = true })
		}, "says complete"},
		// No end line is acceptable only for agent-free roles.
		{"no end line on on-off", func(x *incFix) { x.noEnd(x.onOffStart()) }, "has no end line"},
		{"no end line on the loss run", func(x *incFix) { x.noEnd(x.lossStartLine()) }, "has no end line"},
		// Interrupts: only agent-free arms, past the precheck, with a passing absent check.
		{"interrupt with an agent arm in flight", func(x *incFix) {
			x.partialOverhead(overheadOnOff, "fixed:1000", func(r *overheadReport) {
				r.IncompleteBlock.InFlight = inFlightArm("on", true, phaseWindow)
				r.IncompleteBlock.Arms = []armResult{ohrArm("off", 0, false, 10, 1000, 0.2)}
			})
		}, "has the agent"},
		{"interrupt in the precheck of an agent-free arm", func(x *incFix) {
			x.partialOverhead(overheadAA, "fixed:1000", func(r *overheadReport) { r.IncompleteBlock.InFlight = inFlightArm("b", false, phasePrecheck) })
		}, "still in its precheck"},
		{"interrupt with no phase recorded", func(x *incFix) {
			x.partialOverhead(overheadAA, "fixed:1000", func(r *overheadReport) { r.IncompleteBlock.InFlight.Incomplete = nil })
		}, "records no phase"},
		{"interrupted block without the in-flight arm", func(x *incFix) {
			x.partialOverhead(overheadAA, "fixed:1000", func(r *overheadReport) { r.IncompleteBlock.InFlight = nil })
		}, "records no in-flight arm"},
		{"absent check failed", func(x *incFix) {
			x.partialOverhead(overheadAA, "fixed:1000", func(r *overheadReport) {
				r.FailAbsent = &absentResult{Remaining: "a process with comm \"pathpulse\" is running (pids [4242])"}
			})
		}, "absent check did not pass"},
		{"absent check not recorded", func(x *incFix) {
			x.partialOverhead(overheadAA, "fixed:1000", func(r *overheadReport) { r.FailAbsent = nil })
		}, "no failure-path absent check"},
		{"loss interrupt mid-repeat", func(x *incFix) {
			x.partialLoss(func(r *rateSweepReport) { yes := true; r.FailRepeatInFlight = &yes })
		}, "mid-repeat is not replaceable"},
		{"loss repeat flag not recorded", func(x *incFix) {
			x.partialLoss(func(r *rateSweepReport) { r.FailRepeatInFlight = nil })
		}, "does not record whether a repeat was in flight"},
		{"loss daemon health failed", func(x *incFix) {
			x.partialLoss(func(r *rateSweepReport) { r.FailDaemonHealth = &daemonHealth{Error: "connection refused"} })
		}, "daemon health read after the stop failed"},
		{"loss daemon health not recorded", func(x *incFix) {
			x.partialLoss(func(r *rateSweepReport) { r.FailDaemonHealth = nil })
		}, "no daemon health read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newIncFix(t, false)
			c.build(x)
			x.refused(c.name, c.want)
		})
	}
}

func TestPathCEvidenceFileRefusals(t *testing.T) {
	// A hashed report that is not supplied.
	x := newIncFix(t, false)
	x.partialOverhead(overheadOnOff, "fixed:1000", nil)
	x.ev = nil
	x.refused("report not supplied", "is not among the report evidence")

	// The supplied report differs from the one the end line hashes.
	x = newIncFix(t, false)
	x.partialOverhead(overheadOnOff, "fixed:1000", nil)
	altered := append(append([]byte{}, x.f.files["report-1.json"]...), ' ')
	x.ev[0] = x.f.writeEvidence(evidenceReport, "report-1.json", altered)
	x.refused("hash differs", "is not among the report evidence")

	// The entry's ledger_id is not the ledger's.
	x = newIncFix(t, false)
	x.noEnd(x.aaStart())
	idx := x.entry()
	x.f.entries[idx].LedgerID = fmt.Sprintf("%032x", 77)
	wantRefusal(t, "ledger id", x.f.refusals(), "has ledger_id")

	// A report whose header names another ledger or run.
	x = newIncFix(t, false)
	x.partialOverhead(overheadOnOff, "fixed:1000", func(r *overheadReport) {})
	var back overheadReport
	if err := json.Unmarshal(x.f.files["report-1.json"], &back); err != nil {
		t.Fatal(err)
	}
	// The identity check itself: a header id different from the ledger run.
	led := x.book.load()
	run := led.Runs[0]
	problems := reportIdentityProblems("r.json", back.reportHeader, run, *led, x.host)
	if len(problems) != 0 {
		t.Errorf("a matching report was refused: %q", problems)
	}
	back.reportHeader.RunID = strings.Repeat("b", 32)
	if p := reportIdentityProblems("r.json", back.reportHeader, run, *led, x.host); len(p) != 1 || !strings.Contains(p[0], "has run_id") {
		t.Errorf("run id mismatch: %q", p)
	}
	back.reportHeader.RunID = run.Start.RunID
	back.reportHeader.LedgerID = strings.Repeat("b", 32)
	if p := reportIdentityProblems("r.json", back.reportHeader, run, *led, x.host); len(p) != 1 || !strings.Contains(p[0], "has ledger_id") {
		t.Errorf("ledger id mismatch: %q", p)
	}

	// An aws_record does not belong on this path, and the code must stand alone.
	x = newIncFix(t, false)
	x.noEnd(x.aaStart())
	idx = x.entry()
	awsRaw, _ := json.Marshal(goodAWS())
	x.f.entries[idx].Evidence = append(x.f.entries[idx].Evidence, x.f.writeEvidence(evidenceAWSRecord, "aws.json", awsRaw))
	wantRefusal(t, "aws record", x.f.refusals(), "no aws_record")

	x = newIncFix(t, false)
	x.noEnd(x.aaStart())
	x.refused("mixed reasons", "must be the only reason", codeClaimRunIncomplete, codeTooFewValidBlocks)

	// A stray report is refused.
	x = newIncFix(t, false)
	x.noEnd(x.aaStart())
	x.ev = append(x.ev, x.f.writeEvidence(evidenceReport, "stray.json", []byte(`{"x":1}`)))
	x.refused("stray report", "is not the report of a claim run")
}

func TestPathCClosedRolesOnlyWithClosedReports(t *testing.T) {
	build := func(x *incFix) {
		x.completeOverhead(overheadOnOff, "fixed:1000", nil)
		x.completeOverhead(overheadAA, "fixed:1000", nil)
		x.completeLoss(nil)
		x.completeCost(nil)
		x.entry()
	}
	x := newIncFix(t, false)
	build(x)
	wantRefusal(t, "no closed reports", x.f.refusals(), "every claim role has a complete run")
	x = newIncFix(t, true)
	build(x)
	rs := x.f.refusals()
	wantRefusal(t, "closed reports", rs, "no incomplete claim run")
	for _, r := range rs {
		if strings.Contains(r, "every claim role has a complete run") {
			t.Errorf("closed roles were not required: %s", r)
		}
	}
	// A closed on-off run with no end line is refused (agent role); closed A/A is accepted.
	x = newIncFix(t, true)
	rep := ohrReport(overheadOnOff, "closed:4", ohrOnDeltas[:4], nil)
	x.onSetup(&rep.Provenance.Host)
	x.noEnd(ohrStartFor(rep))
	x.refused("closed on-off no end", "has no end line")
	x = newIncFix(t, true)
	rep = ohrReport(overheadAA, "closed:4", ohrAADeltas[:4], nil)
	x.onSetup(&rep.Provenance.Host)
	x.noEnd(ohrStartFor(rep))
	x.accepted()
}

func TestPathCCarriesForwardWhatTheEvidenceShows(t *testing.T) {
	// Fixed on-off and A/A both complete: their verdict is required.
	x := newIncFix(t, false)
	x.completeOverhead(overheadOnOff, "fixed:1000", nil)
	x.completeOverhead(overheadAA, "fixed:1000", nil)
	x.partialLoss(nil)
	idx := x.entry()
	wantRefusal(t, "verdict required", x.f.refusals(), "their verdict is required evidence")

	// With the verdict, an unfavorable CPU result carries forward.
	led := x.book.load()
	v := x.f.evidenceVerdictFor(0, func(v *overheadVerdict) {
		v.Host.LedgerID = led.Header.LedgerID
		// The verdict is over the ledger's complete runs.
		v.Inputs = nil
		for _, r := range led.Runs {
			if role := claimRoleOf(r.Start, false); r.End != nil && r.End.Status == endComplete && (role == roleFixedOnOff || role == roleFixedAA) {
				v.Inputs = append(v.Inputs, inputRecord{Role: role, SHA256: r.End.SHA256})
			}
		}
		setVerdictCPU(v, 4, 3.5, 4.5, 4.5)
		v.CPUDelta.VerdictCode = verdictExceeds
	})
	x.f.entries[idx].Evidence = append(x.f.entries[idx].Evidence, x.f.writeEvidence(evidenceVerdict, "ev-verdict.json", mustJSON(t, v)))
	if rs := x.f.refusals(); len(rs) != 0 {
		t.Fatalf("refused: %q", rs)
	}
	s, err := x.f.build()
	if err != nil {
		t.Fatal(err)
	}
	c := s.Replaced[0].Carried
	if c == nil || c.CPU == nil || c.CPU.CILow != 3.5 || s.Setups[0].Headline.VerdictCode != verdictExceeds {
		t.Errorf("carried %+v headline %+v", c, s.Setups[0].Headline)
	}
	if cr := s.Replaced[0].ClaimRuns; len(cr.CompletedRoles) != 2 || len(cr.IncompleteRuns) != 1 || cr.IncompleteRuns[0].Role != roleLossRun {
		t.Errorf("claim runs = %+v", cr)
	}

	// A verdict when the fixed runs are not both complete is not evidence.
	x = newIncFix(t, false)
	x.partialOverhead(overheadOnOff, "fixed:1000", nil)
	idx = x.entry()
	v = x.f.evidenceVerdictFor(0, func(v *overheadVerdict) { v.Host.LedgerID = x.book.load().Header.LedgerID })
	x.f.entries[idx].Evidence = append(x.f.entries[idx].Evidence, x.f.writeEvidence(evidenceVerdict, "ev-verdict.json", mustJSON(t, v)))
	wantRefusal(t, "verdict not needed", x.f.refusals(), "a verdict is evidence only when")
}

func TestPathCCarriesOnArmMemoryFromPartials(t *testing.T) {
	onArm := func(arms []armResult) *armResult {
		for i := range arms {
			if arms[i].Label == "on" {
				return &arms[i]
			}
		}
		t.Fatal("no on arm")
		return nil
	}
	// A completed block's on arm over the budget.
	x := newIncFix(t, false)
	x.partialOverhead(overheadOnOff, "fixed:1000", func(r *overheadReport) {
		onArm(r.Blocks[1].Arms).Agent.VmHWMBytes = 80 * mibBytes
	})
	rec := x.accepted()
	s, err := x.f.build()
	if err != nil {
		t.Fatal(err)
	}
	c := rec.Carried
	if c == nil || c.MaxVmHWMBytes != 80*mibBytes || !c.MemoryOverBudget || c.OnArms == 0 {
		t.Errorf("carried = %+v", c)
	}
	if m := s.Setups[0].Memory; m.MaxVmHWM != 80*mibBytes || m.Within || s.Memory.VerdictCode != verdictExceeds {
		t.Errorf("setup memory %+v overall %+v", m, s.Memory)
	}

	// The interrupted block's completed on arm counts too.
	x = newIncFix(t, false)
	x.partialOverhead(overheadOnOff, "fixed:1000", func(r *overheadReport) {
		r.IncompleteBlock.Arms[0].Agent.VmHWMBytes = 90 * mibBytes
	})
	rec = x.accepted()
	if c := rec.Carried; c == nil || c.MaxVmHWMBytes != 90*mibBytes || !c.MemoryOverBudget {
		t.Errorf("carried = %+v", c)
	}

	// Below the budget raises the max without being over budget.
	x = newIncFix(t, false)
	x.partialOverhead(overheadOnOff, "fixed:1000", nil)
	rec = x.accepted()
	if c := rec.Carried; c == nil || c.MaxVmHWMBytes != 40*mibBytes || c.MemoryOverBudget {
		t.Errorf("carried = %+v", c)
	}
}

func TestLostWithIncompleteClaimRunFollowsTheSameRules(t *testing.T) {
	// A lost instance whose on-off run has no end line is refused: the loss of
	// the machine does not show the run was not the agent's.
	f := newSumFixture(t, false)
	b := newOhrBook(t)
	on, _ := ohrFixedPair(t, nil, nil)
	b.crashed(ohrStartFor(on.Rep))
	led := b.load()
	raw, err := os.ReadFile(b.path)
	if err != nil {
		t.Fatal(err)
	}
	awsRaw, _ := json.Marshal(goodAWS())
	idx := f.addReplaced(instanceLogEntry{Reasons: []string{codeInstanceLost}, LedgerID: led.Header.LedgerID})
	f.entries[idx].Evidence = []evidenceRef{f.writeEvidence(evidenceLedger, "ledger-copy.jsonl", raw), f.writeEvidence(evidenceAWSRecord, "aws.json", awsRaw)}
	wantRefusal(t, "incomplete", f.refusals(), "has no end line; that is acceptable only for the agent-free roles")
}

func TestClaimRunIncompleteReasonIsAccepted(t *testing.T) {
	if p := replacedReasonProblem(codeClaimRunIncomplete + ": interrupted"); p != "" {
		t.Errorf("claim_run_incomplete refused: %s", p)
	}
}
