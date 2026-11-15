package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const testReplacedID = "i-0aaaaaaaaaaaaaaaa"

// copyVerdict is a deep copy of a verdict through its JSON form.
func copyVerdict(t *testing.T, v overheadVerdict) overheadVerdict {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out overheadVerdict
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// addReason appends a reason to the verdict's top-level list (and, for cpu, the
// CPU section's) and makes the verdict unpublishable.
func addReason(v *overheadVerdict, role, text string, cpuSection bool) {
	if cpuSection {
		v.CPUDelta.Unpublishable = append(v.CPUDelta.Unpublishable, text)
		v.CPUDelta.UnpublishableCoded = append(v.CPUDelta.UnpublishableCoded, newCodedReason(role, text))
		v.CPUDelta.Publishable = false
	} else {
		v.Unpublishable = append(v.Unpublishable, text)
		v.UnpublishableCoded = append(v.UnpublishableCoded, newCodedReason(role, text))
	}
	v.Publishable = false
}

// writeEvidence stores a file next to the log and returns its reference.
func (f *sumFixture) writeEvidence(role, name string, raw []byte) evidenceRef {
	f.t.Helper()
	sum := sha256.Sum256(raw)
	path := filepath.Join(filepath.Dir(f.logPath), name)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		f.t.Fatal(err)
	}
	f.files[filepath.Clean(name)] = raw
	return evidenceRef{Role: role, Path: name, SHA256: hex.EncodeToString(sum[:])}
}

// evidenceVerdict is a real verdict (copied from a setup's first used one) for
// the replaced instance, unpublishable with one too_few_valid_blocks reason.
func (f *sumFixture) evidenceVerdictFor(setupIdx int, mut func(*overheadVerdict)) overheadVerdict {
	v := copyVerdict(f.t, f.ins[setupIdx*protocolInstancesPerSetup].V)
	v.Host.InstanceID = testReplacedID
	v.Host.LedgerID = fmt.Sprintf("%032x", 2000)
	v.Host.BootID = "00000000-0000-4000-8000-0000000000aa"
	v.Host.MachineID = fmt.Sprintf("%032x", 2000)
	v.Publishable = false
	v.Unpublishable, v.UnpublishableCoded = nil, nil
	addReason(&v, roleFixedOnOff, codeTooFewValidBlocks+": x.json has 3 valid blocks after re-gating, need at least 8", false)
	if mut != nil {
		mut(&v)
	}
	return v
}

// addReplacedByVerdict logs a replaced instance of the given setup whose
// evidence is a verdict, and returns the entry's index.
func (f *sumFixture) addReplacedByVerdict(setup string, setupIdx int, mut func(*overheadVerdict)) int {
	f.t.Helper()
	v := f.evidenceVerdictFor(setupIdx, mut)
	raw, err := json.Marshal(v)
	if err != nil {
		f.t.Fatal(err)
	}
	e := instanceLogEntry{
		InstanceID: testReplacedID, Setup: setup, LaunchedAt: "2026-11-19T09:00:00Z", LedgerID: v.Host.LedgerID,
		Outcome: outcomeReplaced, Reasons: []string{codeTooFewValidBlocks}, line: 99,
		Evidence: []evidenceRef{f.writeEvidence(evidenceVerdict, "ev-verdict.json", raw)},
	}
	f.entries = append(f.entries, e)
	return len(f.entries) - 1
}

func (f *sumFixture) addReplaced(e instanceLogEntry) int {
	e.InstanceID, e.Setup, e.LaunchedAt, e.Outcome, e.line = testReplacedID, "A", "2026-11-19T09:00:00Z", outcomeReplaced, 99
	f.entries = append(f.entries, e)
	return len(f.entries) - 1
}

func TestPathABareReasons(t *testing.T) {
	for _, c := range []struct {
		name string
		e    instanceLogEntry
		want string // "" means accepted
	}{
		{"launch failed bare", instanceLogEntry{Reasons: []string{codeInstanceLaunchFailed}}, ""},
		{"launch failed with detail", instanceLogEntry{Reasons: []string{codeInstanceLaunchFailed + ": InsufficientCapacity"}}, ""},
		{"launch failed with a ledger id", instanceLogEntry{Reasons: []string{codeInstanceLaunchFailed}, LedgerID: strings.Repeat("b", 32)}, "takes no ledger_id and no evidence"},
		{"launch failed with evidence", instanceLogEntry{Reasons: []string{codeInstanceLaunchFailed}, Evidence: []evidenceRef{{Role: evidenceAWSRecord, Path: "x.json", SHA256: strings.Repeat("a", 64)}}}, "takes no ledger_id and no evidence"},
		{"launch failed mixed with a run code", instanceLogEntry{Reasons: []string{codeInstanceLaunchFailed, "settle_limit"}}, "must be the only reason"},
		{"lost bare", instanceLogEntry{Reasons: []string{codeInstanceLost}}, ""},
		{"lost bare with evidence", instanceLogEntry{Reasons: []string{codeInstanceLost}, Evidence: []evidenceRef{{Role: evidenceAWSRecord, Path: "x.json", SHA256: strings.Repeat("a", 64)}}}, "takes no evidence"},
		{"lost mixed", instanceLogEntry{Reasons: []string{codeInstanceLost, codeTooFewValidBlocks}}, "must be the only reason"},
		{"lost with a ledger id but no files", instanceLogEntry{Reasons: []string{codeInstanceLost}, LedgerID: strings.Repeat("b", 32)}, "needs exactly one ledger and one aws_record"},
	} {
		f := newSumFixture(t, false)
		f.addReplaced(c.e)
		if c.want == "" {
			for _, r := range f.refusals() {
				t.Errorf("%s: refused: %s", c.name, r)
			}
			continue
		}
		wantRefusal(t, c.name, f.refusals(), c.want)
	}
}

// lostFixture is an instance lost after its first run, with a header-only
// ledger copy and an AWS record.
func lostFixture(t *testing.T, record awsRecord, rawRecord []byte, ledgerMut func(*ledgerInput)) (*sumFixture, int) {
	t.Helper()
	f := newSumFixture(t, false)
	ledPath := filepath.Join(t.TempDir(), "ledger.jsonl")
	l, err := openLedger(ledPath, ohrMachineID)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.f.Close()
	raw, err := os.ReadFile(ledPath)
	if err != nil {
		t.Fatal(err)
	}
	if rawRecord == nil {
		if rawRecord, err = json.Marshal(record); err != nil {
			t.Fatal(err)
		}
	}
	idx := f.addReplaced(instanceLogEntry{Reasons: []string{codeInstanceLost + ": unreachable"}, LedgerID: l.header.LedgerID})
	f.entries[idx].Evidence = []evidenceRef{f.writeEvidence(evidenceLedger, "ledger-copy.jsonl", raw), f.writeEvidence(evidenceAWSRecord, "aws.json", rawRecord)}
	return f, idx
}

func goodAWS() awsRecord {
	return awsRecord{InstanceID: testReplacedID, Type: awsSystemStatusCheckFailed, ObservedAt: "2026-11-20T10:00:00Z"}
}

func TestLostWithLedgerNeedsAWSRecord(t *testing.T) {
	f, _ := lostFixture(t, goodAWS(), nil, nil)
	for _, r := range f.refusals() {
		t.Errorf("an accepted system event was refused: %s", r)
	}
	s, err := f.build()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Replaced) != 1 || s.Replaced[0].EvidencePath != pathLostRecorded || s.Replaced[0].Carried == nil || len(s.Replaced[0].Evidence) != 2 {
		t.Errorf("replaced record %+v", s.Replaced)
	}
	for _, typ := range []string{awsScheduledRetirement, awsHealthEvent} {
		a := goodAWS()
		a.Type = typ
		f, _ := lostFixture(t, a, nil, nil)
		if rs := f.refusals(); len(rs) != 0 {
			t.Errorf("%s refused: %q", typ, rs)
		}
	}

	// No aws_record.
	f, idx := lostFixture(t, goodAWS(), nil, nil)
	f.entries[idx].Evidence = f.entries[idx].Evidence[:1]
	wantRefusal(t, "no aws record", f.refusals(), "needs exactly one ledger and one aws_record")

	// An instance status check failure, and other kinds.
	for typ, want := range map[string]string{
		awsInstanceStatusCheckFailed: "is refused",
		"operator_stop":              "is not one of",
		"":                           "is not one of",
	} {
		a := goodAWS()
		a.Type = typ
		f, _ := lostFixture(t, a, nil, nil)
		wantRefusal(t, "type "+typ, f.refusals(), want)
	}

	// A record for another instance.
	a := goodAWS()
	a.InstanceID = "i-0bbbbbbbbbbbbbbbb"
	f, _ = lostFixture(t, a, nil, nil)
	wantRefusal(t, "wrong instance", f.refusals(), "aws_record is for instance")

	// Malformed records.
	for name, raw := range map[string]string{
		"unknown field": `{"instance_id":"` + testReplacedID + `","type":"health_event","observed_at":"2026-11-20T10:00:00Z","extra":1}`,
		"not json":      `nope`,
		"bad time":      `{"instance_id":"` + testReplacedID + `","type":"health_event","observed_at":"yesterday"}`,
	} {
		f, _ := lostFixture(t, awsRecord{}, []byte(raw), nil)
		if rs := f.refusals(); len(rs) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLostWithIncompleteClaimRunIsNotSupportedYet(t *testing.T) {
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
	wantRefusal(t, "incomplete", f.refusals(), "replacing an instance for an incomplete run is not supported yet")
}

func TestLostWithCompleteRunNeedsItsReport(t *testing.T) {
	f := newSumFixture(t, false)
	b := newOhrBook(t)
	on, _ := ohrFixedPair(t, nil, nil)
	b.record(&on)
	led := b.load()
	raw, err := os.ReadFile(b.path)
	if err != nil {
		t.Fatal(err)
	}
	awsRaw, _ := json.Marshal(goodAWS())
	idx := f.addReplaced(instanceLogEntry{Reasons: []string{codeInstanceLost}, LedgerID: led.Header.LedgerID})
	f.entries[idx].Evidence = []evidenceRef{f.writeEvidence(evidenceLedger, "ledger-copy.jsonl", raw), f.writeEvidence(evidenceAWSRecord, "aws.json", awsRaw)}
	wantRefusal(t, "report missing", f.refusals(), "which is not among the report evidence")
	// A report the ledger does not show as a complete run is refused too.
	f.entries[idx].Evidence = append(f.entries[idx].Evidence, f.writeEvidence(evidenceReport, "stray.json", []byte(`{"x":1}`)))
	wantRefusal(t, "stray report", f.refusals(), "is not the report of a complete claim run")
}

func TestPathBAccepts(t *testing.T) {
	for _, code := range []string{codeTooFewValidBlocks, codeSysctlChanged, codeTWBucketsBelowProtocol, codeAAExcludesZero, codeGateConstantsNotProtocol, codeCalibrationNoW} {
		f := newSumFixture(t, false)
		f.addReplacedByVerdict("A", 0, func(v *overheadVerdict) {
			v.Unpublishable, v.UnpublishableCoded = nil, nil
			addReason(v, roleFixedOnOff, code+": detail", false)
		})
		f.entries[len(f.entries)-1].Reasons = []string{code + ": detail"}
		if rs := f.refusals(); len(rs) != 0 {
			t.Errorf("%s: refused %q", code, rs)
		}
	}
	// A harness code on the off arm that does not depend on the arm.
	f := newSumFixture(t, false)
	i := f.addReplacedByVerdict("A", 0, func(v *overheadVerdict) {
		addReason(v, roleFixedOnOff, codeAgentOrHarnessFailure+": r.json block 2 arm off: generator_counts_inconsistent (harness)", false)
		v.BlockFailures = []blockFailure{{Role: roleFixedOnOff, Block: 2, Arm: "off", AgentPresent: false, Code: codeGeneratorCountsInconsistent, Cause: causeHarness}}
	})
	f.entries[i].Reasons = []string{codeGeneratorCountsInconsistent}
	if rs := f.refusals(); len(rs) != 0 {
		t.Errorf("harness code on the off arm refused: %q", rs)
	}
}

func TestPathBRefusals(t *testing.T) {
	harness := func(arm string, present bool, code, cause string) func(*overheadVerdict) {
		return func(v *overheadVerdict) {
			v.BlockFailures = []blockFailure{{Role: roleFixedOnOff, Block: 1, Arm: arm, AgentPresent: present, Code: code, Cause: cause}}
		}
	}
	for _, c := range []struct {
		name string
		mut  func(f *sumFixture, i int, v *overheadVerdict)
		want string
	}{
		{"instance mismatch", func(f *sumFixture, i int, v *overheadVerdict) { v.Host.InstanceID = "i-0bbbbbbbbbbbbbbbb" }, "is for instance"},
		{"ledger mismatch", func(f *sumFixture, i int, v *overheadVerdict) { v.Host.LedgerID = strings.Repeat("c", 32) }, "has ledger_id"},
		{"publishable", func(f *sumFixture, i int, v *overheadVerdict) { v.Publishable = true }, "is publishable"},
		{"kernel mismatch", func(f *sumFixture, i int, v *overheadVerdict) { v.Host.KernelRelease = "9.9.9" }, "ran kernel"},
		{"preempt mismatch", func(f *sumFixture, i int, v *overheadVerdict) { v.Host.PreemptMode = "full" }, "ran kernel"},
		{"F code in the verdict", func(f *sumFixture, i int, v *overheadVerdict) {
			addReason(v, roleFixedOnOff, reasonSignFlip+": disagrees", true)
		}, "class F: never acceptable"},
		{"loss code in the verdict", func(f *sumFixture, i int, v *overheadVerdict) {
			addReason(v, roleLossRun, codeLossUnexplained+": x", false)
		}, "class agent_result: never acceptable"},
		{"role_spent in the verdict", func(f *sumFixture, i int, v *overheadVerdict) {
			addReason(v, roleFixedOnOff, codeRoleSpent+": x", false)
		}, "class protocol: never acceptable"},
		{"anomaly in the verdict", func(f *sumFixture, i int, v *overheadVerdict) {
			addReason(v, roleFixedOnOff, reasonAnomalyNegativeCPU+": x", true)
		}, "class anomaly: never acceptable"},
		{"unregistered code in the verdict", func(f *sumFixture, i int, v *overheadVerdict) {
			v.Unpublishable = append(v.Unpublishable, "made_up_code: x")
			v.UnpublishableCoded = append(v.UnpublishableCoded, codedReason{Code: "made_up_code", Role: roleVerdict})
		}, "unregistered code"},
		{"logged code not in the verdict", func(f *sumFixture, i int, v *overheadVerdict) {
			f.entries[i].Reasons = []string{codeSysctlChanged}
		}, "does not appear in evidence"},
		{"agent block failure", func(f *sumFixture, i int, v *overheadVerdict) {
			harness("on", true, codeDaemonUncleanExit, causeAgent)(v)
		}, "is agent-caused"},
		{"recorded cause disagrees", func(f *sumFixture, i int, v *overheadVerdict) {
			harness("off", false, codeDaemonUncleanExit, causeHarness)(v)
		}, "this binary derives"},
		{"harness failure on an on arm", func(f *sumFixture, i int, v *overheadVerdict) {
			harness("on", true, codeProcessCPU, causeHarness)(v)
		}, "harness failure on an arm that had the agent"},
		{"side-dependent failure with agent", func(f *sumFixture, i int, v *overheadVerdict) {
			harness("on", true, codeRateOffTarget, causeEnvironment)(v)
		}, "this binary derives"},
		{"no block_failures key", func(f *sumFixture, i int, v *overheadVerdict) { v.BlockFailures = nil }, "has no block_failures key"},
		{"older analyzer", func(f *sumFixture, i int, v *overheadVerdict) { v.AnalyzerBinary.VCS.Revision = "zzz" }, "analyzer differs"},
		{"budget differs", func(f *sumFixture, i int, v *overheadVerdict) { v.Host.BudgetPct = 2 }, "has budget"},
	} {
		f := newSumFixture(t, false)
		v := f.evidenceVerdictFor(0, nil)
		e := instanceLogEntry{InstanceID: testReplacedID, Setup: "A", LaunchedAt: "2026-11-19T09:00:00Z", LedgerID: v.Host.LedgerID, Outcome: outcomeReplaced, Reasons: []string{codeTooFewValidBlocks}, line: 99}
		f.entries = append(f.entries, e)
		i := len(f.entries) - 1
		c.mut(f, i, &v)
		raw, _ := json.Marshal(v)
		f.entries[i].Evidence = []evidenceRef{f.writeEvidence(evidenceVerdict, "ev-verdict.json", raw)}
		wantRefusal(t, c.name, f.refusals(), c.want)
	}
}

func TestPathBEvidenceFileRefusals(t *testing.T) {
	good := func() (*sumFixture, int) {
		f := newSumFixture(t, false)
		return f, f.addReplacedByVerdict("A", 0, nil)
	}
	f, i := good()
	f.entries[i].Evidence = nil
	wantRefusal(t, "evidence missing", f.refusals(), "exactly one evidence file")

	f, i = good()
	f.entries[i].LedgerID = ""
	wantRefusal(t, "ledger id required", f.refusals(), "needs the entry's ledger_id")

	f, i = good()
	f.entries[i].Evidence[0].SHA256 = strings.Repeat("0", 64)
	wantRefusal(t, "hash mismatch", f.refusals(), "hashes to")

	f, i = good()
	f.entries[i].Evidence[0].SHA256 = "ABC"
	wantRefusal(t, "bad hash", f.refusals(), "not 64 lowercase hex")

	for _, p := range []string{"../ev.json", "/etc/passwd", "a/../../b.json", ""} {
		f, i = good()
		f.entries[i].Evidence[0].Path = p
		wantRefusal(t, "path "+p, f.refusals(), "evidence path")
	}

	f, i = good()
	f.entries[i].Evidence[0].Role = "other"
	wantRefusal(t, "bad role", f.refusals(), "has the role")

	f, i = good()
	f.entries[i].Evidence = append(f.entries[i].Evidence, f.entries[i].Evidence[0])
	wantRefusal(t, "listed twice", f.refusals(), "listed twice")

	f, i = good()
	f.entries[i].Evidence = append(f.entries[i].Evidence, f.writeEvidence(evidenceReport, "r.json", []byte("{}")))
	wantRefusal(t, "two files", f.refusals(), "exactly one evidence file")

	// A used entry carries no evidence.
	f = newSumFixture(t, false)
	f.entries[0].Evidence = []evidenceRef{{Role: evidenceVerdict, Path: "x.json", SHA256: strings.Repeat("a", 64)}}
	wantRefusal(t, "used with evidence", f.refusals(), "is used and carries evidence")

	// ledger_ids are distinct across every entry.
	f = newSumFixture(t, false)
	i = f.addReplaced(instanceLogEntry{Reasons: []string{codeInstanceLost}, LedgerID: f.entries[0].LedgerID})
	wantRefusal(t, "dup ledger", f.refusals(), "every instance has its own ledger")
	_ = i
}

func TestEvidenceFilesOnDisk(t *testing.T) {
	f := newSumFixture(t, false)
	f.addReplacedByVerdict("A", 0, nil)
	l := f.writeLog()
	if err := loadEvidenceFiles(&l); err != nil {
		t.Fatal(err)
	}
	if rs := summaryChecks(f.ins, f.labels, l); len(rs) != 0 {
		t.Fatalf("refusals with evidence read from disk: %q", rs)
	}
	// A changed file no longer matches its logged hash.
	if err := os.WriteFile(filepath.Join(filepath.Dir(f.logPath), "ev-verdict.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	l2, _ := loadInstanceLog(f.logPath)
	if err := loadEvidenceFiles(&l2); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, "changed file", summaryChecks(f.ins, f.labels, l2), "hashes to")
	// A missing file is an error at read time.
	if err := os.Remove(filepath.Join(filepath.Dir(f.logPath), "ev-verdict.json")); err != nil {
		t.Fatal(err)
	}
	l3, _ := loadInstanceLog(f.logPath)
	if err := loadEvidenceFiles(&l3); err == nil {
		t.Error("a missing evidence file was not an error")
	}
	// A path that escapes is never read.
	l3.Entries[len(l3.Entries)-1].Evidence[0].Path = "../outside.json"
	if err := loadEvidenceFiles(&l3); err != nil {
		t.Errorf("an escaping path was read: %v", err)
	}
}

// Every registered F, anomaly and agent_result code, and every other class,
// agent code and side-dependent code, is refused by name.
func TestNeverAcceptableReplacementReasons(t *testing.T) {
	n := 0
	for code, info := range verdictReasons {
		switch info.Class {
		case classF, classAnomaly, classAgentResult:
			n++
			if p := replacedReasonProblem(code); !strings.Contains(p, "never acceptable") {
				t.Errorf("%s (%s): problem %q lacks \"never acceptable\"", code, info.Class, p)
			}
			if p := replacedReasonProblem(code + ": some detail"); !strings.Contains(p, "never acceptable") {
				t.Errorf("%s with detail: %q", code, p)
			}
		case classBlockFailure, classProtocol:
			if p := replacedReasonProblem(code); !strings.Contains(p, "never acceptable") {
				t.Errorf("%s (%s): %q", code, info.Class, p)
			}
		case classE:
			if p := replacedReasonProblem(code); p != "" {
				t.Errorf("E code %s refused: %s", code, p)
			}
		}
	}
	if n < 15 {
		t.Errorf("only %d F, anomaly and agent_result codes were exercised", n)
	}
	for code, cause := range fixedReasonCauses {
		if cause == causeAgent {
			if p := replacedReasonProblem(code); !strings.Contains(p, "never acceptable") {
				t.Errorf("agent code %s: %q", code, p)
			}
		}
	}
	for code := range sideDependentReasonCauses {
		if p := replacedReasonProblem(code); !strings.Contains(p, "never acceptable") {
			t.Errorf("side-dependent code %s: %q", code, p)
		}
	}
	if p := replacedReasonProblem("made_up"); p == "" || strings.Contains(p, "never acceptable") && !strings.Contains(p, "not a known") {
		t.Errorf("unknown code: %q", p)
	}
}

func TestReplacementCarriesCPUEvidence(t *testing.T) {
	budget := 3.0
	exceeds := func(v *overheadVerdict) {
		setVerdictCPU(v, 4, 3.5, 4.5, 4.5)
		v.CPUDelta.VerdictCode = verdictExceeds
	}
	// An unfavorable valid result with a lower bound above the budget makes the
	// setup "exceeds", whatever the used instances say.
	f := newSumFixture(t, false)
	f.addReplacedByVerdict("A", 0, exceeds)
	s, err := f.build()
	if err != nil {
		t.Fatal(err)
	}
	h := s.Setups[0].Headline
	if h.VerdictCode != verdictExceeds || !strings.Contains(h.Verdict, testReplacedID) {
		t.Errorf("headline %+v", h)
	}
	if s.Setups[1].Headline.VerdictCode != verdictWithin {
		t.Errorf("setup B %+v", s.Setups[1].Headline)
	}
	c := s.Replaced[0].Carried
	if c == nil || c.CPU == nil || c.CPU.CILow != 3.5 || !strings.Contains(s.summary(), "carried forward") || !strings.Contains(s.summary(), "CPU exceeds_budget") {
		t.Errorf("carried %+v\n%s", c, s.summary())
	}

	// Inconclusive (lower bound below the budget) blocks within.
	f = newSumFixture(t, false)
	f.addReplacedByVerdict("A", 0, func(v *overheadVerdict) {
		setVerdictCPU(v, 2, 1, 3.5, 3.5)
		v.CPUDelta.VerdictCode = verdictInconclusive
	})
	s, err = f.build()
	if err != nil || s.Setups[0].Headline.VerdictCode != verdictInconclusive {
		t.Fatalf("inconclusive replaced: %v %+v", err, s.Setups[0].Headline)
	}

	// A favorable replaced result is ignored.
	f = newSumFixture(t, false)
	f.addReplacedByVerdict("A", 0, func(v *overheadVerdict) { setVerdictCPU(v, 0.5, 0.1, 0.9, 0.9) })
	s, err = f.build()
	if err != nil || s.Setups[0].Headline.VerdictCode != verdictWithin || s.Replaced[0].Carried.CPU != nil || !strings.Contains(s.Replaced[0].Carried.CPUNote, "ignored") {
		t.Fatalf("favorable replaced: %v %+v %+v", err, s.Setups[0].Headline, s.Replaced[0].Carried)
	}

	// An insufficient result (too few blocks, no interval) is not a valid CPU section.
	f = newSumFixture(t, false)
	f.addReplacedByVerdict("A", 0, func(v *overheadVerdict) {
		v.CPUDelta.VerdictCode = verdictInsufficient
		v.CPUDelta.OnOff.Headline.Stats.N = 3
	})
	s, err = f.build()
	if err != nil || s.Setups[0].Headline.VerdictCode != verdictWithin || s.Replaced[0].Carried.CPU != nil {
		t.Fatalf("insufficient replaced: %v %+v", err, s.Setups[0].Headline)
	}
	_ = budget
}

func TestReplacementCarriesMemoryEvidence(t *testing.T) {
	f := newSumFixture(t, false)
	f.addReplacedByVerdict("A", 0, func(v *overheadVerdict) {
		v.Memory.MaxVmHWMBytes = 80 << 20
		v.Memory.Arms = []memoryArmRow{{Report: roleFixedOnOff, Block: 3, Status: blockValid, VmHWMBytes: 80 << 20}}
	})
	s, err := f.build()
	if err != nil {
		t.Fatal(err)
	}
	m := s.Setups[0].Memory
	if m.MaxVmHWM != 80<<20 || m.Within || s.Memory.VerdictCode != verdictExceeds || s.Memory.MaxVmHWMBytes != 80<<20 {
		t.Errorf("memory %+v overall %+v", m, s.Memory)
	}
	if !s.Replaced[0].Carried.MemoryOverBudget || !m.Instances[0].Carried {
		t.Errorf("carried %+v rows %+v", s.Replaced[0].Carried, m.Instances)
	}
	// Setup B is untouched.
	if !s.Setups[1].Memory.Within {
		t.Errorf("setup B %+v", s.Setups[1].Memory)
	}
	// Below the budget raises the max but is not over budget.
	f = newSumFixture(t, false)
	f.addReplacedByVerdict("A", 0, func(v *overheadVerdict) {
		v.Memory.MaxVmHWMBytes = 60 << 20
		v.Memory.Arms = []memoryArmRow{{Report: roleFixedOnOff, Block: 3, Status: blockValid, VmHWMBytes: 60 << 20}}
	})
	s, err = f.build()
	if err != nil || s.Setups[0].Memory.MaxVmHWM != 60<<20 || !s.Setups[0].Memory.Within || s.Replaced[0].Carried.MemoryOverBudget {
		t.Errorf("below budget: %v %+v", err, s.Setups[0].Memory)
	}
	if !memoryOverBudget(memoryTargetBytes, memoryTargetBytes) || memoryOverBudget(memoryTargetBytes-1, memoryTargetBytes) {
		t.Error("memoryOverBudget is not >= the budget")
	}
}

// unconfirm makes used verdict i a favorable result with the given F reason
// and, optionally, a too_few reason under role.
func unconfirm(f *sumFixture, i int, fCode, tooFewRole string) {
	v := &f.ins[i].V
	addReason(v, roleFixedOnOff, fCode+": x", true)
	if tooFewRole != "" {
		addReason(v, tooFewRole, codeTooFewValidBlocks+": x has 3 valid blocks", false)
	}
}

func TestCPUUnconfirmedRows(t *testing.T) {
	// A favorable verdict with an F reason qualifies.
	f := newSumFixture(t, true)
	unconfirm(f, 1, reasonSignFlip, "")
	if rs := f.refusals(); len(rs) != 0 {
		t.Fatalf("refused: %q", rs)
	}
	s, err := f.build()
	if err != nil {
		t.Fatal(err)
	}
	ss := s.Setups[0]
	if ss.Instances[1].Status != rowStatusCPUUnconfirmed || ss.Instances[0].Status != rowStatusPublishable || ss.Instances[1].UnconfirmedCodes[0] != reasonSignFlip {
		t.Errorf("rows %+v", ss.Instances)
	}
	if ss.Headline.VerdictCode != verdictInconclusive || !strings.Contains(ss.Headline.Verdict, f.ins[1].V.Host.InstanceID) || !strings.Contains(ss.Headline.Verdict, reasonSignFlip) {
		t.Errorf("headline %+v", ss.Headline)
	}
	if ss.Secondary != nil || ss.SecondaryOmittedReason == "" || ss.Throughput == nil || ss.Throughput.Pooled != nil || ss.Throughput.OmittedReason == "" {
		t.Errorf("secondary %+v %q throughput %+v", ss.Secondary, ss.SecondaryOmittedReason, ss.Throughput)
	}
	if len(ss.Memory.Instances) != 3 || len(ss.Loss) != 3 {
		t.Errorf("memory and loss rows %d %d", len(ss.Memory.Instances), len(ss.Loss))
	}
	if s.Setups[1].Secondary == nil || s.Setups[1].Headline.VerdictCode != verdictWithin {
		t.Errorf("setup B %+v", s.Setups[1])
	}
	if !strings.Contains(s.summary(), "cpu_unconfirmed") || !strings.Contains(s.summary(), "CPU random-effects estimate omitted") {
		t.Errorf("text:\n%s", s.summary())
	}

	// It never counts toward exceeds; a publishable row's lower bound does.
	f = newSumFixture(t, false)
	unconfirm(f, 1, reasonSignFlip, "")
	f.setCPU(2, 3.6, 3.2, 4.0, 4.1)
	s, err = f.build()
	if err != nil || s.Setups[0].Headline.VerdictCode != verdictExceeds {
		t.Errorf("exceeds from a publishable row: %v %+v", err, s.Setups[0].Headline)
	}

	// Never "below budget": an unconfirmed row's own bound is ignored, so it
	// cannot be what makes the max.
	f = newSumFixture(t, false)
	unconfirm(f, 0, reasonSignFlip, "")
	f.setCPU(0, 0.1, 0, 0.2, 0.3)
	f.setCPU(1, 0.5, 0.1, 0.9, 1.0)
	f.setCPU(2, 0.6, 0.1, 1.1, 1.2)
	s, _ = f.build()
	if h := s.Setups[0].Headline; h.VerdictCode != verdictInconclusive || h.MaxAdjustedCIHigh != 1.2 {
		t.Errorf("headline %+v", h)
	}

	// A fixed-role too_few plus an F code qualifies.
	for _, role := range []string{roleFixedOnOff, roleFixedAA} {
		f = newSumFixture(t, false)
		unconfirm(f, 0, reasonAAHalfWidth, role)
		if rs := f.refusals(); len(rs) != 0 {
			t.Errorf("fixed too_few (%s) plus F refused: %q", role, rs)
		}
	}
	// A closed-role too_few does not.
	f = newSumFixture(t, true)
	unconfirm(f, 0, reasonSignFlip, roleClosedOnOff)
	wantRefusal(t, "closed too_few", f.refusals(), "publishable is false")
	// too_few alone does not (no F reason).
	f = newSumFixture(t, false)
	addReason(&f.ins[0].V, roleFixedOnOff, codeTooFewValidBlocks+": x", false)
	wantRefusal(t, "too_few alone", f.refusals(), "publishable is false")
	// Another class of reason does not.
	for _, c := range []string{codeRoleSpent, codeSeedExplicit, codeAllowDirty} {
		f = newSumFixture(t, false)
		unconfirm(f, 0, reasonSignFlip, "")
		addReason(&f.ins[0].V, roleVerdict, c+": x", false)
		wantRefusal(t, c, f.refusals(), "publishable is false")
	}
	// An unpublishable memory, loss or throughput section does not qualify.
	f = newSumFixture(t, true)
	unconfirm(f, 0, reasonSignFlip, "")
	f.ins[0].V.Loss.Publishable = false
	wantRefusal(t, "loss", f.refusals(), "publishable is false")
	f = newSumFixture(t, true)
	unconfirm(f, 0, reasonSignFlip, "")
	f.ins[0].V.Throughput.Publishable = false
	wantRefusal(t, "throughput", f.refusals(), "publishable is false")
	f = newSumFixture(t, false)
	unconfirm(f, 0, reasonSignFlip, "")
	f.ins[0].V.Memory.Publishable = false
	wantRefusal(t, "memory", f.refusals(), "publishable is false")

	// A non-favorable verdict carrying system_delta_below_agent_cpu is refused,
	// not cpu_unconfirmed.
	f = newSumFixture(t, false)
	f.setCPU(0, 4, 3.5, 4.5, 4.5)
	f.ins[0].V.CPUDelta.VerdictCode = verdictExceeds
	addReason(&f.ins[0].V, roleFixedOnOff, reasonSystemBelowAgent+": x", true)
	wantRefusal(t, "system below agent, exceeds", f.refusals(), "publishable is false")
	// The same code on a favorable verdict qualifies.
	f = newSumFixture(t, false)
	unconfirm(f, 0, reasonSystemBelowAgent, "")
	if rs := f.refusals(); len(rs) != 0 {
		t.Errorf("favorable with system_delta_below_agent_cpu refused: %q", rs)
	}
	// An F code on a no-difference verdict whose adjusted bound is not below the
	// budget is not favorable.
	f = newSumFixture(t, false)
	f.setCPU(0, 1, -1, 2.9, 3.1)
	f.ins[0].V.CPUDelta.VerdictCode = verdictNoDiff
	addReason(&f.ins[0].V, roleFixedOnOff, reasonSignFlip+": x", true)
	wantRefusal(t, "no-difference above budget", f.refusals(), "publishable is false")
}

func TestQuotedBoundInSummary(t *testing.T) {
	f := newSumFixture(t, false)
	f.setCPU(0, 0.5, 0.1, 0.9, 1.0)
	f.setCPU(1, 0.6, 0.1, 1.1, 1.2)
	f.setCPU(2, 0.4, 0.0, 0.8, 1.1)
	// The crossover bound of instance 2 is larger than its t bound: it is the
	// quoted one, the decision still uses the t bound.
	xo := f.ins[2].V.CPUDelta.CrossoverCI
	xo.RateAdjustment += 0.7
	xo.AdjustedHigh += 0.7
	f.ins[2].V.CPUDelta.QuotedAdjustedHigh = ptr(xo.AdjustedHigh)
	s, err := f.build()
	if err != nil {
		t.Fatal(err)
	}
	h := s.Setups[0].Headline
	if h.MaxAdjustedCIHigh != 1.2 || h.MaxQuotedAdjustedHigh != xo.AdjustedHigh || s.Setups[0].Instances[2].QuotedAdjustedHigh != xo.AdjustedHigh || h.VerdictCode != verdictWithin {
		t.Errorf("headline %+v rows %+v", h, s.Setups[0].Instances)
	}
	if !strings.Contains(s.summary(), "quoted upper bound") {
		t.Error("the quoted bound is not in the text")
	}
	// A quoted bound that is not the larger of the two is refused.
	f.ins[2].V.CPUDelta.QuotedAdjustedHigh = ptr(1.1)
	wantRefusal(t, "quoted", f.refusals(), "quoted_adjusted_high")
	f.ins[2].V.CPUDelta.QuotedAdjustedHigh = nil
	wantRefusal(t, "quoted missing", f.refusals(), "quoted_adjusted_high")
}

func TestWithinRowRecheck(t *testing.T) {
	for _, c := range []struct {
		name string
		mut  func(c *headlineResult)
		want string
	}{
		{"crossover absent", func(c *headlineResult) { c.CrossoverCI = nil }, "crossover_ci is missing"},
		{"gate not applied", func(c *headlineResult) { c.CrossoverCI.GateApplied = false }, "crossover gate was not applied"},
		{"error", func(c *headlineResult) { c.CrossoverCI.Error = "too few" }, "has an error"},
		{"crossover bound at the budget", func(c *headlineResult) {
			c.CrossoverCI.RateAdjustment = 3 - c.CrossoverCI.High
			c.CrossoverCI.AdjustedHigh = 3
			c.QuotedAdjustedHigh = ptr(3.0)
		}, "crossover adjusted upper bound"},
	} {
		f := newSumFixture(t, false)
		c.mut(&f.ins[0].V.CPUDelta)
		wantRefusal(t, c.name, f.refusals(), c.want)
	}
}

func TestCrossoverRederivation(t *testing.T) {
	for _, c := range []struct {
		name string
		mut  func(x *crossoverCI)
		want string
	}{
		{"adjusted high differs", func(x *crossoverCI) { x.AdjustedHigh += 0.01 }, "crossover adjusted_high"},
		{"negative adjustment", func(x *crossoverCI) { x.RateAdjustment = -0.1; x.AdjustedHigh = x.High - 0.1 }, "crossover rate_adjustment_pct"},
		{"estimate differs", func(x *crossoverCI) { x.Estimate += 0.01 }, "crossover estimate"},
	} {
		f := newSumFixture(t, false)
		c.mut(f.ins[0].V.CPUDelta.CrossoverCI)
		wantRefusal(t, c.name, f.refusals(), c.want)
	}
	f := newSumFixture(t, false)
	f.ins[0].V.BlockFailures = nil
	wantRefusal(t, "no block_failures", f.refusals(), "no block_failures key")
	f = newSumFixture(t, false)
	f.ins[0].V.UnpublishableCoded = nil
	wantRefusal(t, "no unpublishable_coded", f.refusals(), "no unpublishable_coded key")
	// A verdict file without the keys is refused after loading, too.
	f = newSumFixture(t, false)
	raw, _ := os.ReadFile(f.ins[0].Path)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	delete(m, "block_failures")
	data, _ := json.Marshal(m)
	p := filepath.Join(t.TempDir(), "old.json")
	_ = os.WriteFile(p, data, 0o644)
	in, err := loadSummaryInput("A", p)
	if err != nil {
		t.Fatal(err)
	}
	f.ins[0] = in
	wantRefusal(t, "file without block_failures", f.refusals(), "no block_failures key")
}

func TestSummarySchemaVersion2(t *testing.T) {
	if summarySchemaVersion != 2 {
		t.Errorf("summarySchemaVersion = %d", summarySchemaVersion)
	}
	f := newSumFixture(t, false)
	s, err := f.build()
	if err != nil {
		t.Fatal(err)
	}
	if s.SchemaVersion != 2 {
		t.Errorf("schema_version = %d", s.SchemaVersion)
	}
}

func TestEvidencePathProblem(t *testing.T) {
	for p, bad := range map[string]bool{"a.json": false, "sub/a.json": false, "./a.json": false, "": true, "../a.json": true, "/a.json": true, "a/../../a.json": true} {
		if got := evidencePathProblem(p) != ""; got != bad {
			t.Errorf("evidencePathProblem(%q) = %v", p, got)
		}
	}
	if !slices.Equal(reasonCodes([]string{"a: x", " b ", "c"}), []string{"a", "b", "c"}) {
		t.Error("reasonCodes")
	}
}
