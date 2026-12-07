package main

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// sourceCodeConstants returns the value of every string constant named code* or
// reason* in the package's non-test sources.
func sourceCodeConstants(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, s := range gd.Specs {
				vs := s.(*ast.ValueSpec)
				for i, name := range vs.Names {
					if !strings.HasPrefix(name.Name, "code") && !strings.HasPrefix(name.Name, "reason") || i >= len(vs.Values) {
						continue
					}
					lit, ok := vs.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					v, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatal(err)
					}
					out[name.Name] = v
				}
			}
		}
	}
	return out
}

func TestEveryReasonCodeConstantIsRegistered(t *testing.T) {
	// Codes that are not verdict reasons: the block-level run codes (their cause
	// table is the registry for them), steal's exclusion label and the instance
	// log's infrastructure codes.
	notVerdictReasons := map[string]bool{codeStealOverLimit: true, codeInstanceLaunchFailed: true, codeInstanceLost: true, codeClaimRunIncomplete: true}
	consts := sourceCodeConstants(t)
	if len(consts) < 60 {
		t.Fatalf("the scan found only %d code constants", len(consts))
	}
	var names []string
	for n := range consts {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		code := consts[n]
		_, verdict := verdictReasons[code]
		_, fixed := fixedReasonCauses[code]
		side := sideDependentReasonCauses[code]
		if !verdict && !fixed && !side && !notVerdictReasons[code] {
			t.Errorf("%s = %q is neither a registered verdict reason, a block reason code, nor a known exception", n, code)
		}
		if verdict && notVerdictReasons[code] {
			t.Errorf("%q is registered and exempt", code)
		}
	}
	// Every registered code is a constant in the source, so the registry has no
	// stale entries.
	have := map[string]bool{}
	for _, c := range consts {
		have[c] = true
	}
	// The anomaly reasons are the verdict codes of the same name.
	have[verdictAnomalyNegative], have[verdictAnomalyPositiveTput] = true, true
	for code := range verdictReasons {
		if !have[code] {
			t.Errorf("registered code %q is not a constant in the source", code)
		}
	}
}

func TestRegistryClasses(t *testing.T) {
	want := map[string]string{
		// F
		reasonAAHalfWidth: classF, reasonSignFlip: classF, reasonSignFlipNA: classF,
		reasonSystemBelowAgent: classF, codeCrossoverDisagrees: classF, codeCrossoverUnavailable: classF,
		// anomaly
		reasonAnomalyNegativeCPU: classAnomaly, reasonAnomalyPositiveTP: classAnomaly,
		// agent_result
		codeLossRunMissing: classAgentResult, codeLossPointMissing: classAgentResult, codeLossPointAmbiguous: classAgentResult,
		codeLossUnexplained: classAgentResult, codeLossPointOffTarget: classAgentResult, codeLossRunRate: classAgentResult,
		codeLossRunDialErrors: classAgentResult, codeLossRunTWOverflow: classAgentResult, codeLossRunBPFStats: classAgentResult,
		codeLossToleranceNotSet: classAgentResult, codeLossGateFailed: classAgentResult,
		codeMemoryRecordMissing: classAgentResult, codeOnArmGateFailed: classAgentResult,
		codeAgentResidual: classAgentResult, codeAgentImpossible: classAgentResult, codeAgentHarmUnlisted: classAgentResult,
		codeGroundTruthMismatch: classAgentResult, codeAgentInputsMissing: classAgentResult, codeHostTCPRepair: classAgentResult,
		// E
		codeTooFewValidBlocks: classE, codeSysctlChanged: classE, codeTWBucketsBelowProtocol: classE,
		codeAAExcludesZero: classE, codeGateConstantsNotProtocol: classE, codeCalibrationNoW: classE,
		// block_failure
		codeAgentOrHarnessFailure: classBlockFailure,
		// protocol
		codeLedgerMissing: classProtocol, codeLedgerPathNotDefault: classProtocol, codeLedgerMachineIDInvalid: classProtocol,
		codeRoleSpent: classProtocol, codeRunWithoutEnd: classProtocol, codeOverlappingRuns: classProtocol,
		codeCalibrationOrder: classProtocol, codeBPFCostOrder: classProtocol, codeRoleNotReported: classProtocol, codeCalibrationMissing: classProtocol,
		codeClosedWNotCalibrated: classProtocol, codeSeedExplicit: classProtocol, codeSeedMethodMismatch: classProtocol,
		codeSeedNotDerived: classProtocol, codeMachineIDInvalid: classProtocol, codeLoadNotScope: classProtocol,
		codeBudgetNotScope: classProtocol, codeBlockStatusImproved: classProtocol, codeAllowDirty: classProtocol,
		codeProtocolNotPinned: classProtocol, codeAnalyzerRevisionMismatch: classProtocol,
		codeBPFCostCalibrationMissing: classProtocol, codeBPFCostCalibrationInvalid: classProtocol,
	}
	if len(want) != len(verdictReasons) {
		t.Errorf("the table has %d codes, the registry %d", len(want), len(verdictReasons))
	}
	for code, class := range want {
		if got, ok := verdictReasons[code]; !ok || got.Class != class {
			t.Errorf("%s: registered %+v, want class %s", code, got, class)
		}
	}
	// Every F code fires on favorable verdicts only, except the accounting check,
	// which fires on any verdict.
	for code, info := range verdictReasons {
		if info.Class != classF {
			if info.FavorableOnly {
				t.Errorf("%s: only an F code can be favorable-only", code)
			}
			continue
		}
		if info.FavorableOnly == (code == reasonSystemBelowAgent) {
			t.Errorf("%s: favorable-only is %v", code, info.FavorableOnly)
		}
	}
}

// host_tcp_repair is a finding about the host, not about how the run was set
// up, so no verdict may replace it: only E-class reasons can be set aside.
func TestHostTCPRepairIsAnAgentResultAndNotReplaceable(t *testing.T) {
	info, ok := verdictReasons[codeHostTCPRepair]
	if !ok || info.Class != classAgentResult {
		t.Errorf("registered %+v, want class %s", info, classAgentResult)
	}
	for _, agent := range []bool{true, false} {
		if got := reasonCause(codeHostTCPRepair, agent); got != causeAgent {
			t.Errorf("reasonCause(host_tcp_repair, %v) = %q, want agent", agent, got)
		}
	}
}

func TestLossCodesAreEnumeratedAndAgentResults(t *testing.T) {
	loss := []string{codeLossRunMissing, codeLossPointMissing, codeLossPointAmbiguous, codeLossUnexplained, codeLossPointOffTarget,
		codeLossRunRate, codeLossRunDialErrors, codeLossRunTWOverflow, codeLossRunBPFStats, codeLossToleranceNotSet, codeLossGateFailed}
	for _, c := range loss {
		if verdictReasons[c].Class != classAgentResult {
			t.Errorf("%s: %+v", c, verdictReasons[c])
		}
	}
	// No code is registered by prefix: every loss_* code in the registry is listed.
	for code := range verdictReasons {
		if !strings.HasPrefix(code, "loss_") {
			continue
		}
		found := false
		for _, c := range loss {
			found = found || c == code
		}
		if !found {
			t.Errorf("%s is registered but not in the enumerated loss codes", code)
		}
	}
	// The block-level loss gate is the agent's, with or without the agent present.
	for _, present := range []bool{true, false} {
		if reasonCause(codeLossGateFailed, present) != causeAgent {
			t.Errorf("loss_gate_failed, agent present %v: %s", present, reasonCause(codeLossGateFailed, present))
		}
	}
}

func TestParseReasonCode(t *testing.T) {
	for _, c := range []struct {
		in   string
		code string
		ok   bool
	}{
		{"too_few_valid_blocks: x", "too_few_valid_blocks", true},
		{"allow_dirty: --allow-dirty was given: local testing only", "allow_dirty", true},
		{"only 7 valid on-off blocks", "", false},
		{"A/A control CI excludes 0", "", false},
		{": no code", "", false},
		{"", "", false},
	} {
		if code, ok := parseReasonCode(c.in); code != c.code || ok != c.ok {
			t.Errorf("%q: %q %v", c.in, code, ok)
		}
	}
	cr := newCodedReason(roleFixedAA, "allow_dirty: --allow-dirty was given: x")
	if cr.Code != codeAllowDirty || cr.Class != classProtocol || cr.Role != roleFixedAA || cr.Detail != "--allow-dirty was given: x" {
		t.Errorf("%+v", cr)
	}
}

func TestUnregisteredReasonIsAnInternalError(t *testing.T) {
	good := []string{"allow_dirty: x"}
	if err := checkReasonList("s", good, codedFor(roleVerdict, good)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		texts []string
		coded []codedReason
		want  string
	}{
		{"unregistered", []string{"mystery_code: x"}, codedFor(roleVerdict, []string{"mystery_code: x"}), `unregistered code "mystery_code"`},
		{"uncoded text", []string{"only 7 valid on-off blocks"}, []codedReason{{Role: roleVerdict}}, "does not read"},
		{"count differs", good, nil, "1 reasons and 0 structured"},
		{"record differs", good, []codedReason{{Code: codeSysctlChanged, Class: classE, Role: roleVerdict}}, "is structured as"},
		{"unknown role", good, codedFor("somewhere", good), "unknown role"},
	} {
		if err := checkReasonList("s", c.texts, c.coded); err == nil || !strings.Contains(err.Error(), "internal error") || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}

	// buildOverheadVerdict ends with the check: with a code missing from the
	// registry, the verdict that raises it is an error and not a verdict.
	saved := verdictReasons[codeAllowDirty]
	delete(verdictReasons, codeAllowDirty)
	defer func() { verdictReasons[codeAllowDirty] = saved }()
	_, err := ohrVerdict(t, nil, nil, true)
	if err == nil || !strings.Contains(err.Error(), "internal error") || !strings.Contains(err.Error(), `unregistered code "allow_dirty"`) {
		t.Errorf("an unregistered code in a verdict: %v", err)
	}
}

// rolesOf returns the roles of the structured reasons with the given code, after
// checking each against its text.
func rolesOf(t *testing.T, texts []string, coded []codedReason, code string) []string {
	t.Helper()
	if len(texts) != len(coded) {
		t.Fatalf("%d reasons, %d structured", len(texts), len(coded))
	}
	roles := []string{}
	for i, c := range coded {
		if got, _ := parseReasonCode(texts[i]); got != c.Code {
			t.Errorf("reason %d reads %q, is structured as %q", i, texts[i], c.Code)
		}
		if c.Code == code {
			roles = append(roles, c.Role)
		}
	}
	return roles
}

func wantRoles(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("%s: roles %v, want %v", what, got, want)
	}
}

func TestReasonsCarryTheRoleOfTheirInput(t *testing.T) {
	// too_few_valid_blocks from a closed input is told apart from a fixed one.
	fo, fa := ohrFixedPair(t, nil, nil)
	closedOn := ohrReport(overheadOnOff, "closed:64", ohrOnDeltas, make([]float64, 10))
	ohrFewValid(&closedOn, 3)
	co := ohrWrite(t, closedOn, nil)
	ca := ohrWrite(t, ohrReport(overheadAA, "closed:64", ohrAADeltas, make([]float64, 10)), nil)
	v, err := ohrBuild(t, fo, fa, &co, &ca, ohrCal(t, 64), 3, false)
	if err != nil {
		t.Fatal(err)
	}
	wantRoles(t, "closed, verdict level", rolesOf(t, v.Unpublishable, v.UnpublishableCoded, codeTooFewValidBlocks), roleClosedOnOff)
	tp := v.Throughput
	wantRoles(t, "closed, throughput", rolesOf(t, tp.Unpublishable, tp.UnpublishableCoded, codeTooFewValidBlocks), roleClosedOnOff)
	wantRoles(t, "closed, fixed section", rolesOf(t, v.CPUDelta.Unpublishable, v.CPUDelta.UnpublishableCoded, codeTooFewValidBlocks))
	for _, c := range tp.UnpublishableCoded {
		if c.Code == codeTooFewValidBlocks && (c.Class != classE || c.Detail == "") {
			t.Errorf("%+v", c)
		}
	}

	// And a fixed one.
	v, err = ohrVerdict(t, func(r *overheadReport) { ohrFewValid(r, 6) }, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	wantRoles(t, "fixed, verdict level", rolesOf(t, v.Unpublishable, v.UnpublishableCoded, codeTooFewValidBlocks), roleFixedOnOff)
	wantRoles(t, "fixed, fixed section", rolesOf(t, v.CPUDelta.Unpublishable, v.CPUDelta.UnpublishableCoded, codeTooFewValidBlocks), roleFixedOnOff)

	// An A/A whose CI excludes 0 is the A/A input's.
	v, err = ohrVerdict(t, nil, func(r *overheadReport) {
		*r = ohrReport(overheadAA, "fixed:1000", []float64{1.0, 1.1, 0.9, 1.05, 0.95, 1.0, 1.02, 0.98, 1.0, 1.0}, nil)
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	wantRoles(t, "aa_ci_excludes_zero", rolesOf(t, v.CPUDelta.Unpublishable, v.CPUDelta.UnpublishableCoded, codeAAExcludesZero), roleFixedAA)

	// Input-level findings carry their input: a seed given on the command line
	// for the A/A, a sysctl that changed during the on-off run.
	v, err = ohrVerdict(t, func(r *overheadReport) { r.Provenance.Host.TCPMaxTWBucketsEnd = "262144" },
		func(r *overheadReport) { r.SeedSource = seedExplicit }, false)
	if err != nil {
		t.Fatal(err)
	}
	wantRoles(t, "sysctl_changed", rolesOf(t, v.Unpublishable, v.UnpublishableCoded, codeSysctlChanged), roleFixedOnOff)
	wantRoles(t, "seed_explicit", rolesOf(t, v.Unpublishable, v.UnpublishableCoded, codeSeedExplicit), roleFixedAA)

	// Verdict-level findings: --allow-dirty and a missing ledger.
	v, err = ohrVerdict(t, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	wantRoles(t, "allow_dirty", rolesOf(t, v.Unpublishable, v.UnpublishableCoded, codeAllowDirty), roleVerdict)
	for _, c := range v.UnpublishableCoded {
		if c.Code == codeAllowDirty && (c.Class != classProtocol || !strings.HasPrefix(c.Detail, "--allow-dirty was given")) {
			t.Errorf("%+v", c)
		}
	}
	on, aa := ohrFixedPair(t, nil, nil)
	v, err = buildOverheadVerdict(on, aa, nil, nil, nil, ohrLossDefault(t), ohrCostDefault(t), nil, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	wantRoles(t, "ledger_missing", rolesOf(t, v.Unpublishable, v.UnpublishableCoded, codeLedgerMissing), roleVerdict)

	// The loss section's reasons are the loss run's, the memory section's the
	// on-off input's.
	v, err = ohrBuildLoss(t, on, aa, nil, nil, nil, nil, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	wantRoles(t, "loss_run_missing", rolesOf(t, v.Loss.Unpublishable, v.Loss.UnpublishableCoded, codeLossRunMissing), roleLossRun)
	v, err = ohrVerdict(t, func(r *overheadReport) { ohrOnArm(r, 2).VmHWMBytes = 0 }, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	wantRoles(t, "memory_record_missing", rolesOf(t, v.Memory.Unpublishable, v.Memory.UnpublishableCoded, codeMemoryRecordMissing), roleFixedOnOff)
}

func TestLedgerFindingsCarryTheSubjectsRole(t *testing.T) {
	var f ledgerFindings
	f.unpublishable(codeOverlappingRuns, "x")
	f.unpublishableFor(roleFixedAA, codeRoleSpent, "y")
	if len(f.Unpublishable) != 2 || len(f.Roles) != 2 || f.Roles[0] != roleVerdict || f.Roles[1] != roleFixedAA ||
		f.Unpublishable[1] != "role_spent: y" {
		t.Errorf("%+v", f)
	}
}

func TestOnArmGateFailedIsCodedAndKeepsItsDetail(t *testing.T) {
	a := reportAnalysis{Valid: 10, LossFailures: []string{"block 4: pipeline_residual 3 != 0", "block 4: hook_gap 2 > 0"}, Path: "x"}
	out := gateReasons(a, a, roleFixedOnOff, roleFixedAA)
	var texts []string
	for _, c := range out.coded {
		if c.Code == codeOnArmGateFailed {
			texts = append(texts, c.Detail)
			if c.Role != roleFixedOnOff || c.Class != classAgentResult {
				t.Errorf("%+v", c)
			}
		}
	}
	if len(texts) != 2 || texts[0] != "block 4: pipeline_residual 3 != 0" || texts[1] != "block 4: hook_gap 2 > 0" {
		t.Errorf("%v %+v", out.texts, out.coded)
	}
}

func TestBlockFailuresListAgentAndHarnessReasons(t *testing.T) {
	rep := ohrExtendedOnOff(2)
	ohrExcludeEnv(&rep, 2) // an environment exclusion is not a failure
	onArm := ohrArmByLabel(&rep, 10, "on")
	onArm.InvalidReasons = []invalidReason{{Code: codeDaemonStart, Arm: "on", AgentPresent: true, Cause: causeAgent, Detail: "exec failed"}}
	rep.Blocks[10].Status = blockInvalid
	offArm := ohrArmByLabel(&rep, 11, "off")
	offArm.InvalidReasons = []invalidReason{{Code: codeAgentAppeared, Arm: "off", Cause: causeAgent, Detail: "pathpulse running"}}
	rep.Blocks[11].Status = blockInvalid
	rep.tally()
	aaRep := ohrAAReport(12)
	ohrArmByLabel(&aaRep, 4, "b").InvalidReasons = []invalidReason{{Code: codeSystemCPU, Arm: "b", Cause: causeHarness, Detail: "read failed"}}
	aaRep.Blocks[4].Status = blockInvalid
	aaRep.tally()
	on, aa := ohrWrite(t, rep, nil), ohrWrite(t, aaRep, nil)
	v, err := ohrBuild(t, on, aa, nil, nil, nil, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	want := []blockFailure{
		{Role: roleFixedOnOff, Block: 10, Arm: "on", AgentPresent: true, Code: codeDaemonStart, Cause: causeAgent},
		{Role: roleFixedOnOff, Block: 11, Arm: "off", AgentPresent: false, Code: codeAgentAppeared, Cause: causeAgent},
		{Role: roleFixedAA, Block: 4, Arm: "b", AgentPresent: false, Code: codeSystemCPU, Cause: causeHarness},
	}
	if len(v.BlockFailures) != len(want) {
		t.Fatalf("block failures %+v", v.BlockFailures)
	}
	for i, w := range want {
		if v.BlockFailures[i] != w {
			t.Errorf("failure %d: %+v, want %+v", i, v.BlockFailures[i], w)
		}
	}
	// One agent_or_harness_failure reason per failure.
	n := 0
	for _, c := range v.UnpublishableCoded {
		if c.Code == codeAgentOrHarnessFailure {
			n++
			if c.Class != classBlockFailure {
				t.Errorf("%+v", c)
			}
		}
	}
	if n != 3 {
		t.Errorf("%d agent_or_harness_failure reasons", n)
	}
}

func TestBlockFailuresIsAlwaysWritten(t *testing.T) {
	v, err := ohrVerdict(t, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if v.BlockFailures == nil || len(v.BlockFailures) != 0 {
		t.Fatalf("%#v", v.BlockFailures)
	}
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if string(m["block_failures"]) != "[]" {
		t.Errorf("block_failures is %s", m["block_failures"])
	}
	for _, k := range []string{"unpublishable_coded", "memory", "loss_at_fixed_load", "cpu_delta_at_fixed_load"} {
		if _, ok := m[k]; !ok {
			t.Errorf("verdict lacks %q", k)
		}
	}
	var cpu map[string]json.RawMessage
	if err := json.Unmarshal(m["cpu_delta_at_fixed_load"], &cpu); err != nil {
		t.Fatal(err)
	}
	if string(cpu["unpublishable_coded"]) != "[]" {
		t.Errorf("cpu unpublishable_coded is %s", cpu["unpublishable_coded"])
	}
}

func TestUnavailableRecursionOnAnOnArmFailsClosed(t *testing.T) {
	v, err := ohrVerdict(t, func(r *overheadReport) { ohrOnArm(r, 3).Recursion = recursionResult{} }, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if v.Publishable || v.CPUDelta.OnOff.Invalid != 1 {
		t.Fatalf("publishable %v invalid %d", v.Publishable, v.CPUDelta.OnOff.Invalid)
	}
	want := blockFailure{Role: roleFixedOnOff, Block: 3, Arm: "on", AgentPresent: true, Code: codeAgentInputsMissing, Cause: causeAgent}
	if len(v.BlockFailures) != 1 || v.BlockFailures[0] != want {
		t.Errorf("block failures %+v, want %+v", v.BlockFailures, want)
	}
	if !hasReason(v.Unpublishable, "block 3 arm on: "+codeAgentInputsMissing+" (agent)") {
		t.Errorf("reasons %v", v.Unpublishable)
	}

	// An arm that already failed on the agent's side, with no counters because
	// the metrics read failed, is not blamed twice.
	v, err = ohrVerdict(t, func(r *overheadReport) {
		a := ohrArmByLabel(r, 3, "on")
		a.Agent.Recursion = recursionResult{}
		a.InvalidReasons = []invalidReason{{Code: codePostMetrics, Arm: "on", AgentPresent: true, Cause: causeAgent, Detail: "timeout"}}
		r.Blocks[3].Status = blockInvalid
		r.tally()
	}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.BlockFailures) != 1 || v.BlockFailures[0].Code != codePostMetrics {
		t.Errorf("block failures %+v", v.BlockFailures)
	}

	// Counters that are there and show misses still fail the loss gate.
	v, err = ohrVerdict(t, func(r *overheadReport) {
		ohrOnArm(r, 3).Recursion = recursionResult{Available: true, MissesConnectEntry: 2}
	}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.BlockFailures) != 1 || v.BlockFailures[0].Code != codeAgentHarmUnlisted || v.BlockFailures[0].Cause != causeAgent {
		t.Errorf("block failures %+v", v.BlockFailures)
	}
}
