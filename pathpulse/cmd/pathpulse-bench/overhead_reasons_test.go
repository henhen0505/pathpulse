package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// allReasonCodes lists every code constant; TestReasonCodeTableIsComplete
// checks it against the constants declared in overhead_reasons.go.
var allReasonCodes = []string{
	codeSettleRead, codeSettleLimit, codeTempDir, codeFreeAddr, codeListener, codeLoadCreate,
	codeWindowReadSystem, codeWindowReadSelf, codeWindowReadAgent, codeTWEndRead, codeNotSaturated,
	codeDaemonStart, codeDaemonIdentity, codeAgentAppeared, codeDrainError, codeDrainUnstable,
	codePostMetrics, codeVMStatusRead, codeDaemonUncleanExit, codeTreatmentCheckError,
	codeTreatmentCheckFailed, codeLossCompute, codeSystemCPU, codeProcessCPU,
	codeGeneratorCountsDecreased, codeGeneratorCountsInconsistent, codeRateOffTarget,
	codeDialErrors, codeCPUUsPerSuccess, codeLoadNotDrained, codeGateInputsMissing, codeTWOverflow,
	codeLossGateFailed, codeAgentResidual, codeAgentImpossible, codeAgentHarmUnlisted, codeGroundTruthMismatch,
	codeAgentInputsMissing, codeHostTCPRepair,
}

func hasCoded(rs []invalidReason, code, cause string) bool {
	for _, r := range rs {
		if r.Code == code && r.Cause == cause {
			return true
		}
	}
	return false
}

func requireReason(t *testing.T, rs []invalidReason, code, cause string) {
	t.Helper()
	if !hasCoded(rs, code, cause) {
		t.Errorf("reasons %+v lack code %q with cause %q", rs, code, cause)
	}
}

func TestReasonCodeTableIsComplete(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "overhead_reasons.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	declared := map[string]bool{} // constant name -> seen
	values := map[string]string{}
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, sp := range gd.Specs {
			vs := sp.(*ast.ValueSpec)
			for i, n := range vs.Names {
				if strings.HasPrefix(n.Name, "code") {
					declared[n.Name] = true
					values[n.Name] = vs.Values[i].(*ast.BasicLit).Value
				}
			}
		}
	}
	if len(declared) != len(allReasonCodes) {
		t.Errorf("%d code constants declared, %d listed in allReasonCodes", len(declared), len(allReasonCodes))
	}
	seen := map[string]bool{}
	for _, c := range allReasonCodes {
		if seen[c] {
			t.Errorf("code %q listed twice", c)
		}
		seen[c] = true
		_, fixed := fixedReasonCauses[c]
		if fixed == sideDependentReasonCauses[c] {
			t.Errorf("code %q must be in exactly one of the fixed and side-dependent tables", c)
		}
	}
	for _, v := range values {
		if !seen[strings.Trim(v, `"`)] {
			t.Errorf("constant value %s is not in allReasonCodes", v)
		}
	}
	if len(fixedReasonCauses)+len(sideDependentReasonCauses) != len(allReasonCodes) {
		t.Errorf("tables hold %d codes, want %d", len(fixedReasonCauses)+len(sideDependentReasonCauses), len(allReasonCodes))
	}
}

func TestReasonCauseTable(t *testing.T) {
	want := map[string]string{
		codeSettleRead: causeEnvironment, codeSettleLimit: causeEnvironment, codeTempDir: causeEnvironment,
		codeFreeAddr: causeEnvironment, codeListener: causeEnvironment, codeLoadCreate: causeEnvironment,
		codeWindowReadSystem: causeEnvironment, codeWindowReadSelf: causeEnvironment,
		codeTWEndRead: causeEnvironment, codeNotSaturated: causeEnvironment,
		codeDaemonStart: causeAgent, codeDaemonIdentity: causeAgent, codeWindowReadAgent: causeAgent,
		codeAgentAppeared: causeAgent, codeDrainError: causeAgent, codeDrainUnstable: causeAgent,
		codePostMetrics: causeAgent, codeVMStatusRead: causeAgent, codeDaemonUncleanExit: causeAgent,
		codeTreatmentCheckError: causeAgent, codeTreatmentCheckFailed: causeAgent, codeLossCompute: causeAgent,
		codeSystemCPU: causeHarness, codeProcessCPU: causeHarness,
		codeGeneratorCountsDecreased: causeHarness, codeGeneratorCountsInconsistent: causeHarness,
		codeGateInputsMissing: causeHarness, codeLossGateFailed: causeAgent,
		codeAgentResidual: causeAgent, codeAgentImpossible: causeAgent, codeAgentHarmUnlisted: causeAgent,
		codeGroundTruthMismatch: causeAgent, codeAgentInputsMissing: causeAgent, codeHostTCPRepair: causeAgent,
	}
	for code, cause := range want {
		for _, agent := range []bool{true, false} {
			if got := reasonCause(code, agent); got != cause {
				t.Errorf("reasonCause(%q, %v) = %q, want %q", code, agent, got, cause)
			}
		}
	}
}

func TestUnknownReasonCodeIsHarness(t *testing.T) {
	for _, agent := range []bool{true, false} {
		for _, code := range []string{"", "made_up", "SETTLE_LIMIT", "settle_limit "} {
			if got := reasonCause(code, agent); got != causeHarness {
				t.Errorf("reasonCause(%q, %v) = %q, want harness", code, agent, got)
			}
		}
	}
}

func TestSideDependentReasonCodesSplitByAgentPresent(t *testing.T) {
	for _, code := range []string{codeRateOffTarget, codeDialErrors, codeCPUUsPerSuccess, codeLoadNotDrained, codeTWOverflow} {
		if got := reasonCause(code, true); got != causeAgent {
			t.Errorf("reasonCause(%q, true) = %q, want agent", code, got)
		}
		if got := reasonCause(code, false); got != causeEnvironment {
			t.Errorf("reasonCause(%q, false) = %q, want environment", code, got)
		}
	}
}

func TestInvalidateRecordsStructuredReason(t *testing.T) {
	a := armResult{Label: "on", AgentPresent: true}
	a.invalidate(codeLoadNotDrained, "still running after %d s", 5)
	want := invalidReason{Code: codeLoadNotDrained, Arm: "on", AgentPresent: true, Cause: causeAgent, Detail: "still running after 5 s"}
	if len(a.InvalidReasons) != 1 || a.InvalidReasons[0] != want {
		t.Errorf("reasons = %+v, want %+v", a.InvalidReasons, want)
	}
	b := armResult{Label: "off"}
	b.invalidate(codeLoadNotDrained, "x")
	if b.InvalidReasons[0].Cause != causeEnvironment || b.InvalidReasons[0].Arm != "off" || b.InvalidReasons[0].AgentPresent {
		t.Errorf("off arm reason = %+v", b.InvalidReasons[0])
	}
}

// TestInvalidateCallsUseCodeConstants fails if any invalidate or ctxFail call
// passes anything but a code constant as its first argument, so a free-text
// code cannot slip past the cause table.
func TestInvalidateCallsUseCodeConstants(t *testing.T) {
	fset := token.NewFileSet()
	rf, err := parser.ParseFile(fset, "overhead_reasons.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	consts := map[string]bool{}
	for _, d := range rf.Decls {
		if gd, ok := d.(*ast.GenDecl); ok && gd.Tok == token.CONST {
			for _, sp := range gd.Specs {
				for _, n := range sp.(*ast.ValueSpec).Names {
					if strings.HasPrefix(n.Name, "code") {
						consts[n.Name] = true
					}
				}
			}
		}
	}

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			var fn string
			switch x := call.Fun.(type) {
			case *ast.SelectorExpr:
				fn = x.Sel.Name
			case *ast.Ident:
				fn = x.Name
			}
			if fn != "invalidate" && fn != "ctxFail" {
				return true
			}
			// ctxFail forwards its code parameter, and the window reads pass the
			// code the read closure returned (itself one of the constants).
			if name == "overhead.go" && len(call.Args) > 0 {
				if id, ok := call.Args[0].(*ast.Ident); ok && id.Name == "code" {
					return true
				}
			}
			calls++
			pos := fset.Position(call.Pos())
			if len(call.Args) == 0 {
				t.Errorf("%s: %s call has no arguments", pos, fn)
				return true
			}
			if id, ok := call.Args[0].(*ast.Ident); !ok || !consts[id.Name] {
				t.Errorf("%s: first argument of %s is not a code constant", pos, fn)
			}
			return true
		})
	}
	if calls < 20 {
		t.Errorf("found only %d invalidate/ctxFail calls; the scan is not seeing the call sites", calls)
	}
}

func armWith(label string, agent bool, reasons ...invalidReason) armResult {
	return armResult{Label: label, AgentPresent: agent, InvalidReasons: reasons}
}

func reasonOf(code string, a armResult) invalidReason {
	return newInvalidReason(code, &a, "test")
}

func TestClassifyBlockByCause(t *testing.T) {
	off := armWith("off", false)
	on := armWith("on", true)
	envReason := reasonOf(codeSettleLimit, off)
	agentReason := reasonOf(codeDaemonUncleanExit, on)
	harnessReason := reasonOf(codeSystemCPU, off)

	with := func(a armResult, rs ...invalidReason) armResult {
		a.InvalidReasons = rs
		return a
	}
	tests := []struct {
		name string
		arms []armResult
		want string
	}{
		{"no reasons", []armResult{off, on}, blockValid},
		{"all environment", []armResult{with(off, envReason, reasonOf(codeNotSaturated, off))}, blockExcludedEnvironment},
		{"side-dependent on the off arm is environment", []armResult{with(off, reasonOf(codeLoadNotDrained, off))}, blockExcludedEnvironment},
		{"agent reason", []armResult{with(on, agentReason)}, blockInvalid},
		{"side-dependent on the on arm is agent", []armResult{with(on, reasonOf(codeLoadNotDrained, on))}, blockInvalid},
		{"harness reason", []armResult{with(off, harnessReason)}, blockInvalid},
		{"environment plus agent", []armResult{with(off, envReason), with(on, agentReason)}, blockInvalid},
		{"environment plus harness", []armResult{with(off, envReason, harnessReason)}, blockInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, _ := classifyBlock(tt.arms, 5); got != tt.want {
				t.Errorf("status = %s, want %s", got, tt.want)
			}
		})
	}

	steal := off
	steal.System = &sysCPU{StealPctOfTotal: 9}
	if got, _ := classifyBlock([]armResult{steal, on}, 5); got != blockExcludedSteal {
		t.Errorf("steal over the limit = %s, want excluded_steal", got)
	}
	// An agent-caused reason outranks steal: the failure must not be hidden.
	steal.InvalidReasons = []invalidReason{reasonOf(codeDaemonUncleanExit, on)}
	if got, _ := classifyBlock([]armResult{steal, on}, 5); got != blockInvalid {
		t.Errorf("steal plus an agent reason = %s, want invalid", got)
	}
}
