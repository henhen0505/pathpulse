package main

// overhead-summary: combines per-instance overhead verdicts into one headline
// per kernel setup.
//
// The protocol is one or more kernel setups, each measured on
// protocolInstancesPerSetup fresh instances with one boot (one verdict) per
// instance. The headline per setup is an intersection-union over its
// instances: "within budget" only if every instance's adjusted upper bound is
// below the budget. With more than one setup, each setup's headline is
// reported separately.
//
// Every refusal is collected and reported together; nothing is summarized
// unless all of them pass. The instance log is the off-box record of every
// instance launched for a claim run: it is what stops an instance with an
// unwanted result from being quietly replaced.

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"
)

// protocolInstancesPerSetup is the number of fresh instances per kernel setup.
// It is a protocol constant, deliberately not a flag.
const protocolInstancesPerSetup = 2

// summarySchemaVersion is the schema of the summary JSON. Version 3 adds the
// skipped-work bound label of a carried result and of the setup's maximum
// adjusted upper bound. Version 4 adds the counted-harm rows of every on arm
// and loss repeat, used and replaced instances alike (agent_counted_harm).
// Version 5 reads verdict schema 8 and names the instance rows' bound
// skipped_work_bound_pct and the setup's mean of it
// secondary_mean_skipped_work_bound_pct.
const summarySchemaVersion = 5

// summaryNote is printed with every summary and recorded in it.
const summaryNote = "One headline per setup, an intersection-union over its instances: within budget only if every instance's adjusted upper bound is below the budget. With more than one setup, each headline is reported separately."

// secondaryLabel marks the random-effects estimate wherever it appears.
const secondaryLabel = "secondary; never the headline"

// secondaryMinK is the fewest instances at which the random-effects estimate
// says something about the spread between them. Below it the text summary
// labels the estimate uninformative: two means leave 1 df.
const secondaryMinK = 3

// Roles in the summary's inputs[].
const roleInstanceLog = "instance-log"

// Instance outcomes.
const (
	outcomeUsed     = "used"
	outcomeReplaced = "replaced"
)

// anomalyReasonPrefix starts every anomaly code. An instance whose result was
// an anomaly is never replaceable: the anomaly is a finding.
const anomalyReasonPrefix = "anomaly_"

// instanceLogEntry is one line of the instance log, a JSONL file kept off the
// benchmark machines (on the operator's PC, in git). One entry per instance
// launched for a claim run, appended before the first run on it:
//
//	{"instance_id":"i-0123456789abcdef0","setup":"A","launched_at":"2026-11-20T09:00:00Z","outcome":"used"}
//
// instance_id matches ^i-[0-9a-f]{8,17}$. setup is the label used in
// overhead-summary's --setup. launched_at is RFC3339. ledger_id is the 32-hex
// id of the instance's run ledger header; it is filled in right after the
// instance's first run and is required for a "used" entry (the summary checks
// it against the verdict). outcome is "used" (the instance's verdict is in the
// summary) or "replaced" (the instance was dropped and a fresh one launched).
// A replaced entry needs reasons, each a bare code or "code: detail", from a
// closed set: instance_launch_failed, instance_lost, or a run reason code whose
// cause is always environment or harness. Unknown, agent-caused,
// side-dependent and anomaly codes are refused. A replaced instance has no
// verdict in the summary. evidence is a list of {"role":"verdict|ledger|report|
// aws_record","path":"...","sha256":"<64 hex>"}; each path is relative to the
// log's directory and may not leave it, and every file's hash must equal its
// sha256. ledger_ids must be distinct across all entries.
// Unknown fields are refused, so a typo is not silently ignored.
type instanceLogEntry struct {
	InstanceID string   `json:"instance_id"`
	Setup      string   `json:"setup"`
	LaunchedAt string   `json:"launched_at"`
	LedgerID   string   `json:"ledger_id,omitempty"`
	Outcome    string   `json:"outcome"`
	Reasons    []string `json:"reasons,omitempty"`
	// Evidence supports a replacement; see overhead_summary_evidence.go. A used
	// entry carries none.
	Evidence []evidenceRef `json:"evidence,omitempty"`

	line int // 1-based line in the file, for messages
}

// instanceLogInput is a loaded instance log.
type instanceLogInput struct {
	Path    string
	Raw     []byte
	Entries []instanceLogEntry
	// Files holds the evidence files read, by cleaned path relative to the log's
	// directory (see loadEvidenceFiles).
	Files map[string][]byte
}

func loadInstanceLog(path string) (instanceLogInput, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return instanceLogInput{}, fmt.Errorf("read instance log %s: %w", path, err)
	}
	in := instanceLogInput{Path: path, Raw: raw}
	for i, line := range bytes.Split(raw, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var e instanceLogEntry
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&e); err != nil {
			return instanceLogInput{}, fmt.Errorf("instance log %s line %d: %w", path, i+1, err)
		}
		if dec.More() {
			return instanceLogInput{}, fmt.Errorf("instance log %s line %d: more than one JSON value on the line", path, i+1)
		}
		e.line = i + 1
		in.Entries = append(in.Entries, e)
	}
	if len(in.Entries) == 0 {
		return instanceLogInput{}, fmt.Errorf("instance log %s has no entries", path)
	}
	return in, nil
}

// setupSpec is one --setup argument: a label and its verdict files.
type setupSpec struct {
	Label string
	Paths []string
}

// setupFlags collects repeated --setup LABEL=a.json,b.json values.
type setupFlags []setupSpec

func (f *setupFlags) String() string { return fmt.Sprint(*f) }

func (f *setupFlags) Set(v string) error {
	label, list, ok := strings.Cut(v, "=")
	label = strings.TrimSpace(label)
	if !ok || label == "" || strings.ContainsAny(label, " \t,") {
		return fmt.Errorf("--setup %q: want LABEL=verdict1.json,verdict2.json,...", v)
	}
	for _, s := range *f {
		if s.Label == label {
			return fmt.Errorf("--setup label %q given twice", label)
		}
	}
	spec := setupSpec{Label: label}
	for _, p := range strings.Split(list, ",") {
		if p = strings.TrimSpace(p); p == "" {
			return fmt.Errorf("--setup %q: empty verdict path", v)
		}
		spec.Paths = append(spec.Paths, p)
	}
	*f = append(*f, spec)
	return nil
}

// summaryInput is one loaded verdict and the setup it was given under.
type summaryInput struct {
	Setup string
	Path  string
	Raw   []byte
	V     overheadVerdict
}

// loadSummaryInput reads a verdict, refusing any other verdict schema.
func loadSummaryInput(setup, path string) (summaryInput, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return summaryInput{}, fmt.Errorf("read verdict %s: %w", path, err)
	}
	if err := probeSchemaVersion(path, raw, verdictSchemaVersion); err != nil {
		return summaryInput{}, err
	}
	in := summaryInput{Setup: setup, Path: path, Raw: raw}
	if err := json.Unmarshal(raw, &in.V); err != nil {
		return summaryInput{}, fmt.Errorf("decode verdict %s: %w", path, err)
	}
	if in.V.SchemaVersion != verdictSchemaVersion {
		return summaryInput{}, fmt.Errorf("%s: schema_version %d, this tool reads %d only", path, in.V.SchemaVersion, verdictSchemaVersion)
	}
	return in, nil
}

// refusalList collects refusals so they are all reported at once.
type refusalList []string

func (r *refusalList) add(format string, args ...any) {
	*r = append(*r, fmt.Sprintf(format, args...))
}

func isFinite(x float64) bool { return !math.IsNaN(x) && !math.IsInf(x, 0) }

// hostDiffs lists the fields on which two host blocks differ, comparing only
// what must be identical across ALL verdicts. Per-instance identity (boot,
// machine, instance, ledger) and the per-setup kernel fields are checked
// elsewhere; the seeds are per boot by design; the closed W may differ (the
// throughput pooling handles that) and so may the load string that carries it.
func hostDiffs(a, b verdictHost) []string {
	norm := func(h verdictHost) verdictHost {
		h.BootID, h.MachineID, h.InstanceID, h.LedgerID = "", "", "", ""
		h.KernelRelease, h.PreemptMode = "", ""
		h.ConfigHZ, h.ConfigIRQTimeAccounting, h.ConfigVirtCPUAccountingGen, h.ConfigNoHZFull, h.NoHZFull = "", "", "", "", ""
		h.ConfigPreemptRCU, h.ConfigPreemptDynamic, h.ConfigPreemptLazy = "", "", ""
		h.Fixed.Seed, h.Fixed.SeedSource = 0, ""
		if h.Closed != nil {
			c := *h.Closed
			c.Seed, c.SeedSource, c.ClosedW, c.Load = 0, "", 0, loadClosed
			h.Closed = &c
		}
		return h
	}
	var out []string
	diffValues("host", reflect.ValueOf(norm(a)), reflect.ValueOf(norm(b)), &out)
	return out
}

// diffValues walks two values of one type and appends "path: x vs y" for each
// leaf that differs, naming fields by their JSON names.
func diffValues(path string, a, b reflect.Value, out *[]string) {
	switch a.Kind() {
	case reflect.Struct:
		for i := 0; i < a.NumField(); i++ {
			f := a.Type().Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "" || name == "-" {
				name = f.Name
			}
			diffValues(path+"."+name, a.Field(i), b.Field(i), out)
		}
	case reflect.Pointer:
		switch {
		case a.IsNil() && b.IsNil():
		case a.IsNil() || b.IsNil():
			*out = append(*out, fmt.Sprintf("%s: %s vs %s", path, showValue(a), showValue(b)))
		default:
			diffValues(path, a.Elem(), b.Elem(), out)
		}
	default:
		if !reflect.DeepEqual(a.Interface(), b.Interface()) {
			*out = append(*out, fmt.Sprintf("%s: %s vs %s", path, showValue(a), showValue(b)))
		}
	}
}

func showValue(v reflect.Value) string {
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return "absent"
		}
		v = v.Elem()
	}
	return fmt.Sprintf("%v", v.Interface())
}

// setupKernelKey is what must be distinct between setups: kernel release and
// preempt mode.
func setupKernelKey(h verdictHost) string { return h.KernelRelease + " / " + h.PreemptMode }

// withinSetupDiffs lists the kernel and accounting fields that differ. The
// kernel command line is not compared: root=UUID differs per instance.
func withinSetupDiffs(a, b verdictHost) []string {
	var out []string
	for _, f := range []struct{ name, x, y string }{
		{"kernel_release", a.KernelRelease, b.KernelRelease},
		{"preempt_mode", a.PreemptMode, b.PreemptMode},
		{"config_hz", a.ConfigHZ, b.ConfigHZ},
		{"config_irq_time_accounting", a.ConfigIRQTimeAccounting, b.ConfigIRQTimeAccounting},
		{"config_virt_cpu_accounting_gen", a.ConfigVirtCPUAccountingGen, b.ConfigVirtCPUAccountingGen},
		{"config_no_hz_full", a.ConfigNoHZFull, b.ConfigNoHZFull},
		{"config_preempt_rcu", a.ConfigPreemptRCU, b.ConfigPreemptRCU},
		{"config_preempt_dynamic", a.ConfigPreemptDynamic, b.ConfigPreemptDynamic},
		{"config_preempt_lazy", a.ConfigPreemptLazy, b.ConfigPreemptLazy},
		{"nohz_full", a.NoHZFull, b.NoHZFull},
	} {
		if f.x != f.y {
			out = append(out, fmt.Sprintf("host.%s: %q vs %q", f.name, f.x, f.y))
		}
	}
	return out
}

// Infrastructure reasons for replacing an instance that no run reason can
// name: the instance never came up, or was lost (terminated, unreachable)
// part way through.
const (
	codeInstanceLaunchFailed = "instance_launch_failed"
	codeInstanceLost         = "instance_lost"
)

// replacedReasonProblem says why a replaced instance's reason is not
// acceptable, or "" if it is. A reason is a code, optionally followed by
// ": detail". Only a closed set is accepted: the infrastructure codes above
// and run reason codes whose cause is always environment or harness. An
// unknown code is refused here, unlike in block gating where it counts as the
// harness's: there that fails closed, here it would let a made-up reason
// justify dropping an instance. Agent-caused and side-dependent codes (the
// agent's when the arm had the agent, which a bare code cannot say) and
// anomaly codes are refused.
func replacedReasonProblem(reason string) string {
	code, _, _ := strings.Cut(reason, ":")
	code = strings.TrimSpace(code)
	if code == "" {
		return "is empty"
	}
	if code == codeInstanceLaunchFailed || code == codeInstanceLost || code == codeClaimRunIncomplete {
		return ""
	}
	if strings.HasPrefix(code, anomalyReasonPrefix) {
		return fmt.Sprintf("%q is an anomaly code: never acceptable, an anomaly is a finding and cannot justify a replacement", code)
	}
	if info, ok := verdictReasons[code]; ok {
		switch info.Class {
		case classF, classAnomaly, classAgentResult, classBlockFailure, classProtocol:
			return fmt.Sprintf("%q is a %s code: never acceptable as a replacement reason", code, info.Class)
		case classE:
			return ""
		}
	}
	if sideDependentReasonCauses[code] {
		return fmt.Sprintf("%q depends on whether the agent was present: never acceptable, only environment and harness reasons allow a replacement", code)
	}
	cause, known := fixedReasonCauses[code]
	switch {
	case !known:
		return fmt.Sprintf("%q is not a known reason code: a replacement needs %s, %s, or a run reason code caused by the environment or harness", code, codeInstanceLaunchFailed, codeInstanceLost)
	case cause == causeAgent:
		return fmt.Sprintf("%q is agent-caused: never acceptable, only environment and harness reasons allow a replacement", code)
	}
	return ""
}

// adjustedBoundTolerance is how far a verdict's adjusted upper bound may be from
// ci_high plus the rate adjustment, which float64 writing and reading preserve
// exactly; the slack is for hand-rounded files only.
const adjustedBoundTolerance = 1e-9

// summaryChecks runs every refusal over the loaded verdicts and the log.
func summaryChecks(ins []summaryInput, labels []string, log instanceLogInput) []string {
	var r refusalList
	own := analyzerBinary()
	bySetup := map[string][]summaryInput{}
	for _, in := range ins {
		bySetup[in.Setup] = append(bySetup[in.Setup], in)
	}

	for _, in := range ins {
		v := in.V
		_, unconfirmed := cpuUnconfirmedCodes(v, v.Host.BudgetPct)
		if !v.Publishable {
			if !unconfirmed {
				r.add("%s: publishable is false (%d unpublishable reasons); only publishable verdicts, or ones whose only fault is an unconfirmed favorable CPU result, are summarized", in.Path, len(v.Unpublishable))
			}
		}
		for _, p := range verdictDerivationChecks(in.Path, v) {
			r.add("%s", p)
		}
		if err := checkVerdictReasons(v); err != nil {
			r.add("%s: %v", in.Path, err)
		}
		if !unconfirmed {
			for _, p := range withinRowChecks(in.Path, v, v.Host.BudgetPct) {
				r.add("%s", p)
			}
		}
		c := v.CPUDelta
		if c.CIHigh == nil || c.RateShortfallAdjustmentPct == nil || c.SkippedWorkBoundPct == nil || c.AdjustedCIHigh == nil || c.AAPrecision == nil {
			r.add("%s: cpu_delta_at_fixed_load.ci_high, rate_shortfall_adjustment_pct, skipped_work_bound_pct, adjusted_ci_high or aa_precision is missing", in.Path)
		} else if !isFinite(*c.CIHigh) || !isFinite(*c.RateShortfallAdjustmentPct) || !isFinite(*c.SkippedWorkBoundPct) || !isFinite(*c.AdjustedCIHigh) || !isFinite(c.OnOff.Headline.Stats.Mean) ||
			!isFinite(c.OnOff.Headline.Stats.CILow) || !isFinite(c.OnOff.Headline.Stats.CIHigh) || !isFinite(c.AAPrecision.HalfWidth) {
			r.add("%s: a CPU headline value is not finite", in.Path)
		} else {
			// The budget decision rests on the adjusted bound, so it is re-derived
			// from the two numbers it is made of: a verdict file edited to lower the
			// adjusted bound does not summarize.
			if *c.RateShortfallAdjustmentPct < 0 {
				r.add("%s: rate_shortfall_adjustment_pct %v is negative; the adjustment can only raise the bound", in.Path, *c.RateShortfallAdjustmentPct)
			}
			if *c.SkippedWorkBoundPct < 0 {
				r.add("%s: skipped_work_bound_pct %v is negative; the bound can only raise the upper bound", in.Path, *c.SkippedWorkBoundPct)
			}
			if want := *c.CIHigh + *c.RateShortfallAdjustmentPct + *c.SkippedWorkBoundPct; !(math.Abs(*c.AdjustedCIHigh-want) <= adjustedBoundTolerance) {
				r.add("%s: adjusted_ci_high %v is not ci_high %v plus rate_shortfall_adjustment_pct %v plus skipped_work_bound_pct %v (%v)", in.Path, *c.AdjustedCIHigh, *c.CIHigh, *c.RateShortfallAdjustmentPct, *c.SkippedWorkBoundPct, want)
			}
			if !(math.Abs(*c.CIHigh-c.OnOff.Headline.Stats.CIHigh) <= adjustedBoundTolerance) {
				r.add("%s: ci_high %v differs from the on-off headline's ci95_high %v", in.Path, *c.CIHigh, c.OnOff.Headline.Stats.CIHigh)
			}
		}
		if v.Publishable {
			if !v.CPUDelta.Publishable || !v.Memory.Publishable || !v.Loss.Publishable || (v.Throughput != nil && !v.Throughput.Publishable) {
				tp := "absent"
				if v.Throughput != nil {
					tp = fmt.Sprint(v.Throughput.Publishable)
				}
				r.add("%s: publishable is true but a section says otherwise (cpu %v, memory %v, loss %v, throughput %s)", in.Path, v.CPUDelta.Publishable, v.Memory.Publishable, v.Loss.Publishable, tp)
			}
			if len(v.Unpublishable) > 0 {
				r.add("%s: publishable is true but the verdict lists %d unpublishable reasons", in.Path, len(v.Unpublishable))
			}
		}
		for _, p := range analyzerProblems(v.AnalyzerBinary) {
			r.add("%s: %s", in.Path, p)
		}
		if d := binaryDiffers(own, v.AnalyzerBinary); len(d) > 0 {
			r.add("%s: the verdict's analyzer differs from this overhead-summary build (%s): %s", in.Path, analyzerLabel(own), strings.Join(d, "; "))
		}
		if (v.Host.Closed != nil) != (v.Throughput != nil) {
			r.add("%s: host.closed and throughput_delta_at_saturation disagree about whether closed reports were given", in.Path)
		}
		if v.Throughput != nil && (!isFinite(v.Throughput.OnOff.Headline.Stats.Mean) || !isFinite(v.Throughput.OnOff.Headline.Stats.CILow) || !isFinite(v.Throughput.OnOff.Headline.Stats.CIHigh)) {
			r.add("%s: a throughput headline value is not finite", in.Path)
		}
	}

	// Counts per setup.
	for _, l := range labels {
		if n := len(bySetup[l]); n != protocolInstancesPerSetup {
			r.add("setup %s has %d verdicts, the protocol needs exactly %d", l, n, protocolInstancesPerSetup)
		}
	}

	// Distinct across all verdicts: boot, machine, ledger, instance.
	for _, f := range []struct {
		name string
		get  func(verdictHost) string
		ok   func(string) bool
		want string
	}{
		{"boot_id", func(h verdictHost) string { return h.BootID }, idAvailable, "available"},
		{"machine_id", func(h verdictHost) string { return h.MachineID }, machineIDPattern.MatchString, "32 hex characters"},
		{"ledger_id", func(h verdictHost) string { return h.LedgerID }, ledgerIDPattern.MatchString, "32 hex characters"},
		{"instance_id", func(h verdictHost) string { return h.InstanceID }, instanceIDPattern.MatchString, "like i-0123456789abcdef0"},
	} {
		seen := map[string]string{}
		for _, in := range ins {
			v := f.get(in.V.Host)
			if !f.ok(v) {
				r.add("%s: host.%s %q is missing or not %s", in.Path, f.name, v, f.want)
				continue
			}
			if prev, dup := seen[v]; dup {
				r.add("%s: host.%s %q is the same as %s's: every verdict must be a fresh instance", in.Path, f.name, v, prev)
			}
			seen[v] = in.Path
		}
	}

	// Identical across all verdicts.
	if len(ins) > 0 {
		first := ins[0]
		for _, in := range ins[1:] {
			for _, d := range hostDiffs(first.V.Host, in.V.Host) {
				r.add("%s: %s (%s's value is the first)", in.Path, d, first.Path)
			}
			if d := binaryDiffers(first.V.AnalyzerBinary, in.V.AnalyzerBinary); len(d) > 0 {
				r.add("%s: analyzer_binary differs from %s's: %s", in.Path, first.Path, strings.Join(d, "; "))
			}
			if first.V.Memory.BudgetBytes != in.V.Memory.BudgetBytes {
				r.add("%s: memory.budget_bytes %d vs %d (%s's)", in.Path, in.V.Memory.BudgetBytes, first.V.Memory.BudgetBytes, first.Path)
			}
		}
	}

	// Identical within a setup; distinct between setups.
	kernels := map[string]string{}
	for _, l := range labels {
		g := bySetup[l]
		if len(g) == 0 {
			continue
		}
		for _, in := range g[1:] {
			for _, d := range withinSetupDiffs(g[0].V.Host, in.V.Host) {
				r.add("%s: %s differs within setup %s (%s's value is the first)", in.Path, d, l, g[0].Path)
			}
		}
		k := setupKernelKey(g[0].V.Host)
		if prev, dup := kernels[k]; dup {
			r.add("setups %s and %s have the same kernel release and preempt mode (%s): setups must differ", prev, l, k)
		}
		kernels[k] = l
	}

	r = append(r, instanceLogChecks(ins, labels, log)...)
	if len(ins) > 0 {
		_, rs := replacementChecks(log, replacementContextFor(ins))
		r = append(r, rs...)
	}
	return r
}

// replacementContextFor is what replacement evidence is checked against: the
// summary's budget and analyzer, and each setup's host (kernel and preempt
// mode), taken from its first verdict.
func replacementContextFor(ins []summaryInput) replacementContext {
	ctx := replacementContext{
		Own: analyzerBinary(), Budget: ins[0].V.Host.BudgetPct, BudgetBytes: ins[0].V.Memory.BudgetBytes,
		SetupHosts: map[string]verdictHost{}, ClosedPresent: ins[0].V.Host.Closed != nil,
	}
	for _, in := range ins {
		if _, ok := ctx.SetupHosts[in.Setup]; !ok {
			ctx.SetupHosts[in.Setup] = in.V.Host
		}
	}
	return ctx
}

// instanceLogChecks cross-checks the log against the verdicts.
func instanceLogChecks(ins []summaryInput, labels []string, log instanceLogInput) []string {
	var r refusalList
	where := func(e instanceLogEntry) string { return fmt.Sprintf("%s line %d", log.Path, e.line) }
	byID := map[string]instanceLogEntry{}
	ledgerSeen := map[string]int{}
	for _, e := range log.Entries {
		switch {
		case !instanceIDPattern.MatchString(e.InstanceID):
			r.add("%s: instance_id %q does not match %s", where(e), e.InstanceID, instanceIDPattern)
			continue
		case !slices.Contains(labels, e.Setup):
			r.add("%s: setup %q is not one of the --setup labels %v", where(e), e.Setup, labels)
		}
		if _, err := time.Parse(time.RFC3339, e.LaunchedAt); err != nil {
			r.add("%s: launched_at %q is not RFC3339", where(e), e.LaunchedAt)
		}
		if e.LedgerID != "" && !ledgerIDPattern.MatchString(e.LedgerID) {
			r.add("%s: ledger_id %q is not 32 hex characters", where(e), e.LedgerID)
		}
		if e.LedgerID != "" {
			if prev, dup := ledgerSeen[e.LedgerID]; dup {
				r.add("%s: ledger_id %s is already logged at line %d: every instance has its own ledger", where(e), e.LedgerID, prev)
			}
			ledgerSeen[e.LedgerID] = e.line
		}
		switch e.Outcome {
		case outcomeUsed:
			if len(e.Evidence) != 0 {
				r.add("%s: instance %s is used and carries evidence; only a replacement does", where(e), e.InstanceID)
			}
		case outcomeReplaced:
			if len(e.Reasons) == 0 {
				r.add("%s: instance %s is replaced but has no reasons", where(e), e.InstanceID)
			}
			for _, reason := range e.Reasons {
				if p := replacedReasonProblem(reason); p != "" {
					r.add("%s: instance %s replaced for reason %q, which %s", where(e), e.InstanceID, reason, p)
				}
			}
		default:
			r.add("%s: outcome %q is not %q or %q", where(e), e.Outcome, outcomeUsed, outcomeReplaced)
		}
		if prev, dup := byID[e.InstanceID]; dup {
			r.add("%s: instance_id %s is already logged at line %d", where(e), e.InstanceID, prev.line)
		}
		byID[e.InstanceID] = e
	}

	verdictOf := map[string]summaryInput{}
	for _, in := range ins {
		id := in.V.Host.InstanceID
		verdictOf[id] = in
		e, ok := byID[id]
		switch {
		case !ok:
			r.add("%s: instance %s is not in the instance log %s", in.Path, id, log.Path)
		case e.Setup != in.Setup:
			r.add("%s: instance %s is given under setup %s but %s logs it under setup %q", in.Path, id, in.Setup, where(e), e.Setup)
		case e.Outcome == outcomeReplaced:
			r.add("%s: instance %s has a verdict but %s says it was replaced: a completed result cannot be set aside", in.Path, id, where(e))
		case e.Outcome != outcomeUsed:
			// already reported as a bad outcome
		case e.LedgerID == "":
			r.add("%s: instance %s has no ledger_id in the log: record it right after the instance's first run", where(e), id)
		case e.LedgerID != in.V.Host.LedgerID:
			r.add("%s: ledger_id %q differs from %s's host.ledger_id %q", where(e), e.LedgerID, in.Path, in.V.Host.LedgerID)
		}
	}

	for _, l := range labels {
		used := 0
		for _, e := range log.Entries {
			if e.Setup != l || e.Outcome != outcomeUsed {
				continue
			}
			used++
			if _, ok := verdictOf[e.InstanceID]; !ok {
				r.add("%s: instance %s is logged as used in setup %s but has no verdict", where(e), e.InstanceID, l)
			}
		}
		if used != protocolInstancesPerSetup {
			r.add("%s: setup %s has %d used instances, the protocol needs exactly %d", log.Path, l, used, protocolInstancesPerSetup)
		}
	}
	return r
}

// instanceRow is one instance's CPU result.
type instanceRow struct {
	InstanceID                 string  `json:"instance_id"`
	VerdictFile                string  `json:"verdict_file"`
	N                          int     `json:"n"`
	Mean                       float64 `json:"mean_pct_of_one_cpu"`
	CILow                      float64 `json:"ci95_low"`
	CIHigh                     float64 `json:"ci95_high"`
	RateShortfallAdjustmentPct float64 `json:"rate_shortfall_adjustment_pct"`
	SkippedWorkBoundPct        float64 `json:"skipped_work_bound_pct"`
	AdjustedCIHigh             float64 `json:"adjusted_ci_high"`
	VerdictCode                string  `json:"verdict_code"`
	AAHalfWidth                float64 `json:"aa_half_width"`
	// QuotedAdjustedHigh is the upper bound to quote: the larger of the t and
	// crossover adjusted bounds. The decision uses AdjustedCIHigh.
	QuotedAdjustedHigh float64 `json:"quoted_adjusted_high"`
	// Status is publishable, or cpu_unconfirmed for a favorable CPU result that a
	// cross-check or the A/A precision gate did not confirm; such a row is never
	// below budget and never counts toward exceeds. UnconfirmedCodes are the
	// codes that made it so.
	Status           string   `json:"status"`
	UnconfirmedCodes []string `json:"unconfirmed_codes,omitempty"`
}

// setupHeadline is the intersection-union result for one setup.
type setupHeadline struct {
	VerdictCode       string  `json:"verdict_code"`
	Verdict           string  `json:"verdict"`
	BudgetPct         float64 `json:"budget_pct"`
	MaxAdjustedCIHigh float64 `json:"max_adjusted_ci_high"`
	MaxFromInstance   string  `json:"max_from_instance"`
	// MaxSkippedWorkBound says whether the bound that gave the maximum includes
	// the skipped-work term: "included", or "excluded" for a replaced instance's
	// carried result whose bound could not be computed, which then understates.
	MaxSkippedWorkBound string `json:"max_skipped_work_bound"`
	// MaxQuotedAdjustedHigh is the largest quoted bound over the same rows.
	MaxQuotedAdjustedHigh float64 `json:"max_quoted_adjusted_high"`
}

// randomEffects is the two-stage estimate from the instance means.
type randomEffects struct {
	Label  string  `json:"label"`
	K      int     `json:"k"`
	Mean   float64 `json:"mean"`
	SD     float64 `json:"sd"`
	SE     float64 `json:"se"`
	DF     int     `json:"df"`
	TCrit  float64 `json:"t_crit"`
	CILow  float64 `json:"ci95_low"`
	CIHigh float64 `json:"ci95_high"`
}

// secondaryEstimate is the mean, SD and SE (SD/sqrt(k)) of the instance means
// with a t interval on k-1 df, using the shared t table.
func secondaryEstimate(means []float64) (randomEffects, error) {
	s, err := tSummary(means)
	if err != nil {
		return randomEffects{}, err
	}
	return randomEffects{Label: secondaryLabel, K: s.N, Mean: s.Mean, SD: s.SD, SE: s.SE, DF: s.DF, TCrit: s.TCrit, CILow: s.CILow, CIHigh: s.CIHigh}, nil
}

// uninformative is the text summary's label for an estimate over fewer than
// secondaryMinK instances, or "".
func (e randomEffects) uninformative() string {
	if e.K >= secondaryMinK {
		return ""
	}
	return fmt.Sprintf("uninformative at k %d: %d df (t %.2f), so its SD and interval say little about the spread between instances", e.K, e.DF, e.TCrit)
}

// intersectionUnion judges one setup from its instances: within budget only if
// every adjusted upper bound is below it; exceeds if any lower bound is above
// it; otherwise inconclusive. A cpu_unconfirmed row is never below budget and
// never counts toward exceeds: it makes the headline inconclusive, naming the
// instance and its codes. A replaced instance's carried CPU result (valid and
// not favorable) counts toward exceeds by its lower bound and blocks within.
func intersectionUnion(rows []instanceRow, lowers []float64, carried []carriedCPU, budget float64) setupHeadline {
	h := setupHeadline{BudgetPct: budget, MaxAdjustedCIHigh: math.Inf(-1), MaxQuotedAdjustedHigh: math.Inf(-1), MaxSkippedWorkBound: skippedWorkIncluded}
	allBelow, anyAbove := true, false
	var notes []string
	bound := func(id string, adj, quoted float64, skipped string) {
		if adj > h.MaxAdjustedCIHigh {
			h.MaxAdjustedCIHigh, h.MaxFromInstance, h.MaxSkippedWorkBound = adj, id, skipped
		}
		h.MaxQuotedAdjustedHigh = math.Max(h.MaxQuotedAdjustedHigh, quoted)
	}
	for i, row := range rows {
		if row.Status == rowStatusCPUUnconfirmed {
			allBelow = false
			notes = append(notes, fmt.Sprintf("instance %s is cpu_unconfirmed (%s)", row.InstanceID, strings.Join(row.UnconfirmedCodes, ", ")))
			continue
		}
		bound(row.InstanceID, row.AdjustedCIHigh, row.QuotedAdjustedHigh, skippedWorkIncluded)
		if !(row.AdjustedCIHigh < budget) {
			allBelow = false
		}
		if lowers[i] > budget {
			anyAbove = true
		}
	}
	for _, c := range carried {
		if c.BlockerOnly {
			allBelow = false
			notes = append(notes, fmt.Sprintf("replaced instance %s has a favorable CPU result with a result-dependent reason (%s): it blocks within", c.InstanceID, c.VerdictCode))
			continue
		}
		bound(c.InstanceID, c.AdjustedCIHigh, c.QuotedAdjustedHigh, cmp.Or(c.SkippedWorkBound, skippedWorkIncluded))
		allBelow = false
		notes = append(notes, fmt.Sprintf("replaced instance %s has a valid CPU result that is not favorable (%s, lower bound %+.4f)", c.InstanceID, c.VerdictCode, c.CILow))
		if c.SkippedWorkBound == skippedWorkExcluded {
			notes = append(notes, fmt.Sprintf("replaced instance %s's bounds exclude the skipped-work bound, which could not be computed, so they understate", c.InstanceID))
		}
		if c.CILow > budget {
			anyAbove = true
		}
	}
	if math.IsInf(h.MaxAdjustedCIHigh, -1) {
		h.MaxAdjustedCIHigh, h.MaxQuotedAdjustedHigh = 0, 0
	}
	suffix := ""
	if len(notes) > 0 {
		suffix = " [" + strings.Join(notes, "; ") + "]"
	}
	switch {
	case anyAbove:
		h.VerdictCode = verdictExceeds
		h.Verdict = fmt.Sprintf("exceeds budget of %g%% of one CPU: at least one result's 95%% lower bound is above it%s", budget, suffix)
	case allBelow:
		h.VerdictCode = verdictWithin
		h.Verdict = fmt.Sprintf("within budget of %g%% of one CPU: every instance's rate-adjusted upper bound is below it (max %+.4f, quoted %+.4f, instance %s)", budget, h.MaxAdjustedCIHigh, h.MaxQuotedAdjustedHigh, h.MaxFromInstance)
	default:
		h.VerdictCode = verdictInconclusive
		h.Verdict = fmt.Sprintf("inconclusive: not every instance's rate-adjusted upper bound is shown below the budget of %g%% of one CPU (max %+.4f, quoted %+.4f, instance %s), and no lower bound is above it%s", budget, h.MaxAdjustedCIHigh, h.MaxQuotedAdjustedHigh, h.MaxFromInstance, suffix)
	}
	return h
}

// throughputRow is one instance's closed-load result.
type throughputRow struct {
	InstanceID  string  `json:"instance_id"`
	ClosedW     int     `json:"closed_w"`
	N           int     `json:"n"`
	Mean        float64 `json:"mean_pct_change"`
	CILow       float64 `json:"ci95_low"`
	CIHigh      float64 `json:"ci95_high"`
	VerdictCode string  `json:"verdict_code"`
}

type setupThroughput struct {
	Instances []throughputRow `json:"instances"`
	// Pooled is the secondary estimate over the instance means, only when the
	// closed W is identical across the setup; OmittedReason says why not.
	Pooled        *randomEffects `json:"pooled_secondary,omitempty"`
	OmittedReason string         `json:"omitted_reason,omitempty"`
}

type memoryRow struct {
	InstanceID string `json:"instance_id"`
	VmHWMBytes uint64 `json:"max_vm_hwm_bytes"`
	// Carried marks a replaced instance's evidence, which counts toward the max.
	Carried bool `json:"carried_from_replaced,omitempty"`
}

type setupMemory struct {
	Instances  []memoryRow `json:"instances"`
	MaxVmHWM   uint64      `json:"max_vm_hwm_bytes"`
	BudgetByte uint64      `json:"budget_bytes"`
	Within     bool        `json:"below_budget"`
}

type lossRow struct {
	InstanceID                 string   `json:"instance_id"`
	Status                     string   `json:"status"`
	NoUnexplainedLossSupported bool     `json:"no_unexplained_loss_supported"`
	OnTarget                   bool     `json:"on_target"`
	RatePerSec                 int      `json:"rate_per_sec"`
	Repeats                    int      `json:"repeats"`
	Blockers                   []string `json:"blockers"`
}

// setupSummary is everything reported for one kernel setup.
type setupSummary struct {
	Label         string        `json:"label"`
	KernelRelease string        `json:"kernel_release"`
	PreemptMode   string        `json:"preempt_mode"`
	Instances     []instanceRow `json:"instances"`
	Headline      setupHeadline `json:"headline"`
	// Secondary is absent when a row is cpu_unconfirmed; SecondaryOmittedReason
	// says so.
	Secondary              *randomEffects `json:"secondary_cpu_estimate,omitempty"`
	SecondaryOmittedReason string         `json:"secondary_cpu_omitted_reason,omitempty"`
	// SecondaryMeanRateAdjustmentPct is the mean over the instances of their rate
	// shortfall adjustment: the secondary estimate is not rate-adjusted, so this
	// is how much the headline bounds moved up from the raw intervals.
	SecondaryMeanRateAdjustmentPct float64 `json:"secondary_mean_rate_shortfall_adjustment_pct"`
	// SecondaryMeanSkippedWorkBoundPct is the same mean of the instances'
	// skipped-work bounds.
	SecondaryMeanSkippedWorkBoundPct float64          `json:"secondary_mean_skipped_work_bound_pct"`
	Throughput                       *setupThroughput `json:"throughput_at_saturation,omitempty"`
	Memory                           setupMemory      `json:"memory"`
	Loss                             []lossRow        `json:"loss_at_fixed_load"`
}

// replacedRecord is one replaced instance and what its evidence contributes.
type replacedRecord struct {
	InstanceID   string        `json:"instance_id"`
	Setup        string        `json:"setup"`
	LaunchedAt   string        `json:"launched_at"`
	Reasons      []string      `json:"reasons"`
	LedgerID     string        `json:"ledger_id,omitempty"`
	EvidencePath string        `json:"evidence_path,omitempty"`
	Evidence     []evidenceRef `json:"evidence"`
	// Carried is the evidence against the claim that the replacement does not
	// remove; nil for a replacement with no evidence to carry.
	Carried *carriedEvidence `json:"carried_forward,omitempty"`
	// ClaimRuns lists the claim roles the instance completed and each incomplete
	// run, for an instance whose evidence is its ledger; nil otherwise.
	ClaimRuns *claimRunsRecord `json:"claim_runs,omitempty"`
}

// summaryCommon is what was checked identical across every verdict.
type summaryCommon struct {
	BenchRevision   string   `json:"bench_revision"`
	BenchGoVersion  string   `json:"bench_go_version"`
	DaemonRevision  string   `json:"daemon_revision"`
	DaemonGoVersion string   `json:"daemon_go_version"`
	InstanceType    string   `json:"instance_type"`
	FixedLoad       string   `json:"fixed_load"`
	ClosedPresent   bool     `json:"closed_reports_present"`
	DaemonFlags     []string `json:"daemon_flags"`
}

type summaryMemory struct {
	MaxVmHWMBytes uint64 `json:"max_vm_hwm_bytes"`
	BudgetBytes   uint64 `json:"budget_bytes"`
	VerdictCode   string `json:"verdict_code"`
}

type overheadSummary struct {
	SchemaVersion int    `json:"schema_version"`
	GeneratedAt   string `json:"generated_at"`
	// AnalyzerBinary is this overhead-summary's own build; every verdict was
	// checked to carry the same analyzer build.
	AnalyzerBinary    binaryInfo       `json:"analyzer_binary"`
	Note              string           `json:"note"`
	InstancesPerSetup int              `json:"instances_per_setup"`
	BudgetPct         float64          `json:"budget_pct"`
	Common            summaryCommon    `json:"common"`
	Inputs            []inputRecord    `json:"inputs"`
	Setups            []setupSummary   `json:"setups"`
	Memory            summaryMemory    `json:"memory"`
	Replaced          []replacedRecord `json:"replaced_instances"`
	// AgentHarm is the saturation characterization: the counted harm of every on
	// arm and loss repeat, of the used instances' verdicts and, for a replaced
	// instance, of the verdict in its hash-bound evidence.
	AgentHarm []summaryHarmRow `json:"agent_counted_harm"`
}

// summaryHarmRow is a verdict's counted-harm row with the instance it belongs to.
type summaryHarmRow struct {
	Setup      string `json:"setup"`
	InstanceID string `json:"instance_id"`
	// Replaced marks a row from a replaced instance's evidence.
	Replaced bool `json:"replaced"`
	agentHarmRow
}

// buildOverheadSummary refuses unless every check passes, then summarizes.
// labels is the --setup order.
func buildOverheadSummary(ins []summaryInput, labels []string, log instanceLogInput) (overheadSummary, error) {
	if len(ins) == 0 {
		return overheadSummary{}, errors.New("no verdicts given")
	}
	if refusals := summaryChecks(ins, labels, log); len(refusals) > 0 {
		return overheadSummary{}, fmt.Errorf("refusing to summarize:\n  %s", strings.Join(refusals, "\n  "))
	}
	replaced, _ := replacementChecks(log, replacementContextFor(ins))
	h0 := ins[0].V.Host
	budget := h0.BudgetPct
	s := overheadSummary{
		SchemaVersion: summarySchemaVersion, GeneratedAt: time.Now().UTC().Format(time.RFC3339), AnalyzerBinary: analyzerBinary(),
		Note: summaryNote, InstancesPerSetup: protocolInstancesPerSetup, BudgetPct: budget,
		Common: summaryCommon{
			BenchRevision: h0.BenchRevision, BenchGoVersion: h0.BenchGoVersion,
			DaemonRevision: h0.DaemonRevision, DaemonGoVersion: h0.DaemonGoVersion,
			InstanceType: h0.InstanceType, FixedLoad: h0.Fixed.Load, ClosedPresent: h0.Closed != nil,
			DaemonFlags: h0.DaemonFlags,
		},
		Memory:    summaryMemory{BudgetBytes: ins[0].V.Memory.BudgetBytes},
		Replaced:  []replacedRecord{},
		AgentHarm: []summaryHarmRow{},
	}
	for _, l := range labels {
		var g []summaryInput
		for _, in := range ins {
			if in.Setup == l {
				g = append(g, in)
			}
		}
		var carried []replacedRecord
		for _, rr := range replaced {
			if rr.Setup == l && rr.Carried != nil {
				carried = append(carried, rr)
			}
		}
		ss, err := summarizeSetup(l, g, budget, carried)
		if err != nil {
			return overheadSummary{}, err
		}
		s.Setups = append(s.Setups, ss)
		for _, in := range g {
			for _, row := range in.V.AgentHarm {
				s.AgentHarm = append(s.AgentHarm, summaryHarmRow{Setup: l, InstanceID: in.V.Host.InstanceID, agentHarmRow: row})
			}
		}
		for _, rr := range replaced {
			if rr.Setup != l || rr.Carried == nil {
				continue
			}
			for _, row := range rr.Carried.AgentHarm {
				s.AgentHarm = append(s.AgentHarm, summaryHarmRow{Setup: l, InstanceID: rr.InstanceID, Replaced: true, agentHarmRow: row})
			}
		}
		s.Memory.MaxVmHWMBytes = max(s.Memory.MaxVmHWMBytes, ss.Memory.MaxVmHWM)
		for _, in := range g {
			s.Inputs = append(s.Inputs, recordInput("verdict:"+l, overheadInput{Path: in.Path, Raw: in.Raw}))
		}
	}
	s.Inputs = append(s.Inputs, recordInput(roleInstanceLog, overheadInput{Path: log.Path, Raw: log.Raw}))
	s.Memory.VerdictCode = verdictWithin
	if s.Memory.MaxVmHWMBytes >= s.Memory.BudgetBytes {
		s.Memory.VerdictCode = verdictExceeds
	}
	s.Replaced = replaced
	return s, nil
}

func summarizeSetup(label string, g []summaryInput, budget float64, replaced []replacedRecord) (setupSummary, error) {
	h := g[0].V.Host
	ss := setupSummary{Label: label, KernelRelease: h.KernelRelease, PreemptMode: h.PreemptMode, Loss: []lossRow{}}
	var lowers, means []float64
	var adjSum, skippedWorkSum float64
	var carriedCPUs []carriedCPU
	for _, rr := range replaced {
		if rr.Carried != nil && rr.Carried.CPU != nil {
			carriedCPUs = append(carriedCPUs, *rr.Carried.CPU)
		}
	}
	var unconfirmed []string
	for _, in := range g {
		c := in.V.CPUDelta
		st := c.OnOff.Headline.Stats
		row := instanceRow{
			InstanceID: in.V.Host.InstanceID, VerdictFile: in.Path, N: st.N, Mean: st.Mean, CILow: st.CILow, CIHigh: st.CIHigh,
			RateShortfallAdjustmentPct: *c.RateShortfallAdjustmentPct, SkippedWorkBoundPct: *c.SkippedWorkBoundPct, AdjustedCIHigh: *c.AdjustedCIHigh, QuotedAdjustedHigh: *c.QuotedAdjustedHigh,
			VerdictCode: c.VerdictCode, AAHalfWidth: c.AAPrecision.HalfWidth, Status: rowStatusPublishable,
		}
		if codes, ok := cpuUnconfirmedCodes(in.V, budget); ok {
			row.Status, row.UnconfirmedCodes = rowStatusCPUUnconfirmed, codes
			unconfirmed = append(unconfirmed, in.V.Host.InstanceID)
		}
		ss.Instances = append(ss.Instances, row)
		lowers = append(lowers, st.CILow)
		adjSum += *c.RateShortfallAdjustmentPct
		skippedWorkSum += *c.SkippedWorkBoundPct
		means = append(means, st.Mean)
	}
	ss.Headline = intersectionUnion(ss.Instances, lowers, carriedCPUs, budget)
	if len(unconfirmed) == 0 {
		sec, err := secondaryEstimate(means)
		if err != nil {
			return setupSummary{}, fmt.Errorf("setup %s secondary estimate: %w", label, err)
		}
		ss.Secondary = &sec
		ss.SecondaryMeanRateAdjustmentPct = adjSum / float64(len(g))
		ss.SecondaryMeanSkippedWorkBoundPct = skippedWorkSum / float64(len(g))
	} else {
		ss.SecondaryOmittedReason = fmt.Sprintf("instance(s) %s are cpu_unconfirmed, so their CPU results are not estimates of the agent's cost", strings.Join(unconfirmed, ", "))
	}

	ss.Memory = setupMemory{BudgetByte: g[0].V.Memory.BudgetBytes}
	for _, rr := range replaced {
		if rr.Carried == nil || rr.Carried.OnArms == 0 {
			continue
		}
		ss.Memory.Instances = append(ss.Memory.Instances, memoryRow{InstanceID: rr.InstanceID, VmHWMBytes: rr.Carried.MaxVmHWMBytes, Carried: true})
		ss.Memory.MaxVmHWM = max(ss.Memory.MaxVmHWM, rr.Carried.MaxVmHWMBytes)
	}
	for _, in := range g {
		m := in.V.Memory.MaxVmHWMBytes
		ss.Memory.Instances = append(ss.Memory.Instances, memoryRow{InstanceID: in.V.Host.InstanceID, VmHWMBytes: m})
		ss.Memory.MaxVmHWM = max(ss.Memory.MaxVmHWM, m)
		l := in.V.Loss
		status := "not_supported"
		if l.NoUnexplainedLossSupported && l.OnTarget {
			status = "no_unexplained_loss_supported"
		}
		blockers := l.Blockers
		if blockers == nil {
			blockers = []string{}
		}
		ss.Loss = append(ss.Loss, lossRow{
			InstanceID: in.V.Host.InstanceID, Status: status, NoUnexplainedLossSupported: l.NoUnexplainedLossSupported,
			OnTarget: l.OnTarget, RatePerSec: l.RatePerSec, Repeats: len(l.Repeats), Blockers: blockers,
		})
	}
	ss.Memory.Within = ss.Memory.MaxVmHWM < ss.Memory.BudgetByte

	if h.Closed != nil {
		tp := &setupThroughput{}
		var tmeans []float64
		sameW, missingW := true, false
		for _, in := range g {
			st := in.V.Throughput.OnOff.Headline.Stats
			w := in.V.Host.Closed.ClosedW
			tp.Instances = append(tp.Instances, throughputRow{
				InstanceID: in.V.Host.InstanceID, ClosedW: w, N: st.N, Mean: st.Mean, CILow: st.CILow, CIHigh: st.CIHigh,
				VerdictCode: in.V.Throughput.VerdictCode,
			})
			tmeans = append(tmeans, st.Mean)
			if w == 0 {
				missingW = true
			}
			if w != g[0].V.Host.Closed.ClosedW {
				sameW = false
			}
		}
		switch {
		case len(unconfirmed) > 0:
			tp.OmittedReason = fmt.Sprintf("instance(s) %s are cpu_unconfirmed, so the setup's throughput is not pooled", strings.Join(unconfirmed, ", "))
		case missingW:
			tp.OmittedReason = "closed W is missing (0) for at least one instance, so the instances cannot be shown to be the same load"
		case !sameW:
			tp.OmittedReason = "closed W differs across the setup's instances, so their throughput changes are not the same measurement and are not pooled"
		default:
			sec, err := secondaryEstimate(tmeans)
			if err != nil {
				return setupSummary{}, fmt.Errorf("setup %s throughput estimate: %w", label, err)
			}
			tp.Pooled = &sec
		}
		ss.Throughput = tp
	}
	return ss, nil
}

func (s overheadSummary) summary() string {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	p("OVERHEAD SUMMARY (%d instances per setup, budget %g%% of one CPU, fixed load %s)\n", s.InstancesPerSetup, s.BudgetPct, s.Common.FixedLoad)
	p("%s\n", s.Note)
	p("Analyzer: overhead-summary build %s\n", analyzerLabel(s.AnalyzerBinary))
	for _, ss := range s.Setups {
		p("\n== Setup %s: kernel %s, preempt %s ==\n", ss.Label, ss.KernelRelease, ss.PreemptMode)
		p("HEADLINE (intersection-union over instances, rate-adjusted upper bounds): %s\n  %s\n", ss.Headline.VerdictCode, ss.Headline.Verdict)
		for _, r := range ss.Instances {
			p("  instance %s: mean %+.4f, 95%% CI %+.4f to %+.4f, adjusted upper bound %+.4f, quoted upper bound %+.4f, n %d, %s, A/A half-width %.4f, %s",
				r.InstanceID, r.Mean, r.CILow, r.CIHigh, r.AdjustedCIHigh, r.QuotedAdjustedHigh, r.N, r.VerdictCode, r.AAHalfWidth, r.Status)
			if len(r.UnconfirmedCodes) > 0 {
				p(" (%s)", strings.Join(r.UnconfirmedCodes, ", "))
			}
			p("\n")
		}
		if e := ss.Secondary; e != nil {
			p("  CPU random-effects estimate (%s): mean %+.4f, SD %.4f, SE %.4f, 95%% CI %+.4f to %+.4f (t %.4f, df %d, k %d)\n",
				e.Label, e.Mean, e.SD, e.SE, e.CILow, e.CIHigh, e.TCrit, e.DF, e.K)
			if u := e.uninformative(); u != "" {
				p("    %s\n", u)
			}
			p("    not rate-adjusted: the instances' mean rate shortfall adjustment is %.4f (the headline bounds include it) and the mean skipped-work bound is %.4f (included too)\n", ss.SecondaryMeanRateAdjustmentPct, ss.SecondaryMeanSkippedWorkBoundPct)
		} else {
			p("  CPU random-effects estimate omitted: %s\n", ss.SecondaryOmittedReason)
		}
		if tp := ss.Throughput; tp != nil {
			for _, r := range tp.Instances {
				p("  throughput, instance %s: W %d, mean %+.3f%%, 95%% CI %+.3f%% to %+.3f%%, n %d, %s\n", r.InstanceID, r.ClosedW, r.Mean, r.CILow, r.CIHigh, r.N, r.VerdictCode)
			}
			if tp.Pooled != nil {
				e := tp.Pooled
				p("  throughput random-effects estimate (%s): mean %+.3f%%, SD %.3f, SE %.3f, 95%% CI %+.3f%% to %+.3f%% (df %d)\n", e.Label, e.Mean, e.SD, e.SE, e.CILow, e.CIHigh, e.DF)
				if u := e.uninformative(); u != "" {
					p("    %s\n", u)
				}
			} else {
				p("  throughput pooled estimate omitted: %s\n", tp.OmittedReason)
			}
		}
		p("  memory: max VmHWM %.2f MiB over the setup (budget %.2f MiB, below budget: %v)\n", mib(ss.Memory.MaxVmHWM), mib(ss.Memory.BudgetByte), ss.Memory.Within)
		for _, l := range ss.Loss {
			p("  loss at %d/s, instance %s: %s (%d repeats)\n", l.RatePerSec, l.InstanceID, l.Status, l.Repeats)
		}
	}
	p("\nMemory overall: max VmHWM %.2f MiB, budget %.2f MiB: %s\n", mib(s.Memory.MaxVmHWMBytes), mib(s.Memory.BudgetBytes), s.Memory.VerdictCode)
	replacedRows := 0
	for _, r := range s.AgentHarm {
		if r.Replaced {
			replacedRows++
		}
	}
	p("Counted harm: %d rows per on arm and loss repeat (%d from replaced instances), with their connects and per-connection rates, in agent_counted_harm\n", len(s.AgentHarm), replacedRows)
	if len(s.Replaced) == 0 {
		p("Replaced instances: none\n")
	} else {
		p("Replaced instances:\n")
		for _, r := range s.Replaced {
			p("  %s (setup %s, launched %s): %s\n", r.InstanceID, r.Setup, r.LaunchedAt, strings.Join(r.Reasons, "; "))
			if cr := r.ClaimRuns; cr != nil {
				p("    completed claim roles: %s\n", strings.Join(cr.CompletedRoles, ", "))
				for _, ir := range cr.IncompleteRuns {
					p("    incomplete %s run %s: end status %s, fail_code %q, signal %q, in flight %q, phase %q, absent check %q\n", ir.Role, ir.RunID, ir.EndStatus, ir.FailCode, ir.Signal, ir.InFlight, ir.Phase, ir.Absent)
				}
			}
			if c := r.Carried; c != nil {
				p("    carried forward: %s; %d on arms with a VmHWM, max %.2f MiB (over budget: %v)\n", c.CPUNote, c.OnArms, mib(c.MaxVmHWMBytes), c.MemoryOverBudget)
				if c.CPU != nil {
					label := c.CPU.VerdictCode
					if c.CPU.BlockerOnly {
						label = "blocker (favorable on t, but a result-dependent check fails; counts for no bound and blocks within)"
					}
					p("    CPU %s: mean %+.4f, 95%% CI %+.4f to %+.4f, adjusted upper bound %+.4f, n %d\n", label, c.CPU.Mean, c.CPU.CILow, c.CPU.CIHigh, c.CPU.AdjustedCIHigh, c.CPU.N)
					if c.CPU.SkippedWorkBound == skippedWorkExcluded {
						p("    skipped-work bound excluded: it could not be computed, so the bounds above understate this result\n")
					}
				}
			}
		}
	}
	for _, in := range s.Inputs {
		p("Input %s: %s sha256 %s (%d bytes)\n", in.Role, in.Path, in.SHA256, in.Bytes)
	}
	return b.String()
}

func runOverheadSummaryCmd(args []string) error {
	flags := flag.NewFlagSet("overhead-summary", flag.ContinueOnError)
	var setups setupFlags
	flags.Var(&setups, "setup", "LABEL=verdict1.json,verdict2.json; repeat for each kernel setup")
	logPath := flags.String("instance-log", "", "JSONL log of every instance launched for claim runs (required)")
	out := flags.String("out", "", "output summary JSON path (required)")
	usage := fmt.Sprintf("usage: pathpulse-bench overhead-summary --setup A=v1.json,v2.json [--setup B=...] --instance-log instances.jsonl --out summary.json (exactly %d verdicts per setup)", protocolInstancesPerSetup)
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%s: %w", usage, err)
	}
	if flags.NArg() != 0 || len(setups) == 0 || *logPath == "" || *out == "" {
		return errors.New(usage)
	}
	if err := refuseExistingOutput(*out); err != nil {
		return err
	}
	var ins []summaryInput
	var labels []string
	seenPath := map[string]string{}
	for _, sp := range setups {
		labels = append(labels, sp.Label)
		for _, path := range sp.Paths {
			if prev, dup := seenPath[path]; dup {
				return fmt.Errorf("verdict file %s is given twice (setups %s and %s)", path, prev, sp.Label)
			}
			seenPath[path] = sp.Label
			in, err := loadSummaryInput(sp.Label, path)
			if err != nil {
				return err
			}
			ins = append(ins, in)
		}
	}
	log, err := loadInstanceLog(*logPath)
	if err != nil {
		return err
	}
	if err := loadEvidenceFiles(&log); err != nil {
		return err
	}
	s, err := buildOverheadSummary(ins, labels, log)
	if err != nil {
		return err
	}
	if err := writeJSONAtomic(*out, s); err != nil {
		return err
	}
	fmt.Print(s.summary())
	fmt.Fprintf(os.Stderr, "pathpulse-bench: wrote %s\n", *out)
	return nil
}
