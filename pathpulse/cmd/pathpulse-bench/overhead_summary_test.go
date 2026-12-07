package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// sumFixture is one or more setups of protocolInstancesPerSetup verdicts each,
// in ins setup by setup (see instIdx). Every verdict is a real overheadVerdict
// (built by buildOverheadVerdict, then given its own identity), marshaled to a
// file and loaded back, so the format cannot drift from what overhead-report
// writes.
type sumFixture struct {
	t       *testing.T
	ins     []summaryInput
	labels  []string
	entries []instanceLogEntry
	logPath string
	files   map[string][]byte // evidence files by path relative to the log
}

// sumBase builds one publishable verdict through the real builder.
func sumBase(t *testing.T, closed bool) overheadVerdict {
	t.Helper()
	s := newOhrScenario(t, closed)
	s.recordAll()
	v, err := s.verdict()
	if err != nil {
		t.Fatal(err)
	}
	if !v.Publishable {
		t.Fatalf("base verdict is not publishable: %v %v", v.Unpublishable, v.CPUDelta.Unpublishable)
	}
	return v
}

// instIdx is the index in sumFixture.ins of the k-th verdict of the setup at
// position setup.
func instIdx(setup, k int) int { return setup*protocolInstancesPerSetup + k }

// newSumFixture is setups A and B.
func newSumFixture(t *testing.T, closed bool) *sumFixture {
	t.Helper()
	return newSumFixtureFor(t, closed, "A", "B")
}

// newSumFixtureFor is one setup per label, each on its own kernel release.
func newSumFixtureFor(t *testing.T, closed bool, labels ...string) *sumFixture {
	t.Helper()
	base := sumBase(t, closed)
	data, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	f := &sumFixture{t: t, labels: labels, files: map[string][]byte{}}
	dir := t.TempDir()
	n := 0
	for si, label := range f.labels {
		for k := 0; k < protocolInstancesPerSetup; k++ {
			n++
			var v overheadVerdict
			if err := json.Unmarshal(data, &v); err != nil {
				t.Fatal(err)
			}
			h := &v.Host
			h.BootID = fmt.Sprintf("00000000-0000-4000-8000-%012x", n)
			h.MachineID = fmt.Sprintf("%032x", n)
			h.LedgerID = fmt.Sprintf("%032x", 1000+n)
			h.InstanceID = fmt.Sprintf("i-%017x", n)
			h.KernelRelease = fmt.Sprintf("6.%d.0-setup", si+1)
			path := filepath.Join(dir, fmt.Sprintf("v%d.json", n))
			out, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, out, 0o644); err != nil {
				t.Fatal(err)
			}
			in, err := loadSummaryInput(label, path)
			if err != nil {
				t.Fatal(err)
			}
			f.ins = append(f.ins, in)
			f.entries = append(f.entries, instanceLogEntry{
				InstanceID: h.InstanceID, Setup: label, LaunchedAt: "2026-11-20T09:00:00Z", LedgerID: h.LedgerID, Outcome: outcomeUsed, line: n,
			})
		}
	}
	f.logPath = filepath.Join(dir, "instances.jsonl")
	return f
}

func (f *sumFixture) log() instanceLogInput {
	raw, err := json.Marshal(f.entries)
	if err != nil {
		f.t.Fatal(err)
	}
	return instanceLogInput{Path: f.logPath, Raw: raw, Entries: f.entries, Files: f.files}
}

func (f *sumFixture) refusals() []string { return summaryChecks(f.ins, f.labels, f.log()) }

func (f *sumFixture) build() (overheadSummary, error) {
	return buildOverheadSummary(f.ins, f.labels, f.log())
}

// writeLog writes the entries as the instance log file and loads it.
func (f *sumFixture) writeLog() instanceLogInput {
	f.t.Helper()
	var b strings.Builder
	for _, e := range f.entries {
		line, err := json.Marshal(e)
		if err != nil {
			f.t.Fatal(err)
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(f.logPath, []byte(b.String()), 0o644); err != nil {
		f.t.Fatal(err)
	}
	l, err := loadInstanceLog(f.logPath)
	if err != nil {
		f.t.Fatal(err)
	}
	return l
}

func wantRefusal(t *testing.T, name string, rs []string, want string) {
	t.Helper()
	for _, r := range rs {
		if strings.Contains(r, want) {
			return
		}
	}
	t.Errorf("%s: refusals %q lack %q", name, rs, want)
}

func TestProtocolInstancesPerSetup(t *testing.T) {
	if protocolInstancesPerSetup != 2 {
		t.Errorf("protocolInstancesPerSetup = %d, the protocol is 2", protocolInstancesPerSetup)
	}
	f := newSumFixture(t, false)
	f.ins = f.ins[:instIdx(1, 1)] // setup B has one verdict
	wantRefusal(t, "short", f.refusals(), "setup B has 1 verdicts, the protocol needs exactly 2")
	if _, err := f.build(); err == nil {
		t.Error("a setup with one verdict was summarized")
	}
}

func TestSummaryHappyPath(t *testing.T) {
	f := newSumFixture(t, true)
	f.addReplacedByVerdict("A", 0, nil)
	if rs := f.refusals(); len(rs) != 0 {
		t.Fatalf("refusals on a clean fixture: %q", rs)
	}
	s, err := f.build()
	if err != nil {
		t.Fatal(err)
	}
	if n := len(f.ins); len(s.Setups) != 2 || len(s.Setups[0].Instances) != protocolInstancesPerSetup || len(s.Inputs) != n+1 || s.Inputs[n].Role != roleInstanceLog {
		t.Fatalf("shape: %d setups, %d inputs", len(s.Setups), len(s.Inputs))
	}
	for _, in := range s.Inputs {
		if len(in.SHA256) != 64 || in.Bytes == 0 {
			t.Errorf("input %+v is not hashed", in)
		}
	}
	if s.Setups[0].Headline.VerdictCode != verdictWithin || s.Setups[0].Throughput == nil || s.Setups[0].Throughput.Pooled == nil {
		t.Errorf("setup A: %+v", s.Setups[0])
	}
	if len(s.Replaced) != 1 || s.Replaced[0].InstanceID != "i-0aaaaaaaaaaaaaaaa" || len(s.Replaced[0].Reasons) != 1 || s.Replaced[0].Carried == nil {
		t.Errorf("replaced = %+v", s.Replaced)
	}
	text := s.summary()
	for _, want := range []string{summaryNote, "i-0aaaaaaaaaaaaaaaa", "too_few_valid_blocks", "carried forward", secondaryLabel, "HEADLINE"} {
		if !strings.Contains(text, want) {
			t.Errorf("summary text lacks %q", want)
		}
	}
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var back overheadSummary
	if err := json.Unmarshal(data, &back); err != nil || back.Note != summaryNote || back.InstancesPerSetup != protocolInstancesPerSetup {
		t.Errorf("round trip: %v %+v", err, back.Note)
	}
}

func TestSummaryVerdictRefusals(t *testing.T) {
	for _, c := range []struct {
		name string
		mut  func(f *sumFixture)
		want string
	}{
		{"unpublishable", func(f *sumFixture) { f.ins[2].V.Publishable = false }, "v3.json: publishable is false"},
		{"adjusted bound absent", func(f *sumFixture) { f.ins[0].V.CPUDelta.AdjustedCIHigh = nil }, "adjusted_ci_high"},
		{"section disagrees", func(f *sumFixture) { f.ins[0].V.Loss.Publishable = false }, "a section says otherwise"},
		{"one verdict too many", func(f *sumFixture) {
			x := f.ins[0]
			x.Setup = "B"
			f.ins = append(f.ins, x)
		}, fmt.Sprintf("setup B has %d verdicts", protocolInstancesPerSetup+1)},
		{"dup boot", func(f *sumFixture) { f.ins[instIdx(1, 1)].V.Host.BootID = f.ins[0].V.Host.BootID }, "host.boot_id"},
		{"dup machine", func(f *sumFixture) { f.ins[instIdx(1, 1)].V.Host.MachineID = f.ins[0].V.Host.MachineID }, "host.machine_id"},
		{"dup ledger", func(f *sumFixture) { f.ins[1].V.Host.LedgerID = f.ins[0].V.Host.LedgerID }, "host.ledger_id"},
		{"dup instance", func(f *sumFixture) {
			f.ins[instIdx(1, protocolInstancesPerSetup-1)].V.Host.InstanceID = f.ins[instIdx(0, protocolInstancesPerSetup-1)].V.Host.InstanceID
		}, "host.instance_id"},
		{"unavailable instance", func(f *sumFixture) { f.ins[0].V.Host.InstanceID = "unavailable: no asset tag" }, "host.instance_id"},
		{"bad instance shape", func(f *sumFixture) { f.ins[0].V.Host.InstanceID = "i-xyz" }, "host.instance_id"},
		{"no ledger id", func(f *sumFixture) { f.ins[0].V.Host.LedgerID = "" }, "host.ledger_id"},
		{"unavailable boot", func(f *sumFixture) { f.ins[0].V.Host.BootID = "unavailable: x" }, "host.boot_id"},
		{"bad machine id", func(f *sumFixture) { f.ins[0].V.Host.MachineID = "uninitialized" }, "host.machine_id"},
		{"same kernel in two setups", func(f *sumFixture) {
			for k := 0; k < protocolInstancesPerSetup; k++ {
				f.ins[instIdx(1, k)].V.Host.KernelRelease = f.ins[0].V.Host.KernelRelease
			}
		}, "setups A and B have the same kernel release and preempt mode"},
	} {
		f := newSumFixture(t, false)
		c.mut(f)
		wantRefusal(t, c.name, f.refusals(), c.want)
	}
}

// An unpublishable verdict whose sections are unpublishable too is refused
// once, as unpublishable, not also as "publishable is true".
func TestSummaryUnpublishableNotReportedAsPublishable(t *testing.T) {
	f := newSumFixture(t, false)
	f.ins[0].V.Publishable = false
	f.ins[0].V.Loss.Publishable = false
	for _, r := range f.refusals() {
		if strings.Contains(r, "a section says otherwise") {
			t.Errorf("unpublishable verdict also refused as publishable: %s", r)
		}
	}
}

func TestSummaryIdenticalAcrossAll(t *testing.T) {
	// Each mutation is applied to one verdict of setup B and must be caught
	// against the first verdict.
	for _, c := range []struct {
		name string
		mut  func(h *verdictHost)
		want string
	}{
		{"bench revision", func(h *verdictHost) { h.BenchRevision = "zzz" }, "host.bench_revision"},
		{"bench go", func(h *verdictHost) { h.BenchGoVersion = "go1.0" }, "host.bench_go_version"},
		{"daemon revision", func(h *verdictHost) { h.DaemonRevision = "zzz" }, "host.daemon_revision"},
		{"daemon go", func(h *verdictHost) { h.DaemonGoVersion = "go1.0" }, "host.daemon_go_version"},
		{"instance type", func(h *verdictHost) { h.InstanceType = "c7a.xlarge" }, "host.instance_type"},
		{"budget", func(h *verdictHost) { h.BudgetPct = 2 }, "host.budget_pct"},
		{"daemon flags", func(h *verdictHost) { h.DaemonFlags = append(h.DaemonFlags, "--x") }, "host.daemon_flags"},
		{"fixed load", func(h *verdictHost) { h.Fixed.Load = "fixed:200" }, "host.fixed.load"},
		{"fixed gates", func(h *verdictHost) { h.Fixed.Gates.FixedRateTolerance = 0.5 }, "host.fixed.gates.fixed_rate_tolerance"},
		{"protocol gates", func(h *verdictHost) { h.Fixed.ProtocolGates.FixedMaxDialErrors = 9 }, "host.fixed.protocol_gates.fixed_max_dial_errors"},
		{"steal limit", func(h *verdictHost) { h.Fixed.StealLimitPct = ptr(5.0) }, "host.fixed.steal_limit_pct"},
		{"warmup", func(h *verdictHost) { h.Fixed.Warmup = ptr("1s") }, "host.fixed.warmup"},
		{"steady", func(h *verdictHost) { h.Fixed.Steady = ptr("1s") }, "host.fixed.steady"},
		{"settle tw", func(h *verdictHost) { h.Fixed.SettleTW = ptr(uint64(7)) }, "host.fixed.settle_tw"},
		{"settle max", func(h *verdictHost) { h.Fixed.SettleMax = ptr("1s") }, "host.fixed.settle_max"},
		{"blocks requested", func(h *verdictHost) { h.Fixed.BlocksRequested = 12 }, "host.fixed.blocks_requested"},
		{"num ips", func(h *verdictHost) { h.Fixed.NumIPs = 9 }, "host.fixed.num_ips"},
		{"max idle", func(h *verdictHost) { h.Fixed.MaxIdlePct = ptr(50.0) }, "host.fixed.max_idle_pct"},
		{"seed method", func(h *verdictHost) { h.Fixed.SeedMethod = "other/v2" }, "host.fixed.seed_method"},
		{"loss tolerance", func(h *verdictHost) { h.LossTolerance = ptr(99.0) }, "host.loss_tolerance"},
		{"tw buckets", func(h *verdictHost) { h.TCPMaxTWBuckets = "1" }, "host.tcp_max_tw_buckets"},
		{"tw reuse", func(h *verdictHost) { h.TCPTWReuse = "0" }, "host.tcp_tw_reuse"},
		{"port range", func(h *verdictHost) { h.IPLocalPortRange = "1\t2" }, "host.ip_local_port_range"},
		{"closed gates", func(h *verdictHost) { h.Closed.Gates.ClosedMaxIdlePct = 50 }, "host.closed.gates.closed_max_idle_pct"},
		{"closed max idle", func(h *verdictHost) { h.Closed.MaxIdlePct = ptr(50.0) }, "host.closed.max_idle_pct"},
		{"closed absent", func(h *verdictHost) { h.Closed = nil }, "host.closed"},
	} {
		f := newSumFixture(t, true)
		c.mut(&f.ins[instIdx(1, 1)].V.Host)
		wantRefusal(t, c.name, f.refusals(), c.want)
	}
	// Seeds are per boot, the closed W may differ, and neither is a refusal.
	f := newSumFixture(t, true)
	f.ins[instIdx(1, 1)].V.Host.Fixed.Seed++
	f.ins[instIdx(1, 1)].V.Host.Closed.Seed++
	f.ins[instIdx(1, 1)].V.Host.Closed.ClosedW = 128
	f.ins[instIdx(1, 1)].V.Host.Closed.Load = "closed:128"
	if rs := f.refusals(); len(rs) != 0 {
		t.Errorf("per-boot seeds and a different closed W refused: %q", rs)
	}
	// Closed reports present on one verdict only is also a throughput mismatch.
	f = newSumFixture(t, true)
	f.ins[instIdx(1, 1)].V.Throughput = nil
	wantRefusal(t, "throughput absent", f.refusals(), "disagree about whether closed reports were given")
	// The memory budget is a protocol value too.
	f = newSumFixture(t, false)
	f.ins[instIdx(1, 1)].V.Memory.BudgetBytes++
	wantRefusal(t, "memory budget", f.refusals(), "memory.budget_bytes")
}

func TestSummaryIdenticalWithinSetup(t *testing.T) {
	for _, c := range []struct {
		name string
		mut  func(h *verdictHost)
		want string
	}{
		{"kernel release", func(h *verdictHost) { h.KernelRelease = "9.9.9" }, "host.kernel_release"},
		{"preempt", func(h *verdictHost) { h.PreemptMode = "full" }, "host.preempt_mode"},
		{"hz", func(h *verdictHost) { h.ConfigHZ = "1000" }, "host.config_hz"},
		{"irq accounting", func(h *verdictHost) { h.ConfigIRQTimeAccounting = "n" }, "host.config_irq_time_accounting"},
		{"virt accounting", func(h *verdictHost) { h.ConfigVirtCPUAccountingGen = "y" }, "host.config_virt_cpu_accounting_gen"},
		{"no_hz_full config", func(h *verdictHost) { h.ConfigNoHZFull = "y" }, "host.config_no_hz_full"},
		{"nohz_full", func(h *verdictHost) { h.NoHZFull = "1-3" }, "host.nohz_full"},
		// The preemption build config decides whether a BPF program can be
		// preempted, so a setup's instances must agree on it as on the runtime mode.
		{"preempt rcu config", func(h *verdictHost) { h.ConfigPreemptRCU = "not set" }, "host.config_preempt_rcu"},
		{"preempt dynamic config", func(h *verdictHost) { h.ConfigPreemptDynamic = "not set" }, "host.config_preempt_dynamic"},
		{"preempt lazy config", func(h *verdictHost) { h.ConfigPreemptLazy = "y" }, "host.config_preempt_lazy"},
	} {
		f := newSumFixture(t, false)
		c.mut(&f.ins[1].V.Host)
		wantRefusal(t, c.name, f.refusals(), c.want)
		wantRefusal(t, c.name, f.refusals(), "differs within setup A")
	}
	// The kernel command line is not compared; nothing in the verdict carries it.
	f := newSumFixture(t, false)
	if strings.Contains(strings.ToLower(fmt.Sprintf("%+v", f.ins[0].V.Host)), "cmdline") {
		t.Error("the verdict host block carries a cmdline field; it must not be compared")
	}
}

func TestSummarySchemaRefusals(t *testing.T) {
	f := newSumFixture(t, false)
	raw, err := os.ReadFile(f.ins[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	write := func(name string, mut func(map[string]any)) string {
		c := map[string]any{}
		for k, v := range m {
			c[k] = v
		}
		mut(c)
		data, _ := json.Marshal(c)
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	v1 := write("old.json", func(c map[string]any) { c["schema_version"] = 1 })
	if _, err := loadSummaryInput("A", v1); err == nil || !strings.Contains(err.Error(), "old.json") || !strings.Contains(err.Error(), "schema_version") {
		t.Errorf("schema 1: %v", err)
	}
	none := write("none.json", func(c map[string]any) { delete(c, "schema_version") })
	if _, err := loadSummaryInput("A", none); err == nil || !strings.Contains(err.Error(), "schema_version is missing") {
		t.Errorf("no schema: %v", err)
	}
	future := write("future.json", func(c map[string]any) { c["schema_version"] = verdictSchemaVersion + 1 })
	if _, err := loadSummaryInput("A", future); err == nil || !strings.Contains(err.Error(), "future.json") {
		t.Errorf("a newer schema: %v", err)
	}
	// Older verdicts predate the census settle and are refused, not summarized.
	for _, v := range []int{2, verdictSchemaVersion - 1} {
		name := fmt.Sprintf("v%d.json", v)
		old := write(name, func(c map[string]any) { c["schema_version"] = v })
		if _, err := loadSummaryInput("A", old); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("schema %d: %v", v, err)
		}
	}
	if _, err := loadSummaryInput("A", filepath.Join(t.TempDir(), "absent.json")); err == nil {
		t.Error("a missing file loaded")
	}
}

func TestInstanceLogRefusals(t *testing.T) {
	for _, c := range []struct {
		name string
		mut  func(f *sumFixture)
		want string
	}{
		{"missing entry", func(f *sumFixture) { f.entries = append(f.entries[:2], f.entries[3:]...) }, "is not in the instance log"},
		{"wrong setup", func(f *sumFixture) { f.entries[0].Setup = "B" }, `logs it under setup "B"`},
		{"unknown setup", func(f *sumFixture) { f.entries[0].Setup = "Z" }, `setup "Z" is not one of the --setup labels`},
		{"ledger mismatch", func(f *sumFixture) { f.entries[1].LedgerID = strings.Repeat("a", 32) }, "differs from"},
		{"ledger not yet recorded", func(f *sumFixture) { f.entries[1].LedgerID = "" }, "has no ledger_id in the log"},
		{"one used too few", func(f *sumFixture) {
			last := instIdx(0, protocolInstancesPerSetup-1)
			f.entries[last].Outcome = outcomeReplaced
			f.entries[last].Reasons = []string{"listener"}
		}, fmt.Sprintf("setup A has %d used instances", protocolInstancesPerSetup-1)},
		{"one used too many", func(f *sumFixture) {
			f.entries = append(f.entries, instanceLogEntry{InstanceID: "i-0bbbbbbbbbbbbbbbb", Setup: "A", LaunchedAt: "2026-11-20T09:00:00Z", Outcome: outcomeUsed, line: 50})
		}, fmt.Sprintf("setup A has %d used instances", protocolInstancesPerSetup+1)},
		{"used without verdict", func(f *sumFixture) {
			f.entries = append(f.entries, instanceLogEntry{InstanceID: "i-0bbbbbbbbbbbbbbbb", Setup: "A", LaunchedAt: "2026-11-20T09:00:00Z", Outcome: outcomeUsed, line: 50})
		}, "logged as used in setup A but has no verdict"},
		{"agent replacement", func(f *sumFixture) {
			f.entries = append(f.entries, instanceLogEntry{InstanceID: "i-0bbbbbbbbbbbbbbbb", Setup: "A", LaunchedAt: "2026-11-20T09:00:00Z", Outcome: outcomeReplaced, Reasons: []string{"daemon_unclean_exit: crashed"}, line: 50})
		}, "is agent-caused"},
		{"side dependent replacement", func(f *sumFixture) {
			f.entries = append(f.entries, instanceLogEntry{InstanceID: "i-0bbbbbbbbbbbbbbbb", Setup: "A", LaunchedAt: "2026-11-20T09:00:00Z", Outcome: outcomeReplaced, Reasons: []string{"rate_off_target"}, line: 50})
		}, "depends on whether the agent was present"},
		{"unknown replacement reason", func(f *sumFixture) {
			f.entries = append(f.entries, instanceLogEntry{InstanceID: "i-0bbbbbbbbbbbbbbbb", Setup: "A", LaunchedAt: "2026-11-20T09:00:00Z", Outcome: outcomeReplaced, Reasons: []string{"agent_crashed"}, line: 50})
		}, "is not a known reason code"},
		{"anomaly replacement", func(f *sumFixture) {
			f.entries = append(f.entries, instanceLogEntry{InstanceID: "i-0bbbbbbbbbbbbbbbb", Setup: "A", LaunchedAt: "2026-11-20T09:00:00Z", Outcome: outcomeReplaced, Reasons: []string{"anomaly_negative_delta"}, line: 50})
		}, "is an anomaly code"},
		{"replaced without reasons", func(f *sumFixture) {
			f.entries = append(f.entries, instanceLogEntry{InstanceID: "i-0bbbbbbbbbbbbbbbb", Setup: "A", LaunchedAt: "2026-11-20T09:00:00Z", Outcome: outcomeReplaced, line: 50})
		}, "is replaced but has no reasons"},
		{"one bad reason among good", func(f *sumFixture) {
			f.entries = append(f.entries, instanceLogEntry{InstanceID: "i-0bbbbbbbbbbbbbbbb", Setup: "A", LaunchedAt: "2026-11-20T09:00:00Z", Outcome: outcomeReplaced, Reasons: []string{"listener", "treatment_check_failed"}, line: 50})
		}, "treatment_check_failed"},
		{"replaced has a verdict", func(f *sumFixture) {
			f.entries[0].Outcome = outcomeReplaced
			f.entries[0].Reasons = []string{"listener"}
		}, "a completed result cannot be set aside"},
		{"duplicate instance id", func(f *sumFixture) {
			f.entries = append(f.entries, f.entries[0])
			f.entries[len(f.entries)-1].line = 60
		}, "is already logged at line 1"},
		{"bad outcome", func(f *sumFixture) { f.entries[0].Outcome = "" }, "outcome"},
		{"bad launched_at", func(f *sumFixture) { f.entries[0].LaunchedAt = "yesterday" }, "launched_at"},
		{"bad instance id", func(f *sumFixture) { f.entries[0].InstanceID = "nope" }, "instance_id"},
	} {
		f := newSumFixture(t, false)
		c.mut(f)
		wantRefusal(t, c.name, f.refusals(), c.want)
	}
}

func TestReplacedReasonProblem(t *testing.T) {
	for reason, bad := range map[string]bool{
		"settle_limit":                  false,
		"settle_limit: host too busy":   false,
		"system_cpu":                    false, // harness
		"instance_launch_failed":        false,
		"instance_lost: unreachable":    false,
		"some_unknown_code":             true, // a made-up reason cannot justify a replacement
		"agent_crashed":                 true,
		"daemon_start":                  true,
		"load_not_drained":              true, // side-dependent
		"anomaly_positive_throughput":   true,
		"anomaly_whatever: with detail": true,
		"":                              true,
		" : only detail":                true,
	} {
		if got := replacedReasonProblem(reason) != ""; got != bad {
			t.Errorf("replacedReasonProblem(%q) refused = %v, want %v", reason, got, bad)
		}
	}
}

func TestLoadInstanceLog(t *testing.T) {
	f := newSumFixture(t, false)
	f.entries = append(f.entries, instanceLogEntry{
		InstanceID: "i-0bbbbbbbbbbbbbbbb", Setup: "A", LaunchedAt: "2026-11-19T09:00:00Z", Outcome: outcomeReplaced, Reasons: []string{codeInstanceLaunchFailed},
	})
	l := f.writeLog()
	if n := len(f.ins); len(l.Entries) != n+1 || l.Entries[n].line != n+1 || len(l.Raw) == 0 {
		t.Fatalf("entries %d, raw %d", len(l.Entries), len(l.Raw))
	}
	if rs := summaryChecks(f.ins, f.labels, l); len(rs) != 0 {
		t.Errorf("a written and reloaded log was refused: %q", rs)
	}
	for name, text := range map[string]string{
		"empty":         "\n\n",
		"not json":      "nope\n",
		"unknown field": `{"instance_id":"i-0123456789abcdef0","setup":"A","launched_at":"2026-11-20T09:00:00Z","outcome":"used","extra":1}` + "\n",
		"two values":    `{"instance_id":"i-0123456789abcdef0"} {"x":1}` + "\n",
	} {
		p := filepath.Join(t.TempDir(), "bad.jsonl")
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := loadInstanceLog(p); err == nil || !strings.Contains(err.Error(), "bad.jsonl") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := loadInstanceLog(filepath.Join(t.TempDir(), "absent.jsonl")); err == nil {
		t.Error("a missing log loaded")
	}
}

// setCPU gives instance i its headline numbers.
func (f *sumFixture) setCPU(i int, mean, lo, hi, adjHi float64) {
	setVerdictCPU(&f.ins[i].V, mean, lo, hi, adjHi)
}

// setVerdictCPU gives a verdict CPU numbers that are consistent with each
// other: the crossover bound equals the t bound, and so does the quoted one.
func setVerdictCPU(v *overheadVerdict, mean, lo, hi, adjHi float64) {
	c := &v.CPUDelta
	st := &c.OnOff.Headline.Stats
	st.Mean, st.CILow, st.CIHigh = mean, lo, hi
	c.CIHigh = ptr(hi)
	c.RateShortfallAdjustmentPct = ptr(adjHi - hi)
	c.AdjustedCIHigh = ptr(adjHi)
	c.QuotedAdjustedHigh = ptr(adjHi)
	if xo := c.CrossoverCI; xo != nil {
		xo.High, xo.RateAdjustment, xo.AdjustedHigh = hi, adjHi-hi, adjHi
		xo.MeanTestFirst, xo.MeanTestSecond, xo.Estimate = mean, mean, mean
	}
}

func TestIntersectionUnion(t *testing.T) {
	// Budget is 3. Setup A is instances 0 to last: each case sets the first and
	// the last, and any between are well within.
	last := protocolInstancesPerSetup - 1
	for _, c := range []struct {
		name     string
		set      func(f *sumFixture)
		code     string
		maxHigh  float64
		maxIndex int
	}{
		{"all within", func(f *sumFixture) {
			f.setCPU(0, 0.5, 0.1, 0.9, 1.0)
			f.setCPU(last, 0.4, 0.0, 0.8, 2.9)
		}, verdictWithin, 2.9, last},
		{"one adjusted bound at the budget", func(f *sumFixture) {
			f.setCPU(0, 0.5, 0.1, 0.9, 1.0)
			f.setCPU(last, 0.6, 0.1, 2.9, 3.0) // raw bound below, adjusted not below
		}, verdictInconclusive, 3.0, last},
		{"one lower bound above the budget", func(f *sumFixture) {
			f.setCPU(0, 0.5, 0.1, 0.9, 1.0)
			f.setCPU(last, 3.6, 3.2, 4.0, 4.1)
		}, verdictExceeds, 4.1, last},
		{"lower bound above even with others inconclusive", func(f *sumFixture) {
			f.setCPU(0, 2.5, 1.0, 5.0, 5.0)
			f.setCPU(last, 3.6, 3.2, 4.0, 4.1)
		}, verdictExceeds, 5.0, 0},
	} {
		f := newSumFixture(t, false)
		for k := 1; k < last; k++ {
			f.setCPU(k, 0.6, 0.1, 1.1, 1.2)
		}
		c.set(f)
		s, err := f.build()
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		h := s.Setups[0].Headline
		if h.VerdictCode != c.code || h.MaxAdjustedCIHigh != c.maxHigh || h.MaxFromInstance != f.ins[c.maxIndex].V.Host.InstanceID {
			t.Errorf("%s: headline %+v, want %s max %v from instance %d", c.name, h, c.code, c.maxHigh, c.maxIndex)
		}
		// The other setup is untouched by A's instances.
		if s.Setups[1].Headline.VerdictCode != verdictWithin {
			t.Errorf("%s: setup B %+v", c.name, s.Setups[1].Headline)
		}
	}
}

func TestSecondaryEstimateHandExample(t *testing.T) {
	// Means 1, 2, 3: mean 2, SD 1, SE 1/sqrt(3), df 2, t 4.3027.
	e, err := secondaryEstimate([]float64{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	se := 1 / math.Sqrt(3)
	half := 4.3027 * se
	for name, p := range map[string][2]float64{
		"mean": {e.Mean, 2}, "sd": {e.SD, 1}, "se": {e.SE, se}, "t": {e.TCrit, 4.3027},
		"low": {e.CILow, 2 - half}, "high": {e.CIHigh, 2 + half},
	} {
		if math.Abs(p[0]-p[1]) > 1e-12 {
			t.Errorf("%s = %v, want %v", name, p[0], p[1])
		}
	}
	if e.K != 3 || e.DF != 2 || e.Label != secondaryLabel || !strings.Contains(e.Label, "never the headline") {
		t.Errorf("%+v", e)
	}
	if _, err := secondaryEstimate([]float64{1}); err == nil {
		t.Error("one mean gave an estimate")
	}
	if u := e.uninformative(); u != "" {
		t.Errorf("k 3 labeled %q", u)
	}

	// Means 1, 3: mean 2, SD sqrt(2), SE 1, df 1, t 12.7062. The estimate is
	// computed as at any k, and labeled uninformative.
	e, err = secondaryEstimate([]float64{1, 3})
	if err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string][2]float64{
		"mean": {e.Mean, 2}, "sd": {e.SD, math.Sqrt(2)}, "se": {e.SE, 1}, "t": {e.TCrit, 12.7062},
		"low": {e.CILow, 2 - 12.7062}, "high": {e.CIHigh, 2 + 12.7062},
	} {
		if math.Abs(p[0]-p[1]) > 1e-12 {
			t.Errorf("k 2: %s = %v, want %v", name, p[0], p[1])
		}
	}
	if e.K != 2 || e.DF != 1 || !strings.Contains(e.uninformative(), "uninformative at k 2: 1 df") {
		t.Errorf("k 2: %+v, label %q", e, e.uninformative())
	}

	// Through the summary: the estimate is over the instance means 1 to k.
	f := newSumFixture(t, false)
	for i := 0; i < protocolInstancesPerSetup; i++ {
		m := float64(i + 1)
		f.setCPU(i, m, m-1, m+1, m+1.5)
	}
	s, err := f.build()
	if err != nil {
		t.Fatal(err)
	}
	k := float64(protocolInstancesPerSetup)
	wantSE := math.Sqrt(k*(k+1)/12) / math.Sqrt(k)
	if g := s.Setups[0].Secondary; g.K != protocolInstancesPerSetup || math.Abs(g.Mean-(k+1)/2) > 1e-12 || math.Abs(g.SE-wantSE) > 1e-12 {
		t.Errorf("summary secondary %+v, want mean %v SE %v", g, (k+1)/2, wantSE)
	}
}

// Below secondaryMinK the text summary shows the CPU and throughput estimates
// and labels both uninformative.
func TestSummaryLabelsAFewInstanceEstimateUninformative(t *testing.T) {
	f := newSumFixture(t, true)
	s, err := f.build()
	if err != nil {
		t.Fatal(err)
	}
	text := s.summary()
	sec, tp := s.Setups[0].Secondary, s.Setups[0].Throughput.Pooled
	if sec == nil || tp == nil {
		t.Fatalf("estimates missing: %+v %+v", sec, s.Setups[0].Throughput)
	}
	for _, want := range []string{"CPU random-effects estimate (" + secondaryLabel, "throughput random-effects estimate (" + secondaryLabel} {
		if !strings.Contains(text, want) {
			t.Errorf("summary text lacks %q", want)
		}
	}
	if protocolInstancesPerSetup >= secondaryMinK {
		if strings.Contains(text, "uninformative") {
			t.Errorf("k %d labeled uninformative:\n%s", protocolInstancesPerSetup, text)
		}
		return
	}
	// Once per estimate, per setup: CPU and throughput, setups A and B.
	if n := strings.Count(text, sec.uninformative()); sec.uninformative() == "" || n != 4 {
		t.Errorf("%d uninformative labels, want 4:\n%s", n, text)
	}
}

func TestSummaryThroughputPooling(t *testing.T) {
	f := newSumFixture(t, true)
	for i := 0; i < protocolInstancesPerSetup; i++ {
		f.ins[i].V.Throughput.OnOff.Headline.Stats.Mean = -float64(i + 1)
	}
	s, err := f.build()
	if err != nil {
		t.Fatal(err)
	}
	tp := s.Setups[0].Throughput
	wantMean := -float64(protocolInstancesPerSetup+1) / 2
	if tp == nil || tp.Pooled == nil || tp.OmittedReason != "" || math.Abs(tp.Pooled.Mean-wantMean) > 1e-12 || len(tp.Instances) != protocolInstancesPerSetup || tp.Instances[0].ClosedW != 64 {
		t.Fatalf("identical W: %+v", tp)
	}
	if !strings.Contains(tp.Pooled.Label, "never the headline") {
		t.Errorf("pooled label %q", tp.Pooled.Label)
	}

	// A different W in one instance: reported per instance, not pooled.
	f = newSumFixture(t, true)
	f.ins[1].V.Host.Closed.ClosedW = 128
	s, err = f.build()
	if err != nil {
		t.Fatalf("a different W must not refuse: %v", err)
	}
	tp = s.Setups[0].Throughput
	if tp.Pooled != nil || !strings.Contains(tp.OmittedReason, "differs") || tp.Instances[1].ClosedW != 128 {
		t.Errorf("different W: %+v", tp)
	}
	if !strings.Contains(s.summary(), "throughput pooled estimate omitted") {
		t.Error("the omission is not in the text")
	}
	// Setup B had identical W throughout and is still pooled.
	if s.Setups[1].Throughput.Pooled == nil {
		t.Error("an unaffected setup lost its pooled estimate")
	}

	// W 0 means missing.
	f = newSumFixture(t, true)
	for i := 0; i < protocolInstancesPerSetup; i++ {
		f.ins[i].V.Host.Closed.ClosedW = 0
	}
	s, err = f.build()
	if err != nil || s.Setups[0].Throughput.Pooled != nil || !strings.Contains(s.Setups[0].Throughput.OmittedReason, "missing") {
		t.Errorf("W 0: %v %+v", err, s.Setups[0].Throughput)
	}

	// No closed reports: no throughput section.
	f = newSumFixture(t, false)
	s, err = f.build()
	if err != nil || s.Setups[0].Throughput != nil || s.Common.ClosedPresent {
		t.Errorf("fixed only: %v %+v", err, s.Setups[0].Throughput)
	}
}

func TestSummaryMemoryAndLoss(t *testing.T) {
	f := newSumFixture(t, false)
	// Setup A's largest is 40 MiB and setup B's 50 MiB, each at its second
	// instance.
	for i := range f.ins {
		f.ins[i].V.Memory.MaxVmHWMBytes = 10 << 20
	}
	f.ins[instIdx(0, 1)].V.Memory.MaxVmHWMBytes = 40 << 20
	f.ins[instIdx(1, 0)].V.Memory.MaxVmHWMBytes = 30 << 20
	f.ins[instIdx(1, 1)].V.Memory.MaxVmHWMBytes = 50 << 20
	f.ins[1].V.Loss.OnTarget = false
	f.ins[1].V.Loss.Blockers = []string{"some_blocker"}
	s, err := f.build()
	if err != nil {
		t.Fatal(err)
	}
	if s.Setups[0].Memory.MaxVmHWM != 40<<20 || s.Setups[1].Memory.MaxVmHWM != 50<<20 || s.Memory.MaxVmHWMBytes != 50<<20 {
		t.Errorf("memory %+v %+v overall %+v", s.Setups[0].Memory, s.Setups[1].Memory, s.Memory)
	}
	if s.Memory.BudgetBytes != memoryTargetBytes || s.Memory.VerdictCode != verdictWithin || !s.Setups[0].Memory.Within {
		t.Errorf("memory verdict %+v", s.Memory)
	}
	if l := s.Setups[0].Loss; l[0].Status != "no_unexplained_loss_supported" || l[1].Status != "not_supported" || l[1].Blockers[0] != "some_blocker" {
		t.Errorf("loss rows %+v", l)
	}
	f.ins[instIdx(1, 0)].V.Memory.MaxVmHWMBytes = memoryTargetBytes
	s, err = f.build()
	if err != nil || s.Memory.VerdictCode != verdictExceeds || s.Setups[1].Memory.Within {
		t.Errorf("at the budget: %v %+v", err, s.Memory)
	}
}

func TestSetupFlags(t *testing.T) {
	var s setupFlags
	for _, v := range []string{"A=a1.json,a2.json,a3.json", "B=b1.json"} {
		if err := s.Set(v); err != nil {
			t.Fatal(err)
		}
	}
	if len(s) != 2 || s[0].Label != "A" || len(s[0].Paths) != 3 || s[1].Paths[0] != "b1.json" {
		t.Errorf("%+v", s)
	}
	for _, bad := range []string{"", "A", "=x.json", "A=", "A=x.json,,y.json", "A B=x.json", "A=z.json"} {
		if err := s.Set(bad); err == nil && bad != "A=z.json" {
			t.Errorf("Set(%q) accepted", bad)
		} else if bad == "A=z.json" && (err == nil || !strings.Contains(err.Error(), "twice")) {
			t.Errorf("a repeated label: %v", err)
		}
	}
}

func TestSummaryCommandRefusesExistingOutput(t *testing.T) {
	f := newSumFixture(t, false)
	l := f.writeLog()
	args := []string{"--instance-log", l.Path}
	setup := func(label string) string {
		var paths []string
		for _, in := range f.ins {
			if in.Setup == label {
				paths = append(paths, in.Path)
			}
		}
		return label + "=" + strings.Join(paths, ",")
	}
	args = append(args, "--setup", setup("A"), "--setup", setup("B"))
	out := filepath.Join(t.TempDir(), "summary.json")

	if err := runOverheadSummaryCmd(append(args, "--out", out)); err != nil {
		t.Fatalf("a clean run: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var s overheadSummary
	if err := json.Unmarshal(data, &s); err != nil || len(s.Setups) != 2 || s.Note != summaryNote {
		t.Fatalf("written summary: %v %+v", err, s)
	}
	err = runOverheadSummaryCmd(append(args, "--out", out))
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("overwrite: %v", err)
	}
	after, _ := os.ReadFile(out)
	if string(after) != string(data) {
		t.Error("the existing output was modified")
	}
	// A partial next to the output also refuses.
	out2 := filepath.Join(t.TempDir(), "s2.json")
	if err := os.WriteFile(out2+".partial", []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runOverheadSummaryCmd(append(args, "--out", out2)); err == nil {
		t.Error("an existing .partial was ignored")
	}
}

func TestSummaryCommandUsageAndRefusals(t *testing.T) {
	f := newSumFixture(t, false)
	l := f.writeLog()
	out := filepath.Join(t.TempDir(), "s.json")
	var short []string
	for k := 0; k < protocolInstancesPerSetup-1; k++ {
		short = append(short, f.ins[k].Path)
	}
	for name, args := range map[string][]string{
		"no setup":          {"--instance-log", l.Path, "--out", out},
		"no instance log":   {"--setup", "A=" + f.ins[0].Path, "--out", out},
		"no out":            {"--setup", "A=" + f.ins[0].Path, "--instance-log", l.Path},
		"one verdict short": {"--setup", "A=" + strings.Join(short, ","), "--instance-log", l.Path, "--out", out},
		"same file twice":   {"--setup", "A=" + f.ins[0].Path + "," + f.ins[0].Path, "--instance-log", l.Path, "--out", out},
		"missing log":       {"--setup", "A=" + f.ins[0].Path, "--instance-log", filepath.Join(t.TempDir(), "x.jsonl"), "--out", out},
	} {
		if err := runOverheadSummaryCmd(args); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("a refused run wrote its output")
	}
}

// rewrite writes verdict i back to its file after an edit, for the command to
// read.
func (f *sumFixture) rewrite(i int) {
	f.t.Helper()
	data, err := json.Marshal(f.ins[i].V)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(f.ins[i].Path, data, 0o644); err != nil {
		f.t.Fatal(err)
	}
}

// A claim with one kernel setup: a single --setup with exactly
// protocolInstancesPerSetup verdicts, through overhead-summary end to end.
func TestSummarySingleSetupEndToEnd(t *testing.T) {
	f := newSumFixtureFor(t, true, "A")
	var paths []string
	for _, in := range f.ins {
		paths = append(paths, in.Path)
	}
	// run runs the command with one --setup A and returns the written summary,
	// or the refusal; a refused run must write nothing.
	run := func(setupPaths []string) (overheadSummary, error) {
		t.Helper()
		l := f.writeLog()
		out := filepath.Join(t.TempDir(), "summary.json")
		if err := runOverheadSummaryCmd([]string{"--setup", "A=" + strings.Join(setupPaths, ","), "--instance-log", l.Path, "--out", out}); err != nil {
			if fileExists(out) {
				t.Errorf("a refused run wrote %s", out)
			}
			return overheadSummary{}, err
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		var s overheadSummary
		if err := json.Unmarshal(data, &s); err != nil {
			t.Fatal(err)
		}
		return s, nil
	}

	s, err := run(paths)
	if err != nil {
		t.Fatalf("a clean single setup: %v", err)
	}
	k := protocolInstancesPerSetup
	if len(s.Setups) != 1 || s.Setups[0].Label != "A" || len(s.Setups[0].Instances) != k || s.InstancesPerSetup != k || s.Note != summaryNote || s.SchemaVersion != summarySchemaVersion {
		t.Fatalf("shape: %+v", s)
	}
	if len(s.Inputs) != k+1 || s.Inputs[k].Role != roleInstanceLog || s.Inputs[0].Role != "verdict:A" {
		t.Errorf("inputs %+v", s.Inputs)
	}
	ss := s.Setups[0]
	if h := ss.Headline; h.VerdictCode != verdictWithin || h.MaxSkippedWorkBound != skippedWorkIncluded || !strings.Contains(h.Verdict, "every instance's rate-adjusted upper bound is below it") {
		t.Errorf("headline %+v", h)
	}
	if ss.Secondary == nil || ss.Secondary.K != k || ss.Throughput == nil || ss.Throughput.Pooled == nil || len(ss.Memory.Instances) != k || len(ss.Loss) != k {
		t.Errorf("setup %+v", ss)
	}
	if s.Memory.VerdictCode != verdictWithin || len(s.Replaced) != 0 {
		t.Errorf("memory %+v, replaced %+v", s.Memory, s.Replaced)
	}
	text := s.summary()
	if !strings.Contains(text, "== Setup A:") || strings.Contains(text, "== Setup B") || !strings.Contains(text, "HEADLINE") {
		t.Errorf("text:\n%s", text)
	}

	// One instance's adjusted bound at the budget makes the headline
	// inconclusive, naming that instance.
	last := k - 1
	f.setCPU(last, 0.6, 0.1, 2.9, 3.0)
	f.rewrite(last)
	s, err = run(paths)
	if err != nil {
		t.Fatal(err)
	}
	if h := s.Setups[0].Headline; h.VerdictCode != verdictInconclusive || h.MaxAdjustedCIHigh != 3.0 || h.MaxFromInstance != f.ins[last].V.Host.InstanceID {
		t.Errorf("at the budget: %+v", h)
	}

	// One verdict short.
	if _, err := run(paths[:k-1]); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("setup A has %d verdicts, the protocol needs exactly %d", k-1, k)) {
		t.Errorf("one verdict short: %v", err)
	}

	// One verdict too many: a fresh instance, logged as used.
	extra := copyVerdict(t, f.ins[0].V)
	h := &extra.Host
	h.BootID, h.MachineID = "00000000-0000-4000-8000-0000000000ee", fmt.Sprintf("%032x", 3000)
	h.LedgerID, h.InstanceID = fmt.Sprintf("%032x", 3001), "i-0eeeeeeeeeeeeeeee"
	data, err := json.Marshal(extra)
	if err != nil {
		t.Fatal(err)
	}
	extraPath := filepath.Join(filepath.Dir(f.logPath), "extra.json")
	if err := os.WriteFile(extraPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	entries := f.entries
	f.entries = append(slices.Clone(entries), instanceLogEntry{InstanceID: h.InstanceID, Setup: "A", LaunchedAt: "2026-11-20T09:00:00Z", LedgerID: h.LedgerID, Outcome: outcomeUsed})
	if _, err := run(append(slices.Clone(paths), extraPath)); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("setup A has %d verdicts, the protocol needs exactly %d", k+1, k)) {
		t.Errorf("one verdict too many: %v", err)
	}

	// The log may only name the setups given.
	f.entries = append(slices.Clone(entries), instanceLogEntry{InstanceID: "i-0bbbbbbbbbbbbbbbb", Setup: "B", LaunchedAt: "2026-11-20T09:00:00Z", Outcome: outcomeReplaced, Reasons: []string{codeInstanceLaunchFailed}})
	if _, err := run(paths); err == nil || !strings.Contains(err.Error(), `setup "B" is not one of the --setup labels`) {
		t.Errorf("a log entry for another setup: %v", err)
	}
}
