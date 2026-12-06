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

func eachOnArm(r *overheadReport, f func(*onArmResult)) {
	for i := range r.Blocks {
		for j := range r.Blocks[i].Arms {
			if a := r.Blocks[i].Arms[j]; a.AgentPresent && a.Agent != nil {
				f(r.Blocks[i].Arms[j].Agent)
			}
		}
	}
}

func writeRaw(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "r.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSchemaV1Refused(t *testing.T) {
	rep := ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil)
	for _, v := range []int{0, 1, overheadSchemaVersion - 1} {
		rep.SchemaVersion = v
		path := writeRaw(t, rep)
		_, err := loadOverheadInput(path)
		if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "schema_version") {
			t.Errorf("schema %d: error %v must name the file and schema_version", v, err)
		}
	}
	// A report with no schema_version at all.
	var m map[string]any
	data, _ := json.Marshal(ohrReport(overheadOnOff, "fixed:1000", ohrOnDeltas, nil))
	_ = json.Unmarshal(data, &m)
	delete(m, "schema_version")
	path := writeRaw(t, m)
	if _, err := loadOverheadInput(path); err == nil || !strings.Contains(err.Error(), "schema_version is missing") {
		t.Errorf("missing schema_version: %v", err)
	}
	rep.SchemaVersion = overheadSchemaVersion
	if _, err := loadOverheadInput(writeRaw(t, rep)); err != nil {
		t.Errorf("current schema: %v", err)
	}
	if err := probeSchemaVersion("x.json", []byte(`{"schema_version": 5}`), 2); err != nil {
		t.Errorf("probe of a newer schema: %v", err)
	}
	if err := probeSchemaVersion("x.json", []byte(`not json`), 2); err == nil {
		t.Error("probe of invalid JSON must error")
	}
}

func TestInputHashes(t *testing.T) {
	fo, fa := ohrFixedPair(t, nil, nil)
	co := ohrWrite(t, ohrReport(overheadOnOff, "closed:64", ohrOnDeltas, make([]float64, 10)), nil)
	ca := ohrWrite(t, ohrReport(overheadAA, "closed:64", ohrAADeltas, make([]float64, 10)), nil)
	cal := ohrCal(t, 64)
	loss := ohrLossDefault(t)
	cost := ohrCostDefault(t)
	v, err := ohrBuildLossCost(t, fo, fa, &co, &ca, cal, loss, cost, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	if v.SchemaVersion != verdictSchemaVersion {
		t.Errorf("verdict schema_version %d, want %d", v.SchemaVersion, verdictSchemaVersion)
	}
	want := []struct {
		role string
		in   overheadInput
	}{{roleFixedOnOff, fo}, {roleFixedAA, fa}, {roleClosedOnOff, co}, {roleClosedAA, ca}}
	want = append(want, struct {
		role string
		in   overheadInput
	}{roleCalibration, cal.asOverheadInput()}, struct {
		role string
		in   overheadInput
	}{roleLossRun, loss.asOverheadInput()}, struct {
		role string
		in   overheadInput
	}{roleBPFCost, cost.asOverheadInput()})
	if len(v.Inputs) != len(want) {
		t.Fatalf("inputs %+v", v.Inputs)
	}
	for i, w := range want {
		data, err := os.ReadFile(w.in.Path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		got := v.Inputs[i]
		if got.Role != w.role || got.Path != w.in.Path || got.SHA256 != hex.EncodeToString(sum[:]) || got.Bytes != len(data) {
			t.Errorf("input %d = %+v, want role %s sha %x bytes %d", i, got, w.role, sum, len(data))
		}
	}
	// The ledger is hashed into the verdict like an input.
	if v.Ledger == nil || v.Ledger.Role != roleLedger || v.Ledger.Bytes == 0 || len(v.Ledger.SHA256) != 64 {
		t.Errorf("ledger record = %+v", v.Ledger)
	}
	data, _ := json.Marshal(v)
	if !strings.Contains(string(data), `"ledger"`) {
		t.Error("the ledger record is missing from the JSON")
	}
}

func TestHostBlock(t *testing.T) {
	fo, fa := ohrFixedPair(t, nil, nil)
	co := ohrWrite(t, ohrReport(overheadOnOff, "closed:64", ohrOnDeltas, make([]float64, 10)), func(m map[string]any) {
		m["num_ips"] = 4
		m["max_idle_pct"] = 1.0
		m["max_connect_error_frac"] = 0.0
	})
	ca := ohrWrite(t, ohrReport(overheadAA, "closed:64", ohrAADeltas, make([]float64, 10)), func(m map[string]any) {
		m["num_ips"] = 4
		m["max_idle_pct"] = 1.0
		m["max_connect_error_frac"] = 0.0
	})
	calRep := ohrCalDefault(64)
	calRep.NumIPs = 4 // the closed reports above dial four addresses
	v, err := ohrBuild(t, fo, fa, &co, &ca, ohrCalPtr(t, calRep), 3, false)
	if err != nil {
		t.Fatal(err)
	}
	h := v.Host
	checks := map[string][2]string{
		"boot_id":          {h.BootID, ohrBootID},
		"machine_id":       {h.MachineID, ohrMachineID},
		"instance_id":      {h.InstanceID, "i-0123456789abcdef0"},
		"instance_type":    {h.InstanceType, "m7i.xlarge"},
		"kernel_release":   {h.KernelRelease, "6.6.0"},
		"preempt_mode":     {h.PreemptMode, "voluntary"},
		"config_hz":        {h.ConfigHZ, "250"},
		"irq accounting":   {h.ConfigIRQTimeAccounting, "y"},
		"virt accounting":  {h.ConfigVirtCPUAccountingGen, "not set"},
		"no_hz_full cfg":   {h.ConfigNoHZFull, "not set"},
		"nohz_full":        {h.NoHZFull, "none"},
		"preempt rcu":      {h.ConfigPreemptRCU, "y"},
		"preempt dynamic":  {h.ConfigPreemptDynamic, "y"},
		"preempt lazy":     {h.ConfigPreemptLazy, "not set"},
		"bench revision":   {h.BenchRevision, "abc123"},
		"bench go":         {h.BenchGoVersion, "go1.27.1"},
		"daemon revision":  {h.DaemonRevision, "abc123"},
		"daemon go":        {h.DaemonGoVersion, "go1.27.1"},
		"tw buckets":       {h.TCPMaxTWBuckets, "131072"},
		"tw reuse":         {h.TCPTWReuse, "2"},
		"port range":       {h.IPLocalPortRange, "32768\t60999"},
		"flags":            {strings.Join(h.DaemonFlags, " "), "run --http <addr> --socket <path>"},
		"fixed load":       {h.Fixed.Load, "fixed:1000"},
		"fixed warmup":     {*h.Fixed.Warmup, "10s"},
		"fixed steady":     {*h.Fixed.Steady, "60s"},
		"fixed settle_max": {*h.Fixed.SettleMax, "5m0s"},
		"seed_source":      {h.Fixed.SeedSource, "derived"},
		"seed_method":      {h.Fixed.SeedMethod, seedMethod},
	}
	for name, c := range checks {
		if c[0] != c[1] {
			t.Errorf("host %s = %q, want %q", name, c[0], c[1])
		}
	}
	if h.BudgetPct != 3 || h.Fixed.Seed != deriveSeed(ohrBootID, overheadOnOff, "fixed:1000") || h.Fixed.BlocksRequested != 10 || *h.Fixed.SettleTW != 100 || *h.Fixed.StealLimitPct != 0 {
		t.Errorf("host fixed %+v budget %v", h.Fixed, h.BudgetPct)
	}
	if h.Closed == nil || h.Closed.ClosedW != 64 || h.Closed.NumIPs != 4 || *h.Closed.MaxIdlePct != 1 || h.Closed.Load != "closed:64" {
		t.Errorf("host closed %+v", h.Closed)
	}
	if h.LossTolerance == nil || *h.LossTolerance != ohrLossTol {
		t.Errorf("host loss_tolerance = %v, want the loss run's %d", h.LossTolerance, ohrLossTol)
	}
	data, _ := json.Marshal(v)
	var m map[string]map[string]any
	_ = json.Unmarshal(data, &m)
	for _, k := range []string{"gates", "protocol_gates", "num_ips", "seed"} {
		if _, ok := m["host"]["fixed"].(map[string]any)[k]; !ok {
			t.Errorf("host.fixed.%s missing from the JSON", k)
		}
	}
	if _, ok := m["host"]["loss_tolerance"]; !ok {
		t.Error("host.loss_tolerance placeholder missing from the JSON")
	}
	// A fixed-only verdict has no closed block.
	v, err = ohrVerdict(t, nil, nil, false)
	if err != nil || v.Host.Closed != nil {
		t.Errorf("fixed only: %v %+v", err, v.Host.Closed)
	}
}

func TestDaemonConfigIsDirty(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*onArmResult)
		want string
	}{
		{"window flag", func(a *onArmResult) { a.Config.Flags = append(a.Config.Flags, "--window", "5s") }, "daemon_config.flags contains --window"},
		{"window flag equals", func(a *onArmResult) { a.Config.Flags = append(a.Config.Flags, "--window=5s") }, "daemon_config.flags contains --window"},
		{"ring poll flag", func(a *onArmResult) { a.Config.Flags = append(a.Config.Flags, "--ring-poll-interval", "10ms") }, "contains --ring-poll-interval"},
		{"collector flag", func(a *onArmResult) { a.Config.Flags = append(a.Config.Flags, "--collector-url", "http://x") }, "contains --collector-url"},
		{"ring poll missing", func(a *onArmResult) { a.Config.RingPollIntervalMS = nil }, "ring_poll_interval_ms is not recorded"},
		{"ring poll other", func(a *onArmResult) { a.Config.RingPollIntervalMS = ptr(uint64(10)) }, "ring_poll_interval_ms is 10"},
		{"collector on", func(a *onArmResult) { a.Config.CollectorEnabled = true }, "collector_enabled is true"},
		{"no flags", func(a *onArmResult) { a.Config.Flags = nil }, "daemon_config.flags is empty"},
	}
	for _, c := range cases {
		mut := func(r *overheadReport) { eachOnArm(r, c.mut) }
		// The calibration's daemon is held to the shipped configuration too, and
		// must match the on arms', so it departs the same way.
		build := func(allowDirty bool) (overheadVerdict, error) {
			on, aa := ohrFixedPair(t, mut, nil)
			cost := ohrCostWith(t, func(r *rateSweepReport) {
				a := onArmResult{Config: r.Provenance.DaemonConfig}
				c.mut(&a)
				r.Provenance.DaemonConfig = a.Config
			})
			return ohrBuildLossCost(t, on, aa, nil, nil, nil, ohrLossDefault(t), cost, 3, allowDirty)
		}
		if _, err := build(false); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: without --allow-dirty error %v, want %q", c.name, err, c.want)
		}
		v, err := build(true)
		if err != nil {
			t.Errorf("%s: --allow-dirty must waive it: %v", c.name, err)
			continue
		}
		if v.Publishable || !hasReason(v.DirtyFindings, c.want) {
			t.Errorf("%s: publishable %v dirty %v", c.name, v.Publishable, v.DirtyFindings)
		}
	}
}

func TestClosedPairMismatchesW5b(t *testing.T) {
	mk := func(mut func(map[string]any)) (overheadInput, overheadInput) {
		on := ohrWrite(t, ohrReport(overheadOnOff, "closed:64", ohrOnDeltas, make([]float64, 10)), func(m map[string]any) {
			m["num_ips"], m["max_idle_pct"], m["max_connect_error_frac"] = 4, 1.0, 0.0
		})
		aa := ohrWrite(t, ohrReport(overheadAA, "closed:64", ohrAADeltas, make([]float64, 10)), func(m map[string]any) {
			m["num_ips"], m["max_idle_pct"], m["max_connect_error_frac"] = 4, 1.0, 0.0
			if mut != nil {
				mut(m)
			}
		})
		return on, aa
	}
	if got := pairMismatches(mk(nil)); len(got) != 0 {
		t.Fatalf("matching pair reports %v", got)
	}
	cases := []struct {
		name string
		mut  func(map[string]any)
		want string
	}{
		{"num_ips", func(m map[string]any) { m["num_ips"] = 2 }, "num_ips differs"},
		{"max_idle_pct", func(m map[string]any) { m["max_idle_pct"] = 5.0 }, "max_idle_pct differs"},
		{"max_connect_error_frac", func(m map[string]any) { m["max_connect_error_frac"] = 0.1 }, "max_connect_error_frac differs"},
		{"max_idle_pct absent", func(m map[string]any) { delete(m, "max_idle_pct") }, "max_idle_pct is recorded in only one"},
		{"gates", func(m map[string]any) { m["gates"].(map[string]any)["closed_max_idle_pct"] = 3.0 }, "gates differ"},
		{"gates rate tolerance", func(m map[string]any) { m["gates"].(map[string]any)["fixed_rate_tolerance"] = 0.5 }, "gates differ"},
	}
	for _, c := range cases {
		if got := pairMismatches(mk(c.mut)); !hasReason(got, c.want) {
			t.Errorf("%s: mismatches %v, want %q", c.name, got, c.want)
		}
	}
}

func TestIdentityRefusals(t *testing.T) {
	cases := []struct {
		name  string
		mutOn func(*overheadReport)
		mutAA func(*overheadReport)
		want  string
	}{
		{"boot id unavailable", func(r *overheadReport) {
			r.Provenance.Host.BootID, r.Provenance.Host.BootIDEnd = "unavailable: x", "unavailable: x"
		}, nil, "provenance.host.boot_id is"},
		{"boot id empty", func(r *overheadReport) { r.Provenance.Host.BootID, r.Provenance.Host.BootIDEnd = "", "" }, nil, "boot id unavailable"},
		{"boot id end differs", nil, func(r *overheadReport) { r.Provenance.Host.BootIDEnd = "other" }, "boot_id_end"},
		{"boot id end missing", func(r *overheadReport) { r.Provenance.Host.BootIDEnd = "" }, nil, "boot_id_end"},
		{"boot differs across inputs", nil, func(r *overheadReport) {
			r.Provenance.Host.BootID, r.Provenance.Host.BootIDEnd = "other", "other"
		}, "inputs are from different boots"},
		{"machine differs across inputs", nil, func(r *overheadReport) { r.Provenance.Host.MachineID = strings.Repeat("a", 32) }, "inputs are from different machines"},
		{"machine unavailable on one", nil, func(r *overheadReport) { r.Provenance.Host.MachineID = "unavailable: x" }, "provenance.host.machine_id"},
	}
	for _, c := range cases {
		// Not waived by --allow-dirty.
		_, err := ohrVerdict(t, c.mutOn, c.mutAA, true)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want %q", c.name, err, c.want)
		}
		if err != nil && !strings.Contains(err.Error(), "r.json") {
			t.Errorf("%s: error must name the file: %v", c.name, err)
		}
	}
	// The closed pair is held to the same boot and machine.
	fo, fa := ohrFixedPair(t, nil, nil)
	other := func(r *overheadReport) { r.Provenance.Host.BootID, r.Provenance.Host.BootIDEnd = "other", "other" }
	on := ohrReport(overheadOnOff, "closed:64", ohrOnDeltas, make([]float64, 10))
	other(&on)
	co := ohrWrite(t, on, nil)
	ca := ohrWrite(t, ohrReport(overheadAA, "closed:64", ohrAADeltas, make([]float64, 10)), nil)
	if _, err := ohrBuild(t, fo, fa, &co, &ca, ohrCal(t, 64), 3, true); err == nil || !strings.Contains(err.Error(), "different boots") {
		t.Errorf("closed report from another boot: %v", err)
	}
}

func TestMachineIDShapeIsUnpublishable(t *testing.T) {
	cases := []struct {
		id   string
		want bool // publishable
	}{
		{ohrMachineID, true},
		{"uninitialized", false},
		{"unavailable: open /etc/machine-id: no such file", false},
		{strings.ToUpper(ohrMachineID), false},
		{ohrMachineID[:31], false},
		{ohrMachineID + "0", false},
		{"", false},
	}
	for _, c := range cases {
		set := func(r *overheadReport) { r.Provenance.Host.MachineID = c.id }
		on, aa := ohrFixedPair(t, set, set)
		loss := ohrLossWith(t, func(r *rateSweepReport) { r.Provenance.Host.MachineID = c.id })
		cost := ohrCostWith(t, func(r *rateSweepReport) { r.Provenance.Host.MachineID = c.id })
		v, err := ohrBuildLossCost(t, on, aa, nil, nil, nil, loss, cost, 3, false)
		if err != nil {
			t.Errorf("%q: %v (a bad shape is unpublishable, not a refusal, when both inputs agree)", c.id, err)
			continue
		}
		if v.Publishable != c.want {
			t.Errorf("%q: publishable %v, want %v (%v)", c.id, v.Publishable, c.want, v.Unpublishable)
		}
		if !c.want && !hasReason(v.Unpublishable, codeMachineIDInvalid+": ") {
			t.Errorf("%q: reasons %v lack code %s", c.id, v.Unpublishable, codeMachineIDInvalid)
		}
	}
}

func TestRevisionRefusals(t *testing.T) {
	bin := func(rev, goV string) binaryInfo {
		return binaryInfo{VCS: vcsInfo{Revision: rev, Modified: "false"}, GoVersion: goV, Race: raceFalse}
	}
	cases := []struct {
		name  string
		mutOn func(*overheadReport)
		mutAA func(*overheadReport)
		want  string
	}{
		{"bench revision", nil, func(r *overheadReport) { r.Provenance.BenchBinary = bin("def456", "go1.27.1") }, "bench_binary.vcs.revision"},
		{"bench go version", nil, func(r *overheadReport) { r.Provenance.BenchBinary = bin("abc123", "go1.26.0") }, "bench_binary.go_version"},
		{"on arm daemon revision", func(r *overheadReport) { eachOnArm(r, func(a *onArmResult) { a.Build = bin("def456", "go1.27.1") }) }, nil, "agent.daemon_binary differs from provenance.daemon_binary: vcs revision"},
		{"on arm daemon go", func(r *overheadReport) { eachOnArm(r, func(a *onArmResult) { a.Build = bin("abc123", "go1.26.0") }) }, nil, "go version"},
		{"report daemon binary", func(r *overheadReport) { r.Provenance.DaemonBinary = bin("def456", "go1.27.1") }, nil, "agent.daemon_binary differs from provenance.daemon_binary"},
		{"on arms flags differ", func(r *overheadReport) {
			ohrArmByLabel(r, 1, "on").Agent.Config.Flags = []string{"run", "--http", "127.0.0.1:1", "--socket", "/a", "--verbose"}
		}, nil, "on arms record different agent.daemon_config.flags"},
	}
	for _, c := range cases {
		_, err := ohrVerdict(t, c.mutOn, c.mutAA, true)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want %q", c.name, err, c.want)
		}
	}

	// Daemon revision and Go version across the fixed and closed on-off reports.
	fo, fa := ohrFixedPair(t, nil, nil)
	ca := ohrWrite(t, ohrReport(overheadAA, "closed:64", ohrAADeltas, make([]float64, 10)), nil)
	for _, c := range []struct {
		name string
		b    binaryInfo
		want string
	}{
		{"revision", bin("def456", "go1.27.1"), "provenance.daemon_binary.vcs.revision"},
		{"go version", bin("abc123", "go1.26.0"), "provenance.daemon_binary.go_version"},
	} {
		on := ohrReport(overheadOnOff, "closed:64", ohrOnDeltas, make([]float64, 10))
		on.Provenance.DaemonBinary = c.b
		eachOnArm(&on, func(a *onArmResult) { a.Build = c.b })
		co := ohrWrite(t, on, nil)
		if _, err := ohrBuild(t, fo, fa, &co, &ca, ohrCal(t, 64), 3, true); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("closed daemon %s: error %v, want %q", c.name, err, c.want)
		}
	}
	// A closed report built with another bench revision is refused too.
	cOn := ohrReport(overheadOnOff, "closed:64", ohrOnDeltas, make([]float64, 10))
	cOn.Provenance.BenchBinary = bin("def456", "go1.27.1")
	co := ohrWrite(t, cOn, nil)
	if _, err := ohrBuild(t, fo, fa, &co, &ca, ohrCal(t, 64), 3, true); err == nil || !strings.Contains(err.Error(), "bench_binary.vcs.revision") {
		t.Errorf("closed bench revision: %v", err)
	}
}

func TestHostCarriesLedgerID(t *testing.T) {
	s := newOhrScenario(t, false)
	s.recordAll()
	v, err := s.verdict()
	if err != nil {
		t.Fatal(err)
	}
	if v.Host.LedgerID != s.book.load().Header.LedgerID || !ledgerIDPattern.MatchString(v.Host.LedgerID) {
		t.Errorf("host.ledger_id = %q, want the ledger header's %q", v.Host.LedgerID, s.book.load().Header.LedgerID)
	}
	// Without a ledger the id is empty (and the verdict is unpublishable).
	fo, fa := ohrFixedPair(t, nil, nil)
	v, err = buildOverheadVerdict(fo, fa, nil, nil, nil, nil, nil, nil, 3, false)
	if err != nil || v.Host.LedgerID != "" {
		t.Errorf("no ledger: %v host.ledger_id = %q", err, v.Host.LedgerID)
	}
}
