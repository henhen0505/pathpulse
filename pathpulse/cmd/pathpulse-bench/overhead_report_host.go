package main

// overhead-report identity, configuration and provenance checks, and the
// verdict's inputs[] and host block.
//
// Refusal classes: contradictory inputs (different boot or machine, revision
// mismatch, a daemon binary that is not the one the report names) refuse
// outright. Build or configuration problems (unshipped daemon flags) are dirty:
// refused unless --allow-dirty, and then never publishable. A missing
// ingredient (a machine id of the wrong shape) is an unpublishable reason.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// shippedRingPollMS is the daemon's default ring poll interval in
// milliseconds. A published run must use it, so a result describes the
// shipped daemon; a Linux test ties it to agent.DefaultRingPollInterval.
const shippedRingPollMS = 50

// machineIDPattern is the shape of /etc/machine-id. systemd's
// "uninitialized" placeholder does not match.
var machineIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Unpublishable reason codes owned by this file. Each reason in the verdict's
// list starts with its code, then a colon.
const codeMachineIDInvalid = "machine_id_invalid"

// Input roles in the verdict's inputs[].
const (
	roleFixedOnOff  = "fixed-onoff"
	roleFixedAA     = "fixed-aa"
	roleClosedOnOff = "closed-onoff"
	roleClosedAA    = "closed-aa"
)

// daemonFlagsNotShipped are the daemon flags a published run must not set:
// each one changes what the daemon does from its shipped default.
var daemonFlagsNotShipped = []string{"--window", "--ring-poll-interval", "--collector-url"}

type roleInput struct {
	Role string
	In   overheadInput
}

// inputRecord names one input file and the hash of exactly the bytes parsed.
type inputRecord struct {
	Role   string `json:"role"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}

func recordInput(role string, in overheadInput) inputRecord {
	sum := sha256.Sum256(in.Raw)
	return inputRecord{Role: role, Path: in.Path, SHA256: hex.EncodeToString(sum[:]), Bytes: len(in.Raw)}
}

func flagIs(arg, name string) bool {
	return arg == name || strings.HasPrefix(arg, name+"=")
}

// daemonConfigProblems lists how an on arm's recorded daemon configuration
// departs from the shipped one. who names the arm.
func daemonConfigProblems(who string, c daemonConfig) []string {
	var out []string
	if len(c.Flags) == 0 {
		out = append(out, fmt.Sprintf("%s: daemon_config.flags is empty (flags unavailable: %q), so the configuration cannot be checked", who, c.FlagsUnavailable))
	}
	for _, name := range daemonFlagsNotShipped {
		if slices.ContainsFunc(c.Flags, func(a string) bool { return flagIs(a, name) }) {
			out = append(out, fmt.Sprintf("%s: daemon_config.flags contains %s, which a published run must not set", who, name))
		}
	}
	switch p := c.RingPollIntervalMS; {
	case p == nil:
		out = append(out, who+": daemon_config.ring_poll_interval_ms is not recorded")
	case *p != shippedRingPollMS:
		out = append(out, fmt.Sprintf("%s: daemon_config.ring_poll_interval_ms is %d, not the shipped %d", who, *p, shippedRingPollMS))
	}
	if c.CollectorEnabled {
		out = append(out, who+": daemon_config.collector_enabled is true; the collector must be off")
	}
	return out
}

// normalizeFlags replaces the per-run values (loopback address and socket
// path) so the flag lists of different arms are comparable.
func normalizeFlags(args []string) []string {
	out := make([]string, len(args))
	copy(out, args)
	for i := 0; i+1 < len(out); i++ {
		switch out[i] {
		case "--http":
			out[i+1] = "<addr>"
		case "--socket":
			out[i+1] = "<path>"
		}
	}
	return out
}

// onArmFlags returns the normalized daemon flags of the first on arm with an
// agent record, whether there was one, and whether every such arm agrees.
func onArmFlags(in overheadInput) (flags []string, found, consistent bool) {
	consistent = true
	for _, b := range in.Rep.Blocks {
		for _, a := range b.Arms {
			if !a.AgentPresent || a.Agent == nil {
				continue
			}
			f := normalizeFlags(a.Agent.Config.Flags)
			if !found {
				flags, found = f, true
			} else if !slices.Equal(flags, f) {
				consistent = false
			}
		}
	}
	return flags, found, consistent
}

// binaryDiffers names the fields on which two binary records differ.
func binaryDiffers(a, b binaryInfo) []string {
	var out []string
	if a.VCS.Revision != b.VCS.Revision {
		out = append(out, fmt.Sprintf("vcs revision %q vs %q", a.VCS.Revision, b.VCS.Revision))
	}
	if a.VCS.Modified != b.VCS.Modified {
		out = append(out, fmt.Sprintf("vcs.modified %q vs %q", a.VCS.Modified, b.VCS.Modified))
	}
	if a.GoVersion != b.GoVersion {
		out = append(out, fmt.Sprintf("go version %q vs %q", a.GoVersion, b.GoVersion))
	}
	if a.Race != b.Race {
		out = append(out, fmt.Sprintf("race %q vs %q", a.Race, b.Race))
	}
	return out
}

// identityRefusals checks that every input is one boot of one machine: each
// boot id available and unchanged over the run, equal across inputs, and one
// machine id across inputs.
func identityRefusals(ins []roleInput) []string {
	var out []string
	for _, r := range ins {
		h := r.In.Rep.Provenance.Host
		switch {
		case !idAvailable(h.BootID):
			out = append(out, fmt.Sprintf("%s: provenance.host.boot_id is %q: boot id unavailable", r.In.Path, h.BootID))
		case h.BootIDEnd != h.BootID:
			out = append(out, fmt.Sprintf("%s: provenance.host.boot_id_end %q differs from boot_id %q: the host rebooted or the end id was not recorded", r.In.Path, h.BootIDEnd, h.BootID))
		}
	}
	first := ins[0]
	for _, r := range ins[1:] {
		if x, y := first.In.Rep.Provenance.Host.BootID, r.In.Rep.Provenance.Host.BootID; x != y {
			out = append(out, fmt.Sprintf("%s: provenance.host.boot_id %q differs from %s's %q: inputs are from different boots", r.In.Path, y, first.In.Path, x))
		}
		if x, y := first.In.Rep.Provenance.Host.MachineID, r.In.Rep.Provenance.Host.MachineID; x != y {
			out = append(out, fmt.Sprintf("%s: provenance.host.machine_id %q differs from %s's %q: inputs are from different machines", r.In.Path, y, first.In.Path, x))
		}
		// The TCP sysctls decide the TIME_WAIT and port regime. An A/A that ran
		// under another one does not control the on-off, and a loss run or a
		// calibration under another one does not describe the same host.
		a, b := first.In.Rep.Provenance.Host, r.In.Rep.Provenance.Host
		for _, s := range []struct{ name, x, y string }{
			{"tcp_max_tw_buckets", a.TCPMaxTWBuckets, b.TCPMaxTWBuckets},
			{"tcp_tw_reuse", a.TCPTWReuse, b.TCPTWReuse},
			{"ip_local_port_range", a.IPLocalPortRange, b.IPLocalPortRange},
		} {
			if s.x != s.y {
				out = append(out, fmt.Sprintf("%s: provenance.host.%s %q differs from %s's %q: the inputs ran under different TCP settings", r.In.Path, s.name, s.y, first.In.Path, s.x))
			}
		}
	}
	return out
}

// machineIDUnpublishable lists inputs whose machine id has the wrong shape.
func machineIDUnpublishable(ins []roleInput) []string {
	var out []string
	for _, r := range ins {
		if id := r.In.Rep.Provenance.Host.MachineID; !machineIDPattern.MatchString(id) {
			out = append(out, fmt.Sprintf("%s: %s: provenance.host.machine_id %q does not match %s", codeMachineIDInvalid, r.In.Path, id, machineIDPattern))
		}
	}
	return out
}

// revisionRefusals checks that the binaries are the same across inputs: the
// bench everywhere, the daemon across the on-off reports, and each on arm's
// daemon against the report's own daemon record.
func revisionRefusals(ins []roleInput) []string {
	var out []string
	first := ins[0]
	for _, r := range ins[1:] {
		a, b := first.In.Rep.Provenance.BenchBinary, r.In.Rep.Provenance.BenchBinary
		if a.VCS.Revision != b.VCS.Revision {
			out = append(out, fmt.Sprintf("%s: provenance.bench_binary.vcs.revision %q differs from %s's %q", r.In.Path, b.VCS.Revision, first.In.Path, a.VCS.Revision))
		}
		if a.GoVersion != b.GoVersion {
			out = append(out, fmt.Sprintf("%s: provenance.bench_binary.go_version %q differs from %s's %q", r.In.Path, b.GoVersion, first.In.Path, a.GoVersion))
		}
	}
	var onoffs []roleInput
	for _, r := range ins {
		if r.In.Rep.OverheadMode == overheadOnOff {
			onoffs = append(onoffs, r)
		}
	}
	for i, r := range onoffs {
		if i > 0 {
			base := onoffs[0]
			a, b := base.In.Rep.Provenance.DaemonBinary, r.In.Rep.Provenance.DaemonBinary
			if a.VCS.Revision != b.VCS.Revision {
				out = append(out, fmt.Sprintf("%s: provenance.daemon_binary.vcs.revision %q differs from %s's %q", r.In.Path, b.VCS.Revision, base.In.Path, a.VCS.Revision))
			}
			if a.GoVersion != b.GoVersion {
				out = append(out, fmt.Sprintf("%s: provenance.daemon_binary.go_version %q differs from %s's %q", r.In.Path, b.GoVersion, base.In.Path, a.GoVersion))
			}
		}
		for _, blk := range r.In.Rep.Blocks {
			for _, arm := range blk.Arms {
				if !arm.AgentPresent || arm.Agent == nil {
					continue
				}
				if d := binaryDiffers(arm.Agent.Build, r.In.Rep.Provenance.DaemonBinary); len(d) > 0 {
					out = append(out, fmt.Sprintf("%s: block %d on arm agent.daemon_binary differs from provenance.daemon_binary: %s", r.In.Path, blk.Index, strings.Join(d, "; ")))
				}
			}
		}
		if _, _, ok := onArmFlags(r.In); !ok {
			out = append(out, fmt.Sprintf("%s: on arms record different agent.daemon_config.flags", r.In.Path))
		}
	}
	// The loss run's daemon is the running one the sweep attached to; it must be
	// the same build as the on-off reports'.
	for _, r := range ins {
		if (r.Role != roleLossRun && r.Role != roleBPFCost) || len(onoffs) == 0 {
			continue
		}
		base := onoffs[0]
		a, b := base.In.Rep.Provenance.DaemonBinary, r.In.Rep.Provenance.DaemonBinary
		if a.VCS.Revision != b.VCS.Revision {
			out = append(out, fmt.Sprintf("%s: provenance.daemon_binary.vcs.revision %q differs from %s's %q", r.In.Path, b.VCS.Revision, base.In.Path, a.VCS.Revision))
		}
		if a.GoVersion != b.GoVersion {
			out = append(out, fmt.Sprintf("%s: provenance.daemon_binary.go_version %q differs from %s's %q", r.In.Path, b.GoVersion, base.In.Path, a.GoVersion))
		}
	}
	if len(onoffs) == 2 {
		a, _, _ := onArmFlags(onoffs[0].In)
		b, _, _ := onArmFlags(onoffs[1].In)
		if !slices.Equal(a, b) {
			out = append(out, fmt.Sprintf("%s: on arm agent.daemon_config.flags %v differ from %s's %v", onoffs[1].In.Path, b, onoffs[0].In.Path, a))
		}
	}
	return out
}

// loadHost is the run configuration of one on-off report (its A/A report is
// checked equal by pairMismatches).
type loadHost struct {
	Load              string        `json:"load"`
	ClosedW           int           `json:"closed_w,omitempty"`
	BlocksRequested   int           `json:"blocks_requested"`
	Warmup            *string       `json:"warmup"`
	Steady            *string       `json:"steady"`
	SettleTW          *uint64       `json:"settle_tw"`
	SettleMax         *string       `json:"settle_max"`
	NumIPs            int           `json:"num_ips"`
	MaxIdlePct        *float64      `json:"max_idle_pct"`
	MaxConnectErrFrac *float64      `json:"max_connect_error_frac"`
	StealLimitPct     *float64      `json:"steal_limit_pct"`
	Gates             gateConstants `json:"gates"`
	ProtocolGates     gateConstants `json:"protocol_gates"`
	Seed              uint64        `json:"seed"`
	SeedSource        string        `json:"seed_source"`
	SeedMethod        string        `json:"seed_method"`
}

// verdictHost is the machine and configuration the result describes.
type verdictHost struct {
	BootID       string `json:"boot_id"`
	MachineID    string `json:"machine_id"`
	InstanceID   string `json:"instance_id"`
	InstanceType string `json:"instance_type"`
	// LedgerID is the header id of the run ledger the verdict was checked
	// against; empty when no ledger was given.
	LedgerID string `json:"ledger_id"`

	KernelRelease              string `json:"kernel_release"`
	PreemptMode                string `json:"preempt_mode"`
	ConfigHZ                   string `json:"config_hz"`
	ConfigIRQTimeAccounting    string `json:"config_irq_time_accounting"`
	ConfigVirtCPUAccountingGen string `json:"config_virt_cpu_accounting_gen"`
	ConfigNoHZFull             string `json:"config_no_hz_full"`
	ConfigPreemptRCU           string `json:"config_preempt_rcu"`
	ConfigPreemptDynamic       string `json:"config_preempt_dynamic"`
	ConfigPreemptLazy          string `json:"config_preempt_lazy"`
	NoHZFull                   string `json:"nohz_full"`

	TCPMaxTWBuckets  string `json:"tcp_max_tw_buckets"`
	TCPTWReuse       string `json:"tcp_tw_reuse"`
	IPLocalPortRange string `json:"ip_local_port_range"`

	BenchRevision   string `json:"bench_revision"`
	BenchGoVersion  string `json:"bench_go_version"`
	DaemonRevision  string `json:"daemon_revision"`
	DaemonGoVersion string `json:"daemon_go_version"`
	// DaemonFlags are the on arms' flags with the per-run address and
	// socket path replaced by placeholders.
	DaemonFlags []string `json:"daemon_flags"`

	BudgetPct float64   `json:"budget_pct"`
	Fixed     loadHost  `json:"fixed"`
	Closed    *loadHost `json:"closed,omitempty"`
	// LossTolerance is the loss run's recorded tolerance; null when no loss run
	// was given.
	LossTolerance *float64 `json:"loss_tolerance"`
}

func newLoadHost(in overheadInput) loadHost {
	r, b := in.Rep, in.Extra.Provenance.BenchConfig
	h := loadHost{
		Load: r.Load, BlocksRequested: r.Requested,
		Warmup: b.Warmup, Steady: b.Steady, SettleTW: b.SettleTW, SettleMax: b.SettleMax,
		NumIPs: r.NumIPs, MaxIdlePct: r.MaxIdlePct, MaxConnectErrFrac: r.MaxConnectErrFrac,
		StealLimitPct: in.Extra.StealLimitPct, Gates: r.Gates, ProtocolGates: r.ProtocolGates,
		Seed: r.Seed, SeedSource: r.SeedSource, SeedMethod: r.SeedMethod,
	}
	if arg, ok := strings.CutPrefix(r.Load, loadClosed+":"); ok {
		if w, err := strconv.Atoi(arg); err == nil {
			h.ClosedW = w
		}
	}
	return h
}

// buildHost fills the host block from the fixed on-off report, plus the
// closed on-off report when given. The inputs have passed the identity checks.
func buildHost(fixed overheadInput, closed *overheadInput, budget float64) verdictHost {
	p := fixed.Rep.Provenance
	h := verdictHost{
		BootID: p.Host.BootID, MachineID: p.Host.MachineID, InstanceID: p.Host.InstanceID, InstanceType: p.InstanceType,
		KernelRelease: p.Host.KernelRelease, PreemptMode: p.Host.PreemptMode,
		ConfigHZ: p.Host.ConfigHZ, ConfigIRQTimeAccounting: p.Host.ConfigIRQTimeAccounting,
		ConfigVirtCPUAccountingGen: p.Host.ConfigVirtCPUAccountGen, ConfigNoHZFull: p.Host.ConfigNoHZFull,
		ConfigPreemptRCU: p.Host.ConfigPreemptRCU, ConfigPreemptDynamic: p.Host.ConfigPreemptDynamic, ConfigPreemptLazy: p.Host.ConfigPreemptLazy,
		NoHZFull:        p.Host.NoHZFull,
		TCPMaxTWBuckets: p.Host.TCPMaxTWBuckets, TCPTWReuse: p.Host.TCPTWReuse, IPLocalPortRange: p.Host.IPLocalPortRange,
		BenchRevision: p.BenchBinary.VCS.Revision, BenchGoVersion: p.BenchBinary.GoVersion,
		DaemonRevision: p.DaemonBinary.VCS.Revision, DaemonGoVersion: p.DaemonBinary.GoVersion,
		BudgetPct: budget, Fixed: newLoadHost(fixed),
	}
	h.DaemonFlags, _, _ = onArmFlags(fixed)
	if h.DaemonFlags == nil {
		h.DaemonFlags = []string{}
	}
	if closed != nil {
		c := newLoadHost(*closed)
		h.Closed = &c
	}
	return h
}
