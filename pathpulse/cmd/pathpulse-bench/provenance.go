package main

import (
	"debug/buildinfo"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"
)

func unavailable(reason string) string { return "unavailable: " + reason }

// unavailableErr is unavailable for a failed read. A permission error says
// what to do about it: the daemon's /proc/<pid>/exe and debugfs need root.
func unavailableErr(err error) string {
	if errors.Is(err, fs.ErrPermission) {
		return unavailable("permission denied (run pathpulse-bench with sudo)")
	}
	return unavailable(err.Error())
}

const redactedValue = "REDACTED"

type vcsInfo struct {
	Revision string `json:"revision"`
	Modified string `json:"modified"`
}

// binaryInfo is the build identity of a binary. Unavailable is set when its
// build info could not be read. Race is a string, not a bool, so "false" (the
// build info was read and has no -race setting) differs from "unknown" (it
// could not be read): "true", "false" or "unknown".
type binaryInfo struct {
	VCS         vcsInfo `json:"vcs"`
	GoVersion   string  `json:"go_version"`
	Race        string  `json:"race"`
	Unavailable string  `json:"unavailable,omitempty"`
}

const (
	raceTrue    = "true"
	raceFalse   = "false"
	raceUnknown = "unknown"
)

// hostInfo is the host a run ran on. MemTotal is the /proc/meminfo value as
// written (for example "16384000 kB"); Hypervisor is "true" or "false" from
// the cpuinfo flags (on a CPU whose cpuinfo has no flags line, such as arm,
// it is unavailable); the remaining sysctls are the raw /proc/sys values.
type hostInfo struct {
	KernelRelease    string `json:"kernel_release"`
	VCPUs            int    `json:"vcpus"`
	CPUModel         string `json:"cpu_model"`
	PreemptMode      string `json:"preempt_mode"`
	PreemptSource    string `json:"preempt_mode_source"`
	Lockdown         string `json:"lockdown"`
	LockdownRaw      string `json:"lockdown_raw"`
	BPFStatsEnabled  string `json:"bpf_stats_enabled"`
	MemTotal         string `json:"mem_total"`
	Hypervisor       string `json:"hypervisor"`
	IPLocalPortRange string `json:"ip_local_port_range"`
	TCPTWReuse       string `json:"tcp_tw_reuse"`
	Somaxconn        string `json:"somaxconn"`

	// Identity: ties a result to one boot of one machine. BootIDEnd is set by
	// finishProvenance; a value different from BootID means a reboot during
	// the run. InstanceID is the cloud instance id, only when the DMI asset
	// tag has the shape of one.
	BootID     string `json:"boot_id"`
	BootIDEnd  string `json:"boot_id_end,omitempty"`
	MachineID  string `json:"machine_id"`
	InstanceID string `json:"instance_id"`

	// Kernel CPU-accounting config. Each CONFIG_ value is as the config
	// writes it or "not set"; KconfigSource says which file it came from.
	// NoHZFull is the runtime nohz_full CPU list ("none" when empty).
	KconfigSource           string `json:"kconfig_source"`
	ConfigHZ                string `json:"config_hz"`
	ConfigIRQTimeAccounting string `json:"config_irq_time_accounting"`
	ConfigVirtCPUAccountGen string `json:"config_virt_cpu_accounting_gen"`
	ConfigNoHZFull          string `json:"config_no_hz_full"`
	// The preemption build config. With the runtime preempt_mode above it says
	// whether a BPF program can be preempted on this kernel.
	ConfigPreemptRCU     string `json:"config_preempt_rcu"`
	ConfigPreemptDynamic string `json:"config_preempt_dynamic"`
	ConfigPreemptLazy    string `json:"config_preempt_lazy"`
	NoHZFull             string `json:"nohz_full"`
	Cmdline              string `json:"cmdline"`

	// Clocksource is the kernel's current clocksource. CRIU is "absent" or the
	// path of the criu binary; AppArmorRestrictUnprivilegedUserns is the raw
	// sysctl value or "absent". The last two show whether this host could run the
	// CRIU or TCP_REPAIR connects the protocol excludes.
	Clocksource                        string `json:"clocksource"`
	CRIU                               string `json:"criu"`
	AppArmorRestrictUnprivilegedUserns string `json:"apparmor_restrict_unprivileged_userns"`

	TCPMaxTWBuckets string `json:"tcp_max_tw_buckets"`
	// The three TCP sysctls again at the end of the run, set by finishProvenance:
	// a value different from the start means it changed during the run.
	TCPMaxTWBucketsEnd  string `json:"tcp_max_tw_buckets_end,omitempty"`
	TCPTWReuseEnd       string `json:"tcp_tw_reuse_end,omitempty"`
	IPLocalPortRangeEnd string `json:"ip_local_port_range_end,omitempty"`
}

type daemonConfig struct {
	Flags              []string `json:"flags"`
	FlagsUnavailable   string   `json:"flags_unavailable,omitempty"`
	CollectorEnabled   bool     `json:"collector_enabled"`
	RingPollIntervalMS *uint64  `json:"ring_poll_interval_ms"`
	RingPollNote       string   `json:"ring_poll_interval_note,omitempty"`
}

type provenance struct {
	StartedAt    string       `json:"started_at"`
	EndedAt      string       `json:"ended_at,omitempty"`
	BenchBinary  binaryInfo   `json:"bench_binary"`
	DaemonBinary binaryInfo   `json:"daemon_binary"`
	Host         hostInfo     `json:"host"`
	DaemonConfig daemonConfig `json:"daemon_config"`
	InstanceType string       `json:"instance_type"`
	BenchConfig  any          `json:"bench_config"`
}

// provenanceSources are the inputs collectProvenance reads, injectable so
// tests can fail each one.
type provenanceSources struct {
	readFile        func(name string) ([]byte, error)
	benchBuildInfo  func() (*debug.BuildInfo, bool)
	daemonBuildInfo func(exePath string) (*debug.BuildInfo, error)
	numCPU          func() int
	lookPath        func(file string) (string, error)
	now             func() time.Time
}

var liveProvenance = provenanceSources{
	readFile:        os.ReadFile,
	benchBuildInfo:  debug.ReadBuildInfo,
	daemonBuildInfo: buildinfo.ReadFile,
	numCPU:          runtime.NumCPU,
	lookPath:        exec.LookPath,
	now:             time.Now,
}

const (
	kernelReleasePath = "/proc/sys/kernel/osrelease"
	cpuInfoPath       = "/proc/cpuinfo"
	preemptPath       = "/sys/kernel/debug/sched/preempt"
	lockdownPath      = "/sys/kernel/security/lockdown"
	bpfStatsPath      = "/proc/sys/kernel/bpf_stats_enabled"
	memInfoPath       = "/proc/meminfo"

	ipLocalPortRangePath = "/proc/sys/net/ipv4/ip_local_port_range"
	tcpTWReusePath       = "/proc/sys/net/ipv4/tcp_tw_reuse"
	somaxconnPath        = "/proc/sys/net/core/somaxconn"
	tcpMaxTWBucketsPath  = "/proc/sys/net/ipv4/tcp_max_tw_buckets"

	apparmorUsernsPath = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"

	bootIDPath    = "/proc/sys/kernel/random/boot_id"
	machineIDPath = "/etc/machine-id"
	// assetTagPath holds the instance id on AWS Nitro hosts. product_uuid is
	// not read: it needs root and the asset tag is enough.
	assetTagPath = "/sys/devices/virtual/dmi/id/board_asset_tag"
	noHZFullPath = "/sys/devices/system/cpu/nohz_full"
	cmdlinePath  = "/proc/cmdline"
)

var instanceIDPattern = regexp.MustCompile(`^i-[0-9a-f]{8,17}$`)

// readInstanceID returns the instance id from the DMI asset tag, or an
// unavailable reason when the tag is unreadable or is not an instance id.
func readInstanceID(src provenanceSources) string {
	v := readTrimmed(src, assetTagPath)
	if strings.HasPrefix(v, "unavailable: ") || instanceIDPattern.MatchString(v) {
		return v
	}
	if len(v) > 40 {
		v = v[:40] + "..."
	}
	return unavailable(fmt.Sprintf("%s %q is not an instance id", assetTagPath, v))
}

// readCRIU is "absent" when criu is not on the PATH, else the path found.
func readCRIU(src provenanceSources) string {
	path, err := src.lookPath("criu")
	switch {
	case err == nil:
		return path
	case errors.Is(err, exec.ErrNotFound):
		return "absent"
	}
	return unavailable(err.Error())
}

// readAppArmorUserns is the raw value of the AppArmor unprivileged-userns
// sysctl, or "absent" on a kernel without it.
func readAppArmorUserns(src provenanceSources) string {
	data, err := src.readFile(apparmorUsernsPath)
	switch {
	case err == nil:
		return strings.TrimSpace(string(data))
	case errors.Is(err, fs.ErrNotExist):
		return "absent"
	}
	return unavailableErr(err)
}

// readNoHZFull reads the runtime nohz_full CPU list. The file exists on
// kernels built with CONFIG_NO_HZ_FULL and is empty when no CPU is
// tickless, which is recorded as "none".
func readNoHZFull(src provenanceSources) string {
	data, err := src.readFile(noHZFullPath)
	if err != nil {
		return unavailableErr(err)
	}
	if s := strings.TrimSpace(string(data)); s != "" {
		return s
	}
	return "none"
}

// finishProvenance stamps the end of a run: the end time, plus the boot id and
// the TIME_WAIT and port-range sysctls read again, so a reboot or a sysctl
// change between start and end is visible.
func finishProvenance(p *provenance, src provenanceSources) {
	p.EndedAt = src.now().UTC().Format(time.RFC3339)
	p.Host.BootIDEnd = readTrimmed(src, bootIDPath)
	p.Host.TCPMaxTWBucketsEnd = readTrimmed(src, tcpMaxTWBucketsPath)
	p.Host.TCPTWReuseEnd = readTrimmed(src, tcpTWReusePath)
	p.Host.IPLocalPortRangeEnd = readTrimmed(src, ipLocalPortRangePath)
}

// collectProvenance gathers the run's provenance. Every source fails soft:
// a source that cannot be read is recorded as unavailable with its reason.
// daemonMetrics is the /metrics snapshot already taken by the identity
// check; it may be nil.
func collectProvenance(src provenanceSources, agentPID int, daemonMetrics map[string]uint64, instanceType string, benchConfig any) provenance {
	p := provenance{
		StartedAt:    src.now().UTC().Format(time.RFC3339),
		InstanceType: instanceType,
		BenchConfig:  benchConfig,
	}

	if bi, ok := src.benchBuildInfo(); ok {
		p.BenchBinary = binaryFromBuildInfo(bi)
	} else {
		p.BenchBinary = binaryInfo{
			VCS:       vcsInfo{Revision: "unknown", Modified: "unknown"},
			GoVersion: runtime.Version(),
			Race:      raceUnknown,
		}
	}

	exe := fmt.Sprintf("/proc/%d/exe", agentPID)
	if bi, err := src.daemonBuildInfo(exe); err != nil {
		p.DaemonBinary = binaryInfo{
			VCS:         vcsInfo{Revision: "unknown", Modified: "unknown"},
			GoVersion:   "unknown",
			Race:        raceUnknown,
			Unavailable: unavailableErr(err),
		}
	} else {
		p.DaemonBinary = binaryFromBuildInfo(bi)
	}

	p.Host = collectHost(src)
	p.DaemonConfig = collectDaemonConfig(src, agentPID, daemonMetrics)
	return p
}

func binaryFromBuildInfo(bi *debug.BuildInfo) binaryInfo {
	b := binaryInfo{
		VCS:       vcsInfo{Revision: "unknown", Modified: "unknown"},
		GoVersion: bi.GoVersion,
		Race:      raceFalse,
	}
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			b.VCS.Revision = s.Value
		case "vcs.modified":
			b.VCS.Modified = s.Value
		case "-race":
			if s.Value == "true" {
				b.Race = raceTrue
			}
		}
	}
	return b
}

func collectHost(src provenanceSources) hostInfo {
	h := hostInfo{VCPUs: src.numCPU()}
	h.KernelRelease = readTrimmed(src, kernelReleasePath)
	h.PreemptMode, h.PreemptSource = preemptMode(src, h.KernelRelease)
	h.Lockdown, h.LockdownRaw = lockdownState(src)
	h.BPFStatsEnabled = readTrimmed(src, bpfStatsPath)
	h.IPLocalPortRange = readTrimmed(src, ipLocalPortRangePath)
	h.TCPTWReuse = readTrimmed(src, tcpTWReusePath)
	h.Somaxconn = readTrimmed(src, somaxconnPath)
	h.TCPMaxTWBuckets = readTrimmed(src, tcpMaxTWBucketsPath)
	h.Clocksource = readTrimmed(src, clocksourcePath)
	h.CRIU = readCRIU(src)
	h.AppArmorRestrictUnprivilegedUserns = readAppArmorUserns(src)
	h.BootID = readTrimmed(src, bootIDPath)
	h.MachineID = readTrimmed(src, machineIDPath)
	h.InstanceID = readInstanceID(src)
	acct := readAccountingConfig(src, h.KernelRelease)
	h.KconfigSource, h.ConfigHZ, h.ConfigIRQTimeAccounting = acct.Source, acct.HZ, acct.IRQTimeAccounting
	h.ConfigVirtCPUAccountGen, h.ConfigNoHZFull = acct.VirtCPUAccountGen, acct.NoHZFull
	h.ConfigPreemptRCU, h.ConfigPreemptDynamic, h.ConfigPreemptLazy = acct.PreemptRCU, acct.PreemptDynamic, acct.PreemptLazy
	h.NoHZFull = readNoHZFull(src)
	h.Cmdline = readTrimmed(src, cmdlinePath)

	data, err := src.readFile(cpuInfoPath)
	if err != nil {
		h.CPUModel = unavailableErr(err)
		h.Hypervisor = unavailableErr(err)
	} else {
		if model, ok := parseCPUModel(string(data)); ok {
			h.CPUModel = model
		} else {
			h.CPUModel = unavailable("no model name field in " + cpuInfoPath)
		}
		if hv, ok := parseHypervisor(string(data)); ok {
			h.Hypervisor = strconv.FormatBool(hv)
		} else {
			h.Hypervisor = unavailable("no flags field in " + cpuInfoPath)
		}
	}

	data, err = src.readFile(memInfoPath)
	if err != nil {
		h.MemTotal = unavailableErr(err)
	} else if v, ok := parseMemTotal(string(data)); ok {
		h.MemTotal = v
	} else {
		h.MemTotal = unavailable("no MemTotal field in " + memInfoPath)
	}
	return h
}

// parseHypervisor reports whether the first cpuinfo flags line lists
// "hypervisor". ok is false when there is no flags line.
func parseHypervisor(cpuinfo string) (hypervisor, ok bool) {
	for _, line := range strings.Split(cpuinfo, "\n") {
		key, val, found := strings.Cut(line, ":")
		if found && strings.TrimSpace(key) == "flags" {
			return slices.Contains(strings.Fields(val), "hypervisor"), true
		}
	}
	return false, false
}

// parseMemTotal returns the MemTotal value as /proc/meminfo writes it
// ("16384000 kB").
func parseMemTotal(meminfo string) (string, bool) {
	for _, line := range strings.Split(meminfo, "\n") {
		key, val, ok := strings.Cut(line, ":")
		if ok && key == "MemTotal" {
			if v := strings.Join(strings.Fields(val), " "); v != "" {
				return v, true
			}
		}
	}
	return "", false
}

// activePreemptMode returns the mode the kernel marks as active in
// /sys/kernel/debug/sched/preempt, which lists every mode and wraps the
// active one in parentheses ("(none) voluntary full"). Anything without a
// parenthesized entry, including an "unavailable: ..." value, is returned as is.
func activePreemptMode(s string) string {
	for _, field := range strings.Fields(s) {
		if len(field) > 2 && strings.HasPrefix(field, "(") && strings.HasSuffix(field, ")") {
			return field[1 : len(field)-1]
		}
	}
	return s
}

func readTrimmed(src provenanceSources, path string) string {
	data, err := src.readFile(path)
	if err != nil {
		return unavailableErr(err)
	}
	s := strings.TrimSpace(string(data))
	if s == "" {
		return unavailable(path + " is empty")
	}
	return s
}

func parseCPUModel(cpuinfo string) (string, bool) {
	for _, line := range strings.Split(cpuinfo, "\n") {
		key, val, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(key) == "model name" {
			if v := strings.TrimSpace(val); v != "" {
				return v, true
			}
		}
	}
	return "", false
}

func collectDaemonConfig(src provenanceSources, agentPID int, m map[string]uint64) daemonConfig {
	c := daemonConfig{Flags: []string{}}
	data, err := src.readFile(fmt.Sprintf("/proc/%d/cmdline", agentPID))
	if err != nil {
		c.FlagsUnavailable = unavailableErr(err)
	} else {
		c.Flags, c.CollectorEnabled = parseDaemonFlags(data)
	}

	if m == nil {
		c.RingPollNote = unavailable("no /metrics snapshot")
	} else if v, err := ringPollIntervalMS(m); err != nil {
		c.RingPollNote = unavailableErr(err)
	} else {
		c.RingPollIntervalMS = &v
	}
	return c
}

// redactCollectorURL keeps the scheme, host, port and path of a collector URL
// and drops the userinfo, query and fragment. A value that does not parse as
// an absolute URL with a host is replaced entirely, since nothing in it can
// be told apart from a secret.
func redactCollectorURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return redactedValue
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}

// parseDaemonFlags splits a NUL-separated cmdline into arguments, redacting
// the --collector-token value and the userinfo and query of the
// --collector-url value in both the separate and the = forms. It reports
// whether --collector-url has a non-empty value.
func parseDaemonFlags(cmdline []byte) (args []string, collectorEnabled bool) {
	args = []string{}
	// Only the terminator is dropped, so a final empty argument survives.
	trimmed := strings.TrimSuffix(string(cmdline), "\x00")
	if trimmed == "" {
		return args, false
	}
	pending := ""
	for _, a := range strings.Split(trimmed, "\x00") {
		switch pending {
		case "collector-token":
			a = redactedValue
		case "collector-url":
			if a != "" {
				collectorEnabled = true
				a = redactCollectorURL(a)
			}
		}
		if pending != "" {
			pending = ""
			args = append(args, a)
			continue
		}
		if strings.HasPrefix(a, "-") {
			name, value, hasValue := strings.Cut(strings.TrimLeft(a, "-"), "=")
			switch name {
			case "collector-token":
				if hasValue {
					a = a[:strings.Index(a, "=")+1] + redactedValue
				} else {
					pending = name
				}
			case "collector-url":
				if !hasValue {
					pending = name
				} else if value != "" {
					collectorEnabled = true
					a = a[:strings.Index(a, "=")+1] + redactCollectorURL(value)
				}
			}
		}
		args = append(args, a)
	}
	return args, collectorEnabled
}
