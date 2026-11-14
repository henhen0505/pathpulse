package main

import (
	"debug/buildinfo"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"time"
)

func unavailable(reason string) string { return "unavailable: " + reason }

const redactedValue = "REDACTED"

type vcsInfo struct {
	Revision string `json:"revision"`
	Modified string `json:"modified"`
}

// binaryInfo is the build identity of a binary. Unavailable is set when its
// build info could not be read.
type binaryInfo struct {
	VCS         vcsInfo `json:"vcs"`
	GoVersion   string  `json:"go_version"`
	Race        bool    `json:"race,omitempty"`
	Unavailable string  `json:"unavailable,omitempty"`
}

type hostInfo struct {
	KernelRelease   string `json:"kernel_release"`
	VCPUs           int    `json:"vcpus"`
	CPUModel        string `json:"cpu_model"`
	PreemptMode     string `json:"preempt_mode"`
	BPFStatsEnabled string `json:"bpf_stats_enabled"`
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
	now             func() time.Time
}

var liveProvenance = provenanceSources{
	readFile:        os.ReadFile,
	benchBuildInfo:  debug.ReadBuildInfo,
	daemonBuildInfo: buildinfo.ReadFile,
	numCPU:          runtime.NumCPU,
	now:             time.Now,
}

const (
	kernelReleasePath = "/proc/sys/kernel/osrelease"
	cpuInfoPath       = "/proc/cpuinfo"
	preemptPath       = "/sys/kernel/debug/sched/preempt"
	bpfStatsPath      = "/proc/sys/kernel/bpf_stats_enabled"
)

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
		}
	}

	exe := fmt.Sprintf("/proc/%d/exe", agentPID)
	if bi, err := src.daemonBuildInfo(exe); err != nil {
		p.DaemonBinary = binaryInfo{
			VCS:         vcsInfo{Revision: "unknown", Modified: "unknown"},
			GoVersion:   "unknown",
			Unavailable: unavailable(err.Error()),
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
	}
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			b.VCS.Revision = s.Value
		case "vcs.modified":
			b.VCS.Modified = s.Value
		case "-race":
			b.Race = s.Value == "true"
		}
	}
	return b
}

func collectHost(src provenanceSources) hostInfo {
	h := hostInfo{VCPUs: src.numCPU()}
	h.KernelRelease = readTrimmed(src, kernelReleasePath)
	h.PreemptMode = activePreemptMode(readTrimmed(src, preemptPath))
	h.BPFStatsEnabled = readTrimmed(src, bpfStatsPath)

	data, err := src.readFile(cpuInfoPath)
	if err != nil {
		h.CPUModel = unavailable(err.Error())
	} else if model, ok := parseCPUModel(string(data)); ok {
		h.CPUModel = model
	} else {
		h.CPUModel = unavailable("no model name field in " + cpuInfoPath)
	}
	return h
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
		return unavailable(err.Error())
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
		c.FlagsUnavailable = unavailable(err.Error())
	} else {
		c.Flags, c.CollectorEnabled = parseDaemonFlags(data)
	}

	if m == nil {
		c.RingPollNote = unavailable("no /metrics snapshot")
	} else if v, err := ringPollIntervalMS(m); err != nil {
		c.RingPollNote = unavailable(err.Error())
	} else {
		c.RingPollIntervalMS = &v
	}
	return c
}

// parseDaemonFlags splits a NUL-separated cmdline into arguments,
// redacting the --collector-token value in both the separate and the =
// forms, and reports whether --collector-url is present.
func parseDaemonFlags(cmdline []byte) (args []string, collectorEnabled bool) {
	args = []string{}
	trimmed := strings.TrimRight(string(cmdline), "\x00")
	if trimmed == "" {
		return args, false
	}
	redactNext := false
	for _, a := range strings.Split(trimmed, "\x00") {
		if redactNext {
			args = append(args, redactedValue)
			redactNext = false
			continue
		}
		if strings.HasPrefix(a, "-") {
			name, _, hasValue := strings.Cut(strings.TrimLeft(a, "-"), "=")
			switch name {
			case "collector-token":
				if hasValue {
					a = a[:strings.Index(a, "=")+1] + redactedValue
				} else {
					redactNext = true
				}
			case "collector-url":
				collectorEnabled = true
			}
		}
		args = append(args, a)
	}
	return args, collectorEnabled
}
