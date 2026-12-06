package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"reflect"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

func nul(args ...string) []byte { return []byte(strings.Join(args, "\x00") + "\x00") }

func TestParseDaemonFlags(t *testing.T) {
	tests := []struct {
		name          string
		cmdline       []byte
		want          []string
		wantCollector bool
	}{
		{"empty", nil, []string{}, false},
		{"no token", nul("pathpulse", "run", "--ring-poll-interval", "50ms"), []string{"pathpulse", "run", "--ring-poll-interval", "50ms"}, false},
		{"separate form", nul("pathpulse", "run", "--collector-url", "https://c.example", "--collector-token", "s3cret", "--window", "5s"),
			[]string{"pathpulse", "run", "--collector-url", "https://c.example", "--collector-token", "REDACTED", "--window", "5s"}, true},
		{"equals form", nul("pathpulse", "run", "--collector-token=s3cret", "--collector-url=https://c.example"),
			[]string{"pathpulse", "run", "--collector-token=REDACTED", "--collector-url=https://c.example"}, true},
		{"single dash both forms", nul("pathpulse", "-collector-token", "a", "-collector-token=b"),
			[]string{"pathpulse", "-collector-token", "REDACTED", "-collector-token=REDACTED"}, false},
		{"token without value", nul("pathpulse", "--collector-token"), []string{"pathpulse", "--collector-token"}, false},
		{"token only collector-url absent", nul("pathpulse", "--collector-token", "x"), []string{"pathpulse", "--collector-token", "REDACTED"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, collector := parseDaemonFlags(tt.cmdline)
			if !reflect.DeepEqual(got, tt.want) || collector != tt.wantCollector {
				t.Errorf("parseDaemonFlags = %q, %v; want %q, %v", got, collector, tt.want, tt.wantCollector)
			}
			for _, a := range got {
				if strings.Contains(a, "s3cret") {
					t.Errorf("token leaked in %q", a)
				}
			}
		})
	}
}

func goodSources(files map[string]string) provenanceSources {
	return provenanceSources{
		readFile: func(name string) ([]byte, error) {
			if v, ok := files[name]; ok {
				return []byte(v), nil
			}
			return nil, fmt.Errorf("open %s: %w", name, os.ErrNotExist)
		},
		benchBuildInfo: func() (*debug.BuildInfo, bool) {
			return &debug.BuildInfo{GoVersion: "go1.27.1", Settings: []debug.BuildSetting{
				{Key: "vcs.revision", Value: "abc123"}, {Key: "vcs.modified", Value: "false"},
			}}, true
		},
		daemonBuildInfo: func(exe string) (*debug.BuildInfo, error) {
			return &debug.BuildInfo{GoVersion: "go1.27.1", Settings: []debug.BuildSetting{
				{Key: "vcs.revision", Value: "def456"}, {Key: "vcs.modified", Value: "true"}, {Key: "-race", Value: "true"},
			}}, nil
		},
		numCPU:   func() int { return 8 },
		lookPath: func(file string) (string, error) { return "/usr/sbin/" + file, nil },
		now:      func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
	}
}

func fullFiles() map[string]string {
	return map[string]string{
		kernelReleasePath:    "6.6.0-test\n",
		cpuInfoPath:          "processor\t: 0\nmodel name\t: Test CPU @ 3GHz\nflags\t\t: fpu vme hypervisor lm\n",
		memInfoPath:          "MemTotal:       16384000 kB\nMemFree:        1 kB\n",
		ipLocalPortRangePath: "32768\t60999\n",
		tcpTWReusePath:       "2\n",
		somaxconnPath:        "4096\n",
		tcpMaxTWBucketsPath:  "32768\n",
		bootIDPath:           "boot-1\n",
		machineIDPath:        "machine-1\n",
		assetTagPath:         "i-0123456789abcdef0\n",
		noHZFullPath:         "\n",
		cmdlinePath:          "ro quiet\n",
		preemptPath:          "none voluntary (full)\n",
		bpfStatsPath:         "1\n",
		clocksourcePath:      "tsc\n",
		apparmorUsernsPath:   "1\n",
		lockdownPath:         "[none] integrity confidentiality\n",
		"/proc/42/cmdline":   string(nul("pathpulse", "run", "--collector-url=https://u.example", "--collector-token", "tok")),
	}
}

func TestCollectProvenanceFull(t *testing.T) {
	ring := map[string]uint64{"ring_poll_interval_ms": 50}
	files := fullFiles()
	files["/boot/config-6.6.0-test"] = "CONFIG_HZ=1000\nCONFIG_IRQ_TIME_ACCOUNTING=y\n"
	p := collectProvenance(goodSources(files), 42, ring, "c7i.xlarge", map[string]any{"repeats": 3})

	if p.StartedAt != "2026-01-02T03:04:05Z" || p.EndedAt != "" {
		t.Errorf("timestamps = %q / %q", p.StartedAt, p.EndedAt)
	}
	if p.BenchBinary.VCS != (vcsInfo{Revision: "abc123", Modified: "false"}) || p.BenchBinary.GoVersion != "go1.27.1" {
		t.Errorf("bench binary = %+v", p.BenchBinary)
	}
	if p.DaemonBinary.VCS != (vcsInfo{Revision: "def456", Modified: "true"}) || p.DaemonBinary.Race != "true" || p.DaemonBinary.Unavailable != "" {
		t.Errorf("daemon binary = %+v", p.DaemonBinary)
	}
	want := hostInfo{KernelRelease: "6.6.0-test", VCPUs: 8, CPUModel: "Test CPU @ 3GHz", PreemptMode: "full", PreemptSource: "debugfs", Lockdown: "none", LockdownRaw: "[none] integrity confidentiality", BPFStatsEnabled: "1",
		MemTotal: "16384000 kB", Hypervisor: "true", IPLocalPortRange: "32768	60999", TCPTWReuse: "2", Somaxconn: "4096",
		Clocksource: "tsc", CRIU: "/usr/sbin/criu", AppArmorRestrictUnprivilegedUserns: "1",
		BootID: "boot-1", MachineID: "machine-1", InstanceID: "i-0123456789abcdef0", TCPMaxTWBuckets: "32768",
		KconfigSource: kconfigBootFile, ConfigHZ: "1000", ConfigIRQTimeAccounting: "y", ConfigVirtCPUAccountGen: "not set", ConfigNoHZFull: "not set",
		ConfigPreemptRCU: "not set", ConfigPreemptDynamic: "not set", ConfigPreemptLazy: "not set",
		NoHZFull: "none", Cmdline: "ro quiet"}
	if p.Host != want {
		t.Errorf("host = %+v, want %+v", p.Host, want)
	}
	dc := p.DaemonConfig
	if !dc.CollectorEnabled || dc.RingPollIntervalMS == nil || *dc.RingPollIntervalMS != 50 {
		t.Errorf("daemon config = %+v", dc)
	}
	if !reflect.DeepEqual(dc.Flags, []string{"pathpulse", "run", "--collector-url=https://u.example", "--collector-token", "REDACTED"}) {
		t.Errorf("flags = %q", dc.Flags)
	}
	if p.InstanceType != "c7i.xlarge" {
		t.Errorf("instance type = %q", p.InstanceType)
	}
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "tok\"") {
		t.Errorf("serialized provenance leaks the token: %s", data)
	}
}

func TestCollectProvenanceFailSoft(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(files map[string]string, src *provenanceSources, metrics *map[string]uint64)
		check  func(t *testing.T, p provenance)
	}{
		{"no bench build info", func(_ map[string]string, s *provenanceSources, _ *map[string]uint64) {
			s.benchBuildInfo = func() (*debug.BuildInfo, bool) { return nil, false }
		}, func(t *testing.T, p provenance) {
			if p.BenchBinary.VCS.Revision != "unknown" || p.BenchBinary.VCS.Modified != "unknown" || p.BenchBinary.GoVersion == "" {
				t.Errorf("bench binary = %+v", p.BenchBinary)
			}
		}},
		{"daemon exe unreadable", func(_ map[string]string, s *provenanceSources, _ *map[string]uint64) {
			s.daemonBuildInfo = func(string) (*debug.BuildInfo, error) { return nil, fmt.Errorf("open: %w", fs.ErrPermission) }
		}, func(t *testing.T, p provenance) {
			if p.DaemonBinary.Unavailable != "unavailable: permission denied (run pathpulse-bench with sudo)" || p.DaemonBinary.VCS.Revision != "unknown" {
				t.Errorf("daemon binary = %+v", p.DaemonBinary)
			}
		}},
		{"kernel release", func(f map[string]string, _ *provenanceSources, _ *map[string]uint64) { delete(f, kernelReleasePath) },
			func(t *testing.T, p provenance) { wantUnavailable(t, "kernel_release", p.Host.KernelRelease) }},
		{"cpuinfo missing", func(f map[string]string, _ *provenanceSources, _ *map[string]uint64) { delete(f, cpuInfoPath) },
			func(t *testing.T, p provenance) { wantUnavailable(t, "cpu_model", p.Host.CPUModel) }},
		{"cpuinfo without model name", func(f map[string]string, _ *provenanceSources, _ *map[string]uint64) {
			f[cpuInfoPath] = "processor : 0\n"
		}, func(t *testing.T, p provenance) { wantUnavailable(t, "cpu_model", p.Host.CPUModel) }},
		{"preempt needs root", func(f map[string]string, _ *provenanceSources, _ *map[string]uint64) { delete(f, preemptPath) },
			func(t *testing.T, p provenance) { wantUnavailable(t, "preempt_mode", p.Host.PreemptMode) }},
		{"bpf stats", func(f map[string]string, _ *provenanceSources, _ *map[string]uint64) { delete(f, bpfStatsPath) },
			func(t *testing.T, p provenance) { wantUnavailable(t, "bpf_stats_enabled", p.Host.BPFStatsEnabled) }},
		{"clocksource unreadable", func(f map[string]string, _ *provenanceSources, _ *map[string]uint64) { delete(f, clocksourcePath) },
			func(t *testing.T, p provenance) { wantUnavailable(t, "clocksource", p.Host.Clocksource) }},
		{"criu absent", func(_ map[string]string, s *provenanceSources, _ *map[string]uint64) {
			s.lookPath = func(file string) (string, error) { return "", &exec.Error{Name: file, Err: exec.ErrNotFound} }
		}, func(t *testing.T, p provenance) {
			if p.Host.CRIU != "absent" {
				t.Errorf("criu = %q, want absent", p.Host.CRIU)
			}
		}},
		{"criu lookup fails", func(_ map[string]string, s *provenanceSources, _ *map[string]uint64) {
			s.lookPath = func(string) (string, error) { return "", fs.ErrPermission }
		}, func(t *testing.T, p provenance) { wantUnavailable(t, "criu", p.Host.CRIU) }},
		{"apparmor sysctl absent", func(f map[string]string, _ *provenanceSources, _ *map[string]uint64) { delete(f, apparmorUsernsPath) },
			func(t *testing.T, p provenance) {
				if p.Host.AppArmorRestrictUnprivilegedUserns != "absent" {
					t.Errorf("apparmor = %q, want absent", p.Host.AppArmorRestrictUnprivilegedUserns)
				}
			}},
		{"empty file", func(f map[string]string, _ *provenanceSources, _ *map[string]uint64) { f[bpfStatsPath] = "\n" },
			func(t *testing.T, p provenance) { wantUnavailable(t, "bpf_stats_enabled", p.Host.BPFStatsEnabled) }},
		{"cmdline", func(f map[string]string, _ *provenanceSources, _ *map[string]uint64) { delete(f, "/proc/42/cmdline") },
			func(t *testing.T, p provenance) {
				if !strings.HasPrefix(p.DaemonConfig.FlagsUnavailable, "unavailable: ") || p.DaemonConfig.CollectorEnabled || len(p.DaemonConfig.Flags) != 0 {
					t.Errorf("daemon config = %+v", p.DaemonConfig)
				}
			}},
		{"ring poll gauge missing", func(_ map[string]string, _ *provenanceSources, m *map[string]uint64) { *m = map[string]uint64{} },
			func(t *testing.T, p provenance) {
				if p.DaemonConfig.RingPollIntervalMS != nil || !strings.HasPrefix(p.DaemonConfig.RingPollNote, "unavailable: ") {
					t.Errorf("daemon config = %+v", p.DaemonConfig)
				}
			}},
		{"no metrics snapshot", func(_ map[string]string, _ *provenanceSources, m *map[string]uint64) { *m = nil },
			func(t *testing.T, p provenance) {
				if p.DaemonConfig.RingPollIntervalMS != nil || !strings.HasPrefix(p.DaemonConfig.RingPollNote, "unavailable: ") {
					t.Errorf("daemon config = %+v", p.DaemonConfig)
				}
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := fullFiles()
			src := goodSources(files)
			metrics := map[string]uint64{"ring_poll_interval_ms": 50}
			tt.mutate(files, &src, &metrics)
			p := collectProvenance(src, 42, metrics, "", nil)
			tt.check(t, p)
			if p.StartedAt == "" {
				t.Error("a failed source dropped the start time")
			}
		})
	}
}

func wantUnavailable(t *testing.T, field, got string) {
	t.Helper()
	if !strings.HasPrefix(got, "unavailable: ") {
		t.Errorf("%s = %q, want an unavailable: reason", field, got)
	}
}

func TestCollectProvenanceLiveDoesNotPanic(t *testing.T) {
	p := collectProvenance(liveProvenance, os.Getpid(), nil, "", nil)
	if p.StartedAt == "" || p.Host.VCPUs <= 0 || p.BenchBinary.GoVersion == "" {
		t.Errorf("live provenance = %+v", p)
	}
}

func TestActivePreemptMode(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"(none) voluntary full", "none"},
		{"none (voluntary) full", "voluntary"},
		{"none voluntary (full)", "full"},
		{"voluntary", "voluntary"},
		{"unavailable: permission denied", "unavailable: permission denied"},
		{"() none", "() none"},
	} {
		if got := activePreemptMode(tc.in); got != tc.want {
			t.Errorf("activePreemptMode(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseDaemonFlagsCollectorURL(t *testing.T) {
	tests := []struct {
		name        string
		cmdline     []byte
		want        []string
		wantEnabled bool
	}{
		{"separate form strips userinfo and query",
			nul("pathpulse", "run", "--collector-url", "https://user:pw@c.example:8443/v1/ingest?key=abc#frag", "--window", "1h"),
			[]string{"pathpulse", "run", "--collector-url", "https://c.example:8443/v1/ingest", "--window", "1h"}, true},
		{"equals form strips userinfo and query",
			nul("pathpulse", "run", "--collector-url=https://user:pw@c.example/p?token=abc"),
			[]string{"pathpulse", "run", "--collector-url=https://c.example/p"}, true},
		{"single dash", nul("pathpulse", "-collector-url", "http://tok@c.example"),
			[]string{"pathpulse", "-collector-url", "http://c.example"}, true},
		{"plain url unchanged", nul("pathpulse", "--collector-url=https://c.example:9/a/b"),
			[]string{"pathpulse", "--collector-url=https://c.example:9/a/b"}, true},
		{"unparseable value is replaced", nul("pathpulse", "--collector-url=secret-without-scheme"),
			[]string{"pathpulse", "--collector-url=REDACTED"}, true},
		{"empty equals value is disabled", nul("pathpulse", "run", "--collector-url="),
			[]string{"pathpulse", "run", "--collector-url="}, false},
		{"empty separate value is disabled", nul("pathpulse", "--collector-url", "", "--window", "1h"),
			[]string{"pathpulse", "--collector-url", "", "--window", "1h"}, false},
		{"empty separate value as last argument is disabled", nul("pathpulse", "--collector-url", ""),
			[]string{"pathpulse", "--collector-url", ""}, false},
		{"flag without value is disabled", nul("pathpulse", "--collector-url"),
			[]string{"pathpulse", "--collector-url"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, enabled := parseDaemonFlags(tt.cmdline)
			if !reflect.DeepEqual(got, tt.want) || enabled != tt.wantEnabled {
				t.Errorf("parseDaemonFlags = %q, %v; want %q, %v", got, enabled, tt.want, tt.wantEnabled)
			}
			for _, a := range got {
				for _, secret := range []string{"pw", "abc", "user:", "tok@", "secret-without"} {
					if strings.Contains(a, secret) {
						t.Errorf("secret %q leaked in %q", secret, a)
					}
				}
			}
		})
	}
}

func TestRaceField(t *testing.T) {
	mk := func(settings ...debug.BuildSetting) *debug.BuildInfo {
		return &debug.BuildInfo{GoVersion: "go1.27.1", Settings: settings}
	}
	tests := []struct {
		name     string
		daemon   func(string) (*debug.BuildInfo, error)
		wantRace string
	}{
		{"race build", func(string) (*debug.BuildInfo, error) {
			return mk(debug.BuildSetting{Key: "-race", Value: "true"}), nil
		}, "true"},
		{"plain build", func(string) (*debug.BuildInfo, error) { return mk(), nil }, "false"},
		{"unreadable", func(string) (*debug.BuildInfo, error) { return nil, fs.ErrNotExist }, "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := goodSources(fullFiles())
			src.daemonBuildInfo = tt.daemon
			p := collectProvenance(src, 42, nil, "", nil)
			if p.DaemonBinary.Race != tt.wantRace {
				t.Errorf("race = %q, want %q", p.DaemonBinary.Race, tt.wantRace)
			}
			data, err := json.Marshal(p.DaemonBinary)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(data), `"race":"`+tt.wantRace+`"`) {
				t.Errorf("serialized binary lacks an explicit race field: %s", data)
			}
		})
	}
	src := goodSources(fullFiles())
	src.benchBuildInfo = func() (*debug.BuildInfo, bool) { return nil, false }
	if p := collectProvenance(src, 42, nil, "", nil); p.BenchBinary.Race != "unknown" {
		t.Errorf("bench race without build info = %q, want unknown", p.BenchBinary.Race)
	}
}

func TestHostFailSoftAndPermissionMessage(t *testing.T) {
	const sudoHint = "unavailable: permission denied (run pathpulse-bench with sudo)"
	denied := fmt.Errorf("open: %w", fs.ErrPermission)
	tests := []struct {
		name  string
		path  string
		field func(h hostInfo) string
	}{
		{"mem total", memInfoPath, func(h hostInfo) string { return h.MemTotal }},
		{"hypervisor", cpuInfoPath, func(h hostInfo) string { return h.Hypervisor }},
		{"port range", ipLocalPortRangePath, func(h hostInfo) string { return h.IPLocalPortRange }},
		{"tw reuse", tcpTWReusePath, func(h hostInfo) string { return h.TCPTWReuse }},
		{"somaxconn", somaxconnPath, func(h hostInfo) string { return h.Somaxconn }},
		{"preempt", preemptPath, func(h hostInfo) string { return h.PreemptMode }},
	}
	for _, tt := range tests {
		t.Run(tt.name+" missing", func(t *testing.T) {
			files := fullFiles()
			delete(files, tt.path)
			h := collectProvenance(goodSources(files), 42, nil, "", nil).Host
			wantUnavailable(t, tt.name, tt.field(h))
			if strings.Contains(tt.field(h), "sudo") {
				t.Errorf("not-exist error mentions sudo: %q", tt.field(h))
			}
		})
		t.Run(tt.name+" denied", func(t *testing.T) {
			src := goodSources(fullFiles())
			inner := src.readFile
			src.readFile = func(name string) ([]byte, error) {
				if name == tt.path {
					return nil, denied
				}
				return inner(name)
			}
			h := collectProvenance(src, 42, nil, "", nil).Host
			if got := tt.field(h); got != sudoHint {
				t.Errorf("%s = %q, want %q", tt.name, got, sudoHint)
			}
		})
	}

	t.Run("daemon exe denied", func(t *testing.T) {
		src := goodSources(fullFiles())
		src.daemonBuildInfo = func(string) (*debug.BuildInfo, error) { return nil, denied }
		if got := collectProvenance(src, 42, nil, "", nil).DaemonBinary.Unavailable; got != sudoHint {
			t.Errorf("unavailable = %q, want %q", got, sudoHint)
		}
	})
}

func TestParseHypervisorAndMemTotal(t *testing.T) {
	hv := []struct {
		name, in string
		want, ok bool
	}{
		{"set", "flags\t: fpu hypervisor lm\n", true, true},
		{"unset", "flags\t: fpu lm\n", false, true},
		{"substring is not the flag", "flags\t: fpu nothypervisor\n", false, true},
		{"first flags line decides", "flags : a\nflags : hypervisor\n", false, true},
		{"no flags line", "model name : x\n", false, false},
		{"empty", "", false, false},
	}
	for _, tt := range hv {
		got, ok := parseHypervisor(tt.in)
		if got != tt.want || ok != tt.ok {
			t.Errorf("parseHypervisor %s = %v, %v; want %v, %v", tt.name, got, ok, tt.want, tt.ok)
		}
	}
	mem := []struct {
		name, in, want string
		ok             bool
	}{
		{"normal", "MemTotal:       16384000 kB\nMemFree: 1 kB\n", "16384000 kB", true},
		{"other fields only", "MemFree: 1 kB\n", "", false},
		{"empty value", "MemTotal:\n", "", false},
		{"prefix key ignored", "MemTotalX: 5 kB\n", "", false},
	}
	for _, tt := range mem {
		got, ok := parseMemTotal(tt.in)
		if got != tt.want || ok != tt.ok {
			t.Errorf("parseMemTotal %s = %q, %v; want %q, %v", tt.name, got, ok, tt.want, tt.ok)
		}
	}
}

func TestPreemptFromBootConfig(t *testing.T) {
	cfg := func(set ...string) string {
		var b strings.Builder
		b.WriteString("# CONFIG_PREEMPT_RT is not set\nCONFIG_PREEMPT_COUNT=y\nCONFIG_PREEMPT_NONE_BEHAVIOUR=y\n")
		for _, s := range set {
			b.WriteString("CONFIG_" + s + "=y\n")
		}
		return b.String()
	}
	tests := []struct {
		name string
		cfg  string
		want string
		err  string
	}{
		{"none", cfg("PREEMPT_NONE"), "none (boot-config, not dynamic)", ""},
		{"voluntary", cfg("PREEMPT_VOLUNTARY"), "voluntary (boot-config, not dynamic)", ""},
		{"full", cfg("PREEMPT"), "full (boot-config, not dynamic)", ""},
		{"lazy", cfg("PREEMPT_LAZY"), "lazy (boot-config, not dynamic)", ""},
		{"rt", cfg("PREEMPT_RT"), "rt (boot-config, not dynamic)", ""},
		{"lazy dynamic", cfg("PREEMPT_LAZY", "PREEMPT_DYNAMIC"), "lazy (boot-config, dynamic: runtime mode unknown)", ""},
		{"voluntary dynamic", cfg("PREEMPT_VOLUNTARY", "PREEMPT_DYNAMIC"), "voluntary (boot-config, dynamic: runtime mode unknown)", ""},
		{"none set", cfg("PREEMPT_DYNAMIC"), "", "no preemption model"},
		{"two set", cfg("PREEMPT_NONE", "PREEMPT_LAZY"), "", "more than one"},
		{"not set lines ignored", "# CONFIG_PREEMPT is not set\nCONFIG_PREEMPT_VOLUNTARY=y\nCONFIG_PREEMPT_NONE=m\n", "voluntary (boot-config, not dynamic)", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := preemptFromBootConfig(tt.cfg)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("err = %v, want containing %q", err, tt.err)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Errorf("got %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

func TestPreemptModeSources(t *testing.T) {
	boot := "CONFIG_PREEMPT_LAZY=y\n"
	tests := []struct {
		name       string
		mutate     func(f map[string]string)
		wantMode   string
		wantSource string
	}{
		{"debugfs wins", func(f map[string]string) { f["/boot/config-6.6.0-test"] = boot }, "full", "debugfs"},
		{"fallback when debugfs missing", func(f map[string]string) {
			delete(f, preemptPath)
			f["/boot/config-6.6.0-test"] = boot
		}, "lazy (boot-config, not dynamic)", "boot-config"},
		{"fallback when debugfs empty", func(f map[string]string) {
			f[preemptPath] = "\n"
			f["/boot/config-6.6.0-test"] = boot
		}, "lazy (boot-config, not dynamic)", "boot-config"},
		{"neither source", func(f map[string]string) { delete(f, preemptPath) }, "", "unavailable"},
		{"config without a model", func(f map[string]string) {
			delete(f, preemptPath)
			f["/boot/config-6.6.0-test"] = "CONFIG_X=y\n"
		}, "", "unavailable"},
		{"no kernel release", func(f map[string]string) {
			delete(f, preemptPath)
			delete(f, kernelReleasePath)
			f["/boot/config-"] = boot
		}, "", "unavailable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := fullFiles()
			tt.mutate(files)
			h := collectProvenance(goodSources(files), 42, nil, "", nil).Host
			if h.PreemptSource != tt.wantSource {
				t.Errorf("source = %q, want %q", h.PreemptSource, tt.wantSource)
			}
			if tt.wantMode == "" {
				wantUnavailable(t, "preempt_mode", h.PreemptMode)
			} else if h.PreemptMode != tt.wantMode {
				t.Errorf("mode = %q, want %q", h.PreemptMode, tt.wantMode)
			}
		})
	}
}

func TestLockdown(t *testing.T) {
	for _, tt := range []struct{ in, active, raw string }{
		{"[none] integrity confidentiality\n", "none", "[none] integrity confidentiality"},
		{"none [integrity] confidentiality\n", "integrity", "none [integrity] confidentiality"},
		{"none integrity [confidentiality]", "confidentiality", "none integrity [confidentiality]"},
	} {
		src := goodSources(map[string]string{lockdownPath: tt.in})
		if a, r := lockdownState(src); a != tt.active || r != tt.raw {
			t.Errorf("lockdownState(%q) = %q, %q", tt.in, a, r)
		}
	}
	for name, files := range map[string]map[string]string{
		"missing":  {},
		"no brack": {lockdownPath: "none integrity\n"},
	} {
		a, _ := lockdownState(goodSources(files))
		if !strings.HasPrefix(a, "unavailable: ") {
			t.Errorf("%s: active = %q, want unavailable", name, a)
		}
	}
	denied := goodSources(nil)
	denied.readFile = func(string) ([]byte, error) { return nil, fmt.Errorf("open: %w", fs.ErrPermission) }
	if a, _ := lockdownState(denied); !strings.Contains(a, "permission denied") {
		t.Errorf("denied = %q", a)
	}
}
