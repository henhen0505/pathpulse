package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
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
		numCPU: func() int { return 8 },
		now:    func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
	}
}

func fullFiles() map[string]string {
	return map[string]string{
		kernelReleasePath:  "6.6.0-test\n",
		cpuInfoPath:        "processor\t: 0\nmodel name\t: Test CPU @ 3GHz\n",
		preemptPath:        "none voluntary (full)\n",
		bpfStatsPath:       "1\n",
		"/proc/42/cmdline": string(nul("pathpulse", "run", "--collector-url=u", "--collector-token", "tok")),
	}
}

func TestCollectProvenanceFull(t *testing.T) {
	ring := map[string]uint64{"ring_poll_interval_ms": 50}
	p := collectProvenance(goodSources(fullFiles()), 42, ring, "c7i.xlarge", map[string]any{"repeats": 3})

	if p.StartedAt != "2026-01-02T03:04:05Z" || p.EndedAt != "" {
		t.Errorf("timestamps = %q / %q", p.StartedAt, p.EndedAt)
	}
	if p.BenchBinary.VCS != (vcsInfo{Revision: "abc123", Modified: "false"}) || p.BenchBinary.GoVersion != "go1.27.1" {
		t.Errorf("bench binary = %+v", p.BenchBinary)
	}
	if p.DaemonBinary.VCS != (vcsInfo{Revision: "def456", Modified: "true"}) || !p.DaemonBinary.Race || p.DaemonBinary.Unavailable != "" {
		t.Errorf("daemon binary = %+v", p.DaemonBinary)
	}
	want := hostInfo{KernelRelease: "6.6.0-test", VCPUs: 8, CPUModel: "Test CPU @ 3GHz", PreemptMode: "full", BPFStatsEnabled: "1"}
	if p.Host != want {
		t.Errorf("host = %+v, want %+v", p.Host, want)
	}
	dc := p.DaemonConfig
	if !dc.CollectorEnabled || dc.RingPollIntervalMS == nil || *dc.RingPollIntervalMS != 50 {
		t.Errorf("daemon config = %+v", dc)
	}
	if !reflect.DeepEqual(dc.Flags, []string{"pathpulse", "run", "--collector-url=u", "--collector-token", "REDACTED"}) {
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
			s.daemonBuildInfo = func(string) (*debug.BuildInfo, error) { return nil, errors.New("permission denied") }
		}, func(t *testing.T, p provenance) {
			if p.DaemonBinary.Unavailable != "unavailable: permission denied" || p.DaemonBinary.VCS.Revision != "unknown" {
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
