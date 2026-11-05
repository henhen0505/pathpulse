package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

// Shape of `bpftool -j map show` output, trimmed to the fields that matter
// plus a few extras the decoder must ignore.
const bpftoolPathpulseMaps = `[` +
	`{"id":11,"type":"hash","name":"connections","flags":0,"bytes_key":8,"bytes_value":48,"max_entries":65536,"bytes_memlock":4194304,"frozen":0},` +
	`{"id":12,"type":"ringbuf","name":"events","flags":0,"bytes_key":0,"bytes_value":0,"max_entries":16777216,"bytes_memlock":16781312},` +
	`{"id":13,"type":"percpu_array","name":"stats","flags":0,"bytes_key":4,"bytes_value":8,"max_entries":8,"bytes_memlock":4096,"pids":[{"pid":4242,"comm":"pathpulse"}]},` +
	`{"id":20,"type":"array","name":"other_tool_map","bytes_memlock":999999}` +
	`]`

func echoJSON(body string) string { return "printf '%s\\n' '" + body + "'" }

func TestBpfKernelMemoryViaBpftool(t *testing.T) {
	tests := []struct {
		name      string
		tools     map[string]string
		wantBytes uint64
		wantOK    bool
	}{
		{
			name:      "sums only pathpulse maps",
			tools:     map[string]string{"bpftool": echoJSON(bpftoolPathpulseMaps)},
			wantBytes: 4194304 + 16781312 + 4096,
			wantOK:    true,
		},
		{
			name:  "only other programs' maps",
			tools: map[string]string{"bpftool": echoJSON(`[{"name":"other_tool_map","bytes_memlock":4096}]`)},
		},
		{
			name:  "no maps loaded",
			tools: map[string]string{"bpftool": echoJSON(`[]`)},
		},
		{
			name:  "malformed json",
			tools: map[string]string{"bpftool": echoJSON(`[{"name":"events",`)},
		},
		{
			// e.g. unprivileged: bpftool prints an error object and exits 255.
			name:  "bpftool fails",
			tools: map[string]string{"bpftool": echoJSON(`{"error":"can't get next map: Operation not permitted"}`) + "; exit 255"},
		},
		{
			name:  "bpftool not installed",
			tools: map[string]string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakePATH(t, tt.tools)
			got, ok := bpfKernelMemoryViaBpftool()
			if got != tt.wantBytes || ok != tt.wantOK {
				t.Errorf("bpfKernelMemoryViaBpftool() = (%d, %v), want (%d, %v)", got, ok, tt.wantBytes, tt.wantOK)
			}
		})
	}
}

func TestBpfKernelMemoryPrefersBpftool(t *testing.T) {
	fakePATH(t, map[string]string{"bpftool": echoJSON(bpftoolPathpulseMaps)})
	bytes, source, warning := bpfKernelMemory(os.Getpid())
	if bytes != 4194304+16781312+4096 || source != "bpftool" || warning != "" {
		t.Errorf("bpfKernelMemory = (%d, %q, %q), want (%d, \"bpftool\", \"\")", bytes, source, warning, 4194304+16781312+4096)
	}
}

// With bpftool unavailable and no BPF map fds to read, the result must be
// reported as unavailable rather than as a 0-byte measurement.
func TestBpfKernelMemoryUnavailable(t *testing.T) {
	fakePATH(t, map[string]string{})
	for _, pid := range []int{os.Getpid(), missingPID} {
		bytes, source, warning := bpfKernelMemory(pid)
		if source != "unavailable" || bytes != 0 {
			t.Errorf("pid %d: bpfKernelMemory = (%d, %q), want (0, \"unavailable\")", pid, bytes, source)
		}
		if !strings.Contains(warning, "/proc/"+strconv.Itoa(pid)+"/fdinfo") {
			t.Errorf("pid %d: warning %q does not name the fdinfo path it tried", pid, warning)
		}
	}
}

func TestBpfKernelMemoryViaFdinfoNoMaps(t *testing.T) {
	for _, pid := range []int{os.Getpid(), missingPID} {
		if got, ok := bpfKernelMemoryViaFdinfo(pid); got != 0 || ok {
			t.Errorf("bpfKernelMemoryViaFdinfo(%d) = (%d, %v), want (0, false)", pid, got, ok)
		}
	}
}

func TestReadFdinfoMemlockNonBPF(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "plain"))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	defer f.Close()

	pid := os.Getpid()
	tests := []struct {
		name string
		pid  int
		fd   string
	}{
		{"regular file fd has no memlock line", pid, strconv.Itoa(int(f.Fd()))},
		{"unopened fd", pid, "999999"},
		{"missing pid", missingPID, "0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, ok := readFdinfoMemlock(tt.pid, tt.fd); got != 0 || ok {
				t.Errorf("readFdinfoMemlock(%d, %q) = (%d, %v), want (0, false)", tt.pid, tt.fd, got, ok)
			}
		})
	}
}

// The positive fdinfo path needs a real BPF map fd, which needs root or
// CAP_BPF (unprivileged BPF is disabled on stock Ubuntu/WSL). Skipped
// otherwise.
func TestReadFdinfoMemlockBPFMap(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("creating a BPF map needs root or CAP_BPF")
	}
	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Name:       "ppbench_test",
		Type:       ebpf.Array,
		KeySize:    4,
		ValueSize:  8,
		MaxEntries: 64,
	})
	if err != nil {
		t.Skipf("create BPF map: %v", err)
	}
	defer m.Close()

	pid := os.Getpid()
	fd := strconv.Itoa(m.FD())
	link, err := os.Readlink(filepath.Join("/proc/self/fd", fd))
	if err != nil {
		t.Fatalf("readlink map fd: %v", err)
	}
	if !strings.Contains(link, "bpf-map") {
		t.Fatalf("map fd link = %q, want it to contain \"bpf-map\" (bpfKernelMemoryViaFdinfo's filter)", link)
	}

	memlock, ok := readFdinfoMemlock(pid, fd)
	if !ok || memlock == 0 {
		t.Fatalf("readFdinfoMemlock(map fd) = (%d, %v), want a positive memlock", memlock, ok)
	}

	total, matched := bpfKernelMemoryViaFdinfo(pid)
	if !matched || total < memlock {
		t.Errorf("bpfKernelMemoryViaFdinfo = (%d, %v), want matched and >= %d", total, matched, memlock)
	}

	fakePATH(t, map[string]string{})
	bytes, source, warning := bpfKernelMemory(pid)
	if source != "fdinfo" || bytes != total || warning != "" {
		t.Errorf("bpfKernelMemory without bpftool = (%d, %q, %q), want (%d, \"fdinfo\", \"\")", bytes, source, warning, total)
	}
}
