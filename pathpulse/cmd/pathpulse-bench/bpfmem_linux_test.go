package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

func echoJSON(body string) string { return "printf '%s\n' '" + body + "'" }

func ppMap(id int, name string, memlock uint64, pids ...int) string {
	var owners []string
	for _, p := range pids {
		owners = append(owners, `{"pid":`+strconv.Itoa(p)+`,"comm":"pathpulse"}`)
	}
	s := `{"id":` + strconv.Itoa(id) + `,"type":"hash","name":"` + name + `","flags":0,"bytes_key":8,` +
		`"bytes_memlock":` + strconv.FormatUint(memlock, 10)
	if len(owners) > 0 {
		s += `,"pids":[` + strings.Join(owners, ",") + `]`
	}
	return s + `}`
}

func mapList(maps ...string) string { return "[" + strings.Join(maps, ",") + "]" }

func TestBpfKernelMemoryViaBpftool(t *testing.T) {
	const agent = 4242
	const other = 5151
	tests := []struct {
		name        string
		tools       map[string]string
		wantBytes   uint64
		wantMatched int
		wantOK      bool
	}{
		{
			name: "matching pid is counted",
			tools: map[string]string{"bpftool": echoJSON(mapList(
				ppMap(11, "connections", 4194304, agent),
				ppMap(12, "events", 16781312, agent),
				ppMap(13, "stats", 4096, agent),
				ppMap(20, "other_tool_map", 999999, agent),
			))},
			wantBytes:   4194304 + 16781312 + 4096,
			wantMatched: 3,
			wantOK:      true,
		},
		{
			name: "same name with foreign pid is excluded",
			tools: map[string]string{"bpftool": echoJSON(mapList(
				ppMap(11, "connections", 4194304, agent),
				ppMap(12, "events", 16781312, agent),
				ppMap(13, "stats", 4096, agent),
				ppMap(17, "events", 16384, 999),
			))},
			wantBytes:   4194304 + 16781312 + 4096,
			wantMatched: 3,
			wantOK:      true,
		},
		{
			name: "two pathpulse instances count only the agent's maps",
			tools: map[string]string{"bpftool": echoJSON(mapList(
				ppMap(11, "connections", 100, agent),
				ppMap(12, "events", 200, agent),
				ppMap(13, "stats", 300, agent),
				ppMap(21, "connections", 1000, other),
				ppMap(22, "events", 2000, other),
				ppMap(23, "stats", 3000, other),
			))},
			wantBytes:   600,
			wantMatched: 3,
			wantOK:      true,
		},
		{
			name: "map shared by both pids is counted for the agent",
			tools: map[string]string{"bpftool": echoJSON(mapList(
				ppMap(11, "connections", 100, other, agent),
				ppMap(12, "events", 200, agent),
				ppMap(13, "stats", 300, agent),
			))},
			wantBytes:   600,
			wantMatched: 3,
			wantOK:      true,
		},
		{
			name: "partial match reports the count",
			tools: map[string]string{"bpftool": echoJSON(mapList(
				ppMap(11, "connections", 100, agent),
				ppMap(12, "events", 200, other),
				ppMap(13, "stats", 300, agent),
			))},
			wantBytes:   400,
			wantMatched: 2,
			wantOK:      true,
		},
		{
			name: "no pids field anywhere",
			tools: map[string]string{"bpftool": echoJSON(mapList(
				ppMap(11, "connections", 4194304),
				ppMap(12, "events", 16781312),
				ppMap(13, "stats", 4096),
			))},
		},
		{
			name: "zero matches",
			tools: map[string]string{"bpftool": echoJSON(mapList(
				ppMap(11, "connections", 100, other),
				ppMap(12, "events", 200, other),
				ppMap(13, "stats", 300, other),
			))},
		},
		{
			name:  "only other programs' maps",
			tools: map[string]string{"bpftool": echoJSON(mapList(ppMap(20, "other_tool_map", 4096, agent)))},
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
			// Valid-looking output with a non-zero exit, e.g. the distro wrapper.
			name: "bpftool exits non-zero with a full listing",
			tools: map[string]string{"bpftool": echoJSON(mapList(
				ppMap(11, "connections", 100, agent),
				ppMap(12, "events", 200, agent),
				ppMap(13, "stats", 300, agent),
			)) + "; exit 1"},
		},
		{
			name:  "bpftool not installed",
			tools: map[string]string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakePATH(t, tt.tools)
			got, matched, ok := bpfKernelMemoryViaBpftool(agent)
			if got != tt.wantBytes || matched != tt.wantMatched || ok != tt.wantOK {
				t.Errorf("bpfKernelMemoryViaBpftool() = (%d, %d, %v), want (%d, %d, %v)",
					got, matched, ok, tt.wantBytes, tt.wantMatched, tt.wantOK)
			}
		})
	}
}

func TestBpfKernelMemoryPrefersBpftool(t *testing.T) {
	pid := os.Getpid()
	fakePATH(t, map[string]string{"bpftool": echoJSON(mapList(
		ppMap(11, "connections", 4194304, pid),
		ppMap(12, "events", 16781312, pid),
		ppMap(13, "stats", 4096, pid),
		ppMap(17, "events", 16384, 999),
	))})
	bytes, source, warning := bpfKernelMemory(pid)
	want := uint64(4194304 + 16781312 + 4096)
	if bytes != want || source != "bpftool" || warning != "" {
		t.Errorf("bpfKernelMemory = (%d, %q, %q), want (%d, \"bpftool\", \"\")", bytes, source, warning, want)
	}
}

func TestBpfKernelMemoryWarnsOnFewerThanThreeMaps(t *testing.T) {
	pid := os.Getpid()
	fakePATH(t, map[string]string{"bpftool": echoJSON(mapList(
		ppMap(11, "connections", 100, pid),
		ppMap(13, "stats", 300, pid),
	))})
	bytes, source, warning := bpfKernelMemory(pid)
	if bytes != 400 || source != "bpftool" {
		t.Errorf("bpfKernelMemory = (%d, %q), want (400, \"bpftool\")", bytes, source)
	}
	if !strings.Contains(warning, "2 of 3") {
		t.Errorf("warning %q does not report 2 of 3 maps", warning)
	}
}

func TestBpfKernelMemoryNoPidsFallsThrough(t *testing.T) {
	pid := missingPID
	fakePATH(t, map[string]string{"bpftool": echoJSON(mapList(
		ppMap(11, "connections", 100),
		ppMap(12, "events", 200),
		ppMap(13, "stats", 300),
	))})
	bytes, source, warning := bpfKernelMemory(pid)
	if bytes != 0 || source != "unavailable" || warning == "" {
		t.Errorf("bpfKernelMemory = (%d, %q, %q), want (0, \"unavailable\", non-empty warning)", bytes, source, warning)
	}
}

func TestBpfKernelMemoryZeroMatchesFallsThrough(t *testing.T) {
	pid := missingPID
	fakePATH(t, map[string]string{"bpftool": echoJSON(mapList(
		ppMap(11, "connections", 100, 999),
		ppMap(12, "events", 200, 999),
		ppMap(13, "stats", 300, 999),
	))})
	bytes, source, _ := bpfKernelMemory(pid)
	if bytes != 0 || source != "unavailable" {
		t.Errorf("bpfKernelMemory = (%d, %q), want (0, \"unavailable\")", bytes, source)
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
