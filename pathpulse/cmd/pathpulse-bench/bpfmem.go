package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// pathpulseMapNames are connect.bpf.c's SEC(".maps") identifiers (ADR
// 0004): "connections" (the sock_metadata hash), "events" (the ringbuf),
// and "stats" (the per-CPU counters array). Matching on these names is how
// bpfKernelMemory tells pathpulse's own maps apart from any other BPF
// program's maps that might be loaded on the host.
var pathpulseMapNames = map[string]bool{
	"connections": true,
	"events":      true,
	"stats":       true,
}

type bpftoolMapInfo struct {
	Name         string       `json:"name"`
	BytesMemlock uint64       `json:"bytes_memlock"`
	PIDs         []bpftoolPID `json:"pids"`
}

type bpftoolPID struct {
	PID  int    `json:"pid"`
	Comm string `json:"comm"`
}

// bpfKernelMapCount is the number of maps in pathpulse's BPF object.
const bpfKernelMapCount = 3

// bpfKernelMemory reports the BPF map memory held by the agent process in
// bytes and which method produced it. It deliberately never returns a hard
// error: both bpftool's WSL2 packaging and /proc/[pid]/fdinfo's BPF-map
// memlock field are unverified in that environment, so either one failing
// is an expected, non-fatal outcome here, not a reason to abort the whole
// benchmark run. The caller reports source=="unavailable" plainly rather
// than silently substituting 0 for a real reading.
//
// The bytes cover only maps the agent PID owns. On WSL2, bpftool reports
// init-namespace TGIDs, which do not match the PID of a daemon launched via
// wsl.exe, so the bpftool path finds no match there and the result is
// "unavailable" rather than a host-wide over-count.
func bpfKernelMemory(agentPID int) (bytesTotal uint64, source string, warning string) {
	if b, matched, ok := bpfKernelMemoryViaBpftool(agentPID); ok {
		if matched < bpfKernelMapCount {
			warning = fmt.Sprintf("bpftool attributed only %d of %d pathpulse maps to pid %d; "+
				"bpf_kernel_mem_bytes may under-report", matched, bpfKernelMapCount, agentPID)
		}
		return b, "bpftool", warning
	}
	if b, ok := bpfKernelMemoryViaFdinfo(agentPID); ok {
		return b, "fdinfo", ""
	}
	return 0, "unavailable", "BPF kernel map memory owned by pid " + strconv.Itoa(agentPID) +
		" could not be read via `bpftool map show -j` (needs per-map pids and a pid match; " +
		"under WSL2 bpftool reports init-namespace pids that do not match) or /proc/" +
		strconv.Itoa(agentPID) + "/fdinfo's memlock field; " +
		"userspace RSS below is unaffected by this and remains valid"
}

// bpfKernelMemoryViaBpftool sums bytes_memlock across the maps named like
// pathpulse's that list agentPID among their owning pids, and returns how
// many maps matched. It reports not-ok when bpftool fails, when no map
// carries a pids field (bpftool built without that support, so ownership
// cannot be established), or when nothing matched. Needs bpftool installed
// and able to query BPF object info (typically root or CAP_BPF+CAP_PERFMON).
func bpfKernelMemoryViaBpftool(agentPID int) (total uint64, matched int, ok bool) {
	out, err := exec.Command("bpftool", "-j", "map", "show").Output()
	if err != nil {
		return 0, 0, false
	}
	var maps []bpftoolMapInfo
	if err := json.Unmarshal(out, &maps); err != nil {
		return 0, 0, false
	}
	anyPIDs := false
	for _, m := range maps {
		if len(m.PIDs) > 0 {
			anyPIDs = true
		}
		if !pathpulseMapNames[m.Name] {
			continue
		}
		for _, p := range m.PIDs {
			if p.PID == agentPID {
				total += m.BytesMemlock
				matched++
				break
			}
		}
	}
	if !anyPIDs || matched == 0 {
		return 0, 0, false
	}
	return total, matched, true
}

// bpfKernelMemoryViaFdinfo sums the memlock field out of
// /proc/[agentPID]/fdinfo/<fd> for every fd that is a BPF map
// ("anon_inode:bpf-map" per the kernel's fd symlink target). Reading
// another process's fd/ and fdinfo/ requires ptrace_may_access permission
// (same UID, or CAP_SYS_PTRACE) -- since the daemon runs as root and this
// bench tool deliberately does not, that permission check is expected to
// fail unless pathpulse-bench itself is invoked with matching privilege.
func bpfKernelMemoryViaFdinfo(agentPID int) (uint64, bool) {
	fdDir := fmt.Sprintf("/proc/%d/fd", agentPID)
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return 0, false
	}
	var total uint64
	var matched bool
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join(fdDir, entry.Name()))
		if err != nil || !strings.Contains(target, "bpf-map") {
			continue
		}
		memlock, ok := readFdinfoMemlock(agentPID, entry.Name())
		if !ok {
			continue
		}
		total += memlock
		matched = true
	}
	return total, matched
}

func readFdinfoMemlock(pid int, fd string) (uint64, bool) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/fdinfo/%s", pid, fd))
	if err != nil {
		return 0, false
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "memlock:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0, false
		}
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0, false
		}
		return value, true
	}
	return 0, false
}
