package main

// Notable-process snapshot: a diagnostic note of background agents that can
// perturb a CPU measurement (package managers, the SSM agent, updaters). It is
// taken at the start and end of a run, recorded as warnings, and never gates
// anything: a failed scan is recorded and the run continues
// (docs/benchmark-protocol.md, host quiescence).

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// notableComms is the fixed watch list, by full process name.
var notableComms = []string{
	"amazon-ssm-agent", "ssm-agent-worker", "apt", "apt-get", "apt.systemd.dai",
	"unattended-upgr", "dpkg", "snapd", "packagekitd", "fwupd", "update-notifier",
}

// commMax is the kernel's comm length (TASK_COMM_LEN - 1); longer names are
// truncated in /proc/<pid>/comm.
const commMax = 15

type notableProcess struct {
	PID  int    `json:"pid"`
	Comm string `json:"comm"`
}

// notableScan is one snapshot. Error is set when /proc could not be listed;
// individual processes that vanish mid-scan are skipped.
type notableScan struct {
	Found []notableProcess `json:"found"`
	Error string           `json:"error,omitempty"`
}

type notableSnapshots struct {
	Start notableScan `json:"start"`
	End   notableScan `json:"end"`
}

// scanNotable lists the watch-list processes found under /proc.
func scanNotable(readDir func(string) ([]os.DirEntry, error), readFile func(string) ([]byte, error)) notableScan {
	scan := notableScan{Found: []notableProcess{}}
	if readDir == nil || readFile == nil {
		scan.Error = "no /proc reader"
		return scan
	}
	watch := make(map[string]bool, len(notableComms))
	for _, c := range notableComms {
		watch[c[:min(len(c), commMax)]] = true
	}
	entries, err := readDir("/proc")
	if err != nil {
		scan.Error = fmt.Sprintf("list /proc: %v", err)
		return scan
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		data, err := readFile(fmt.Sprintf("/proc/%d/comm", pid))
		if err != nil {
			continue
		}
		if comm := strings.TrimSpace(string(data)); watch[comm] {
			scan.Found = append(scan.Found, notableProcess{PID: pid, Comm: comm})
		}
	}
	return scan
}
