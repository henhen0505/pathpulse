package main

import (
	"fmt"
	"net/http"
	"os"
	"time"
)

const agentComm = "pathpulse"

// The daemon's uptime_seconds counts from after the BPF programs load, so
// the process is always at least that old; the upper bound allows for a slow
// startup. A PID and an --http address pointing at the same daemon fall in
// this band.
const (
	minAgeMinusUptime = -1.0
	maxAgeMinusUptime = 30.0
)

// procSource is the /proc access checkAgentIdentity needs, injectable so
// tests that pass their own PID as the agent can still exercise the sweeps.
type procSource struct {
	comm       func(pid int) (string, error)
	startTicks func(pid int) (int64, error)
	uptime     func() (float64, error)
}

var liveProc = procSource{
	comm: readComm,
	startTicks: func(pid int) (int64, error) {
		st, err := readProcStat(pid)
		return st.StartTimeTicks, err
	},
	uptime: func() (float64, error) {
		data, err := os.ReadFile("/proc/uptime")
		if err != nil {
			return 0, fmt.Errorf("read /proc/uptime: %w", err)
		}
		return parseUptime(string(data))
	},
}

// agentProc is the procSource used by verifyAgent.
var agentProc = liveProc

// checkAgentIdentity verifies that pid is the pathpulse daemon whose
// /metrics reported daemonUptimeSeconds. Starting the daemon as
// `sudo ./bin/pathpulse run` makes `$!` the PID of sudo, whose CPU and RSS
// are near zero and would be published as the agent's.
func checkAgentIdentity(src procSource, pid int, clkTck int64, daemonUptimeSeconds uint64) error {
	if clkTck <= 0 {
		return fmt.Errorf("invalid CLK_TCK %d", clkTck)
	}
	comm, err := src.comm(pid)
	if err != nil {
		return fmt.Errorf("--agent-pid %d: %w (is the daemon running? find its PID with `pgrep -x pathpulse`)", pid, err)
	}
	if comm != agentComm {
		return fmt.Errorf("--agent-pid %d is %q, not %q; sudo and shell wrappers have their own PIDs, so use `pgrep -x pathpulse`", pid, comm, agentComm)
	}
	startTicks, err := src.startTicks(pid)
	if err != nil {
		return fmt.Errorf("--agent-pid %d: %w", pid, err)
	}
	sysUptime, err := src.uptime()
	if err != nil {
		return err
	}
	age := sysUptime - float64(startTicks)/float64(clkTck)
	diff := age - float64(daemonUptimeSeconds)
	if diff < minAgeMinusUptime || diff > maxAgeMinusUptime {
		return fmt.Errorf("--agent-pid %d has been running %.1fs but the daemon at --http reports uptime_seconds=%d; they are not the same daemon (find the PID with `pgrep -x pathpulse`)",
			pid, age, daemonUptimeSeconds)
	}
	return nil
}

// verifyAgent runs checkAgentIdentity against the live daemon's /metrics and
// returns that /metrics snapshot.
func verifyAgent(client *http.Client, metricsBase string, pid int, clkTck int64) (map[string]uint64, error) {
	m, err := fetchMetrics(client, metricsBase)
	if err != nil {
		return nil, fmt.Errorf("verifying agent identity: %w", err)
	}
	uptime, ok := m["uptime_seconds"]
	if !ok {
		return nil, fmt.Errorf("verifying agent identity: /metrics has no uptime_seconds")
	}
	if err := checkAgentIdentity(agentProc, pid, clkTck, uptime); err != nil {
		return nil, err
	}
	return m, nil
}

// requireUptimeAdvanced fails when the daemon's uptime_seconds did not
// advance by roughly the wall time between the two snapshots, which means it
// restarted in between. A restart on counters that were 0 is otherwise
// invisible to counterDelta.
func requireUptimeAdvanced(pre, post map[string]uint64, elapsed time.Duration) error {
	preUp, ok := pre["uptime_seconds"]
	if !ok {
		return fmt.Errorf("uptime_seconds missing from pre-window /metrics")
	}
	postUp, ok := post["uptime_seconds"]
	if !ok {
		return fmt.Errorf("uptime_seconds missing from post-window /metrics")
	}
	if float64(postUp) < float64(preUp)+elapsed.Seconds()-2 {
		return fmt.Errorf("daemon uptime_seconds went %d -> %d over %.1fs of wall time; it restarted during the window", preUp, postUp, elapsed.Seconds())
	}
	return nil
}
