package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
)

// Package vars so tests can shorten the waits.
var (
	// settlePoll is the gap between /proc/net/sockstat reads while waiting
	// for TIME_WAIT sockets to drain.
	settlePoll = time.Second
	// preCheckGrace is how long a leftover pathpulse process or program may
	// take to disappear after the previous arm's daemon exited.
	preCheckGrace = 5 * time.Second
	preCheckPoll  = 250 * time.Millisecond
)

const (
	sockstatPath      = "/proc/net/sockstat"
	bpfStatsEnabledAt = "/proc/sys/kernel/bpf_stats_enabled"
	bpfProgramPrefix  = "pathpulse_"
)

// parseSockstatTW returns the TCP "tw" count from /proc/net/sockstat.
func parseSockstatTW(content string) (uint64, error) {
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "TCP:" {
			continue
		}
		for i := 1; i+1 < len(fields); i += 2 {
			if fields[i] != "tw" {
				continue
			}
			v, err := strconv.ParseUint(fields[i+1], 10, 64)
			if err != nil {
				return 0, fmt.Errorf("parse sockstat tw %q: %w", fields[i+1], err)
			}
			return v, nil
		}
		return 0, fmt.Errorf("no tw field in the TCP line of %s", sockstatPath)
	}
	return 0, fmt.Errorf("no TCP line in %s", sockstatPath)
}

func readSockstatTW(readFile func(string) ([]byte, error)) (uint64, error) {
	data, err := readFile(sockstatPath)
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", sockstatPath, err)
	}
	return parseSockstatTW(string(data))
}

// settleResult is the TIME_WAIT count before the settle wait and at its end.
type settleResult struct {
	TWBefore uint64 `json:"tw_before_settle"`
	TWStart  uint64 `json:"tw_start"`
	Waited   string `json:"settle_wait"`
	TimedOut bool   `json:"settle_timed_out"`
}

// settleTW polls until tw is at or below limit. Reaching max returns
// TimedOut with a nil error: the caller invalidates the block.
func settleTW(ctx context.Context, readFile func(string) ([]byte, error), limit uint64, max time.Duration, sleep func(context.Context, time.Duration) error) (settleResult, error) {
	began := time.Now()
	tw, err := readSockstatTW(readFile)
	if err != nil {
		return settleResult{}, err
	}
	res := settleResult{TWBefore: tw, TWStart: tw}
	for tw > limit {
		if time.Since(began) >= max {
			res.TimedOut = true
			break
		}
		if err := sleep(ctx, settlePoll); err != nil {
			return settleResult{}, err
		}
		if tw, err = readSockstatTW(readFile); err != nil {
			return settleResult{}, err
		}
		res.TWStart = tw
	}
	res.Waited = time.Since(began).Round(time.Millisecond).String()
	return res, nil
}

// pathpulseProcs returns the PIDs of every process whose comm is pathpulse.
func pathpulseProcs() ([]int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("read /proc: %w", err)
	}
	var pids []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		comm, err := readComm(pid)
		if err != nil {
			continue
		}
		if comm == agentComm {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

// listBPFProgramNames returns the name of every loaded BPF program. It
// needs root.
func listBPFProgramNames() ([]string, error) {
	var names []string
	var id ebpf.ProgramID
	for {
		next, err := ebpf.ProgramGetNextID(id)
		if errors.Is(err, os.ErrNotExist) {
			return names, nil
		}
		if err != nil {
			return nil, fmt.Errorf("enumerate BPF programs: %w", err)
		}
		id = next
		p, err := ebpf.NewProgramFromID(next)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("open BPF program %d: %w", next, err)
		}
		info, err := p.Info()
		_ = p.Close()
		if err != nil {
			return nil, fmt.Errorf("BPF program %d info: %w", next, err)
		}
		names = append(names, info.Name)
	}
}

// absentState reports a leftover pathpulse process or program, or "" when
// there is none.
func absentState(env *overheadEnv) (string, error) {
	pids, err := env.procs()
	if err != nil {
		return "", err
	}
	if len(pids) > 0 {
		return fmt.Sprintf("a process with comm %q is running (pids %v)", agentComm, pids), nil
	}
	names, err := env.bpfProgs()
	if err != nil {
		return "", err
	}
	var left []string
	for _, n := range names {
		if strings.HasPrefix(n, bpfProgramPrefix) {
			left = append(left, n)
		}
	}
	if len(left) > 0 {
		return fmt.Sprintf("BPF programs named %s* are loaded (%v)", bpfProgramPrefix, left), nil
	}
	return "", nil
}

// requireAgentAbsent fails if a pathpulse process or program is present
// after preCheckGrace.
func requireAgentAbsent(ctx context.Context, env *overheadEnv) error {
	deadline := time.Now().Add(preCheckGrace)
	for {
		state, err := absentState(env)
		if err != nil {
			return err
		}
		if state == "" {
			return nil
		}
		if !time.Now().Before(deadline) {
			return errors.New(state)
		}
		if err := env.sleep(ctx, preCheckPoll); err != nil {
			return err
		}
	}
}

// preCheck runs the checks before an arm: root, bpf_stats_enabled off (it
// adds cost to the on arm only), and no pathpulse process or program.
func preCheck(ctx context.Context, env *overheadEnv) error {
	if err := preCheckSteps(ctx, env); err != nil {
		return &preCheckError{err}
	}
	return nil
}

func preCheckSteps(ctx context.Context, env *overheadEnv) error {
	if !env.isRoot() {
		return errors.New("pre-check: overhead needs root (BPF program enumeration and the daemon); run pathpulse-bench as root")
	}
	data, err := env.readFile(bpfStatsEnabledAt)
	if err != nil {
		return fmt.Errorf("pre-check: read %s: %w", bpfStatsEnabledAt, err)
	}
	if v := strings.TrimSpace(string(data)); v != "0" {
		return fmt.Errorf("pre-check: kernel.bpf_stats_enabled is %q, want 0: it adds cost to the on arm only", v)
	}
	if err := requireAgentAbsent(ctx, env); err != nil {
		return fmt.Errorf("pre-check: %w", err)
	}
	return nil
}

// absentResult is the agent-absent check taken on a run's failure path: OK when
// no pathpulse process or BPF program remained, otherwise what remained or why
// the check could not tell.
type absentResult struct {
	OK        bool   `json:"ok"`
	Remaining string `json:"remaining,omitempty"`
	Error     string `json:"error,omitempty"`
}

// failAbsentTimeout bounds the failure-path absent check, which runs on a fresh
// context because the run's own is done.
const failAbsentTimeout = 15 * time.Second

// failPathAbsentCheck checks that no pathpulse process or program is left,
// polling for preCheckGrace as the pre-check does. It never blocks longer than
// failAbsentTimeout: the check runs on its own goroutine, which ends when its
// reads return or its context expires.
func failPathAbsentCheck(env *overheadEnv) *absentResult {
	ctx, cancel := context.WithTimeout(context.Background(), failAbsentTimeout)
	defer cancel()
	done := make(chan absentResult, 1)
	go func() {
		deadline := time.Now().Add(preCheckGrace)
		for {
			state, err := absentState(env)
			switch {
			case err != nil:
				done <- absentResult{Error: err.Error()}
				return
			case state == "":
				done <- absentResult{OK: true}
				return
			case !time.Now().Before(deadline):
				done <- absentResult{Remaining: state}
				return
			}
			if err := env.sleep(ctx, preCheckPoll); err != nil {
				done <- absentResult{Remaining: state, Error: err.Error()}
				return
			}
		}
	}()
	select {
	case r := <-done:
		return &r
	case <-ctx.Done():
		return &absentResult{Error: fmt.Sprintf("the absent check did not finish within %v", failAbsentTimeout)}
	}
}
