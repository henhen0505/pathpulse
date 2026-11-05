package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// defaultClkTck is the near-universal Linux default: glibc's
// sysconf(_SC_CLK_TCK) has returned 100 on every mainstream x86/arm64
// distribution for decades, regardless of the kernel's CONFIG_HZ. It is
// only the *fallback* below -- detectClkTck prefers a runtime check.
const defaultClkTck = 100

// detectClkTck shells out to `getconf CLK_TCK` (POSIX, present on every
// Linux distro pathpulse targets) rather than adding a dependency: the
// golang.org/x/sys/unix version already vendored here (go.mod) only
// implements Sysconf for solaris, and no pure-Go stdlib path reaches
// sysconf(3) on Linux.
func detectClkTck() int64 {
	out, err := exec.Command("getconf", "CLK_TCK").Output()
	if err != nil {
		fmt.Fprintf(os.Stderr, "pathpulse-bench: getconf CLK_TCK failed (%v); assuming %d\n", err, defaultClkTck)
		return defaultClkTck
	}
	value, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil || value <= 0 {
		fmt.Fprintf(os.Stderr, "pathpulse-bench: getconf CLK_TCK returned unparseable %q; assuming %d\n", out, defaultClkTck)
		return defaultClkTck
	}
	if value != defaultClkTck {
		fmt.Fprintf(os.Stderr, "pathpulse-bench: WARNING: runtime CLK_TCK=%d disagrees with the assumed default %d; using the runtime value\n", value, defaultClkTck)
	}
	return value
}

// readCPUTicks reads /proc/[pid]/stat fields 14 and 15 (utime, stime, in
// clock ticks). It skips past the "(comm)" field by locating the last ')'
// rather than splitting on spaces from the start, since comm can itself
// contain spaces or parentheses.
func readCPUTicks(pid int) (utime, stime int64, err error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, 0, fmt.Errorf("read /proc/%d/stat: %w", pid, err)
	}
	content := string(data)
	closeParen := strings.LastIndexByte(content, ')')
	if closeParen < 0 || closeParen+2 > len(content) {
		return 0, 0, fmt.Errorf("unexpected /proc/%d/stat format", pid)
	}
	// fields[0] is field 3 (state); field 14 (utime) is index 11, field 15
	// (stime) is index 12.
	fields := strings.Fields(content[closeParen+2:])
	const utimeIdx, stimeIdx = 11, 12
	if len(fields) <= stimeIdx {
		return 0, 0, fmt.Errorf("unexpected /proc/%d/stat field count %d", pid, len(fields))
	}
	utime, err = strconv.ParseInt(fields[utimeIdx], 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("parse utime from /proc/%d/stat: %w", pid, err)
	}
	stime, err = strconv.ParseInt(fields[stimeIdx], 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("parse stime from /proc/%d/stat: %w", pid, err)
	}
	return utime, stime, nil
}

// readVmRSSBytes reads /proc/[pid]/status's VmRSS field (kB) and returns it
// in bytes.
func readVmRSSBytes(pid int) (uint64, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, fmt.Errorf("open /proc/%d/status: %w", pid, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "VmRSS:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0, fmt.Errorf("unexpected VmRSS line %q in /proc/%d/status", line, pid)
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse VmRSS value %q: %w", fields[1], err)
		}
		return kb * 1024, nil
	}
	if err := scanner.Err(); err != nil {
		return 0, fmt.Errorf("scan /proc/%d/status: %w", pid, err)
	}
	return 0, fmt.Errorf("VmRSS not found in /proc/%d/status", pid)
}

// cpuSampler converts successive /proc/[pid]/stat readings into a per-core
// CPU percentage: cpu_pct = 100 * delta(utime+stime) / (elapsed_sec *
// CLK_TCK). It is per-core by construction (never divided by NumCPU),
// matching the 3%-of-one-CPU acceptance target's units.
type cpuSampler struct {
	pid        int
	clkTck     int64
	lastUtime  int64
	lastStime  int64
	lastSample time.Time
}

func newCPUSampler(pid int, clkTck int64) *cpuSampler {
	return &cpuSampler{pid: pid, clkTck: clkTck}
}

// Prime takes a baseline reading with no percentage output. Call it once,
// immediately before the sampling loop starts, so the first real Sample()
// call has a valid delta to measure.
func (c *cpuSampler) Prime() error {
	u, s, err := readCPUTicks(c.pid)
	if err != nil {
		return err
	}
	c.lastUtime, c.lastStime, c.lastSample = u, s, time.Now()
	return nil
}

// Sample reads current ticks and returns the CPU% since the last
// Prime/Sample call. Callers must call Prime before the first Sample.
func (c *cpuSampler) Sample() (float64, error) {
	u, s, err := readCPUTicks(c.pid)
	if err != nil {
		return 0, err
	}
	now := time.Now()
	elapsed := now.Sub(c.lastSample).Seconds()
	if elapsed <= 0 {
		return 0, fmt.Errorf("non-positive elapsed time (%v) between cpu samples for pid %d", elapsed, c.pid)
	}
	deltaTicks := (u + s) - (c.lastUtime + c.lastStime)
	if deltaTicks < 0 {
		return 0, fmt.Errorf("negative cpu tick delta for pid %d (process restarted with a reused pid?)", c.pid)
	}
	pct := 100 * float64(deltaTicks) / (elapsed * float64(c.clkTck))
	c.lastUtime, c.lastStime, c.lastSample = u, s, now
	return pct, nil
}
