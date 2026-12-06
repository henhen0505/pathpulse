package main

import (
	"fmt"
	"math"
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

// procStat holds the /proc/[pid]/stat fields this tool reads.
type procStat struct {
	Comm           string
	UtimeTicks     int64
	StimeTicks     int64
	StartTimeTicks int64
}

// parseProcStat parses the contents of /proc/[pid]/stat. The comm field is
// delimited by the first '(' and the last ')' because comm can itself
// contain spaces, parentheses and digits; every later field is located
// relative to that last ')'.
func parseProcStat(content string) (procStat, error) {
	open := strings.IndexByte(content, '(')
	closeParen := strings.LastIndexByte(content, ')')
	if open < 0 || closeParen < open || closeParen+2 > len(content) {
		return procStat{}, fmt.Errorf("unexpected stat format %q", truncateForError(content))
	}
	// fields[0] is field 3 (state); utime (field 14) is index 11, stime
	// (field 15) index 12, starttime (field 22) index 19.
	fields := strings.Fields(content[closeParen+2:])
	const utimeIdx, stimeIdx, startIdx = 11, 12, 19
	if len(fields) <= startIdx {
		return procStat{}, fmt.Errorf("unexpected stat field count %d after comm", len(fields))
	}
	st := procStat{Comm: content[open+1 : closeParen]}
	for _, f := range []struct {
		name string
		idx  int
		dst  *int64
	}{
		{"utime", utimeIdx, &st.UtimeTicks},
		{"stime", stimeIdx, &st.StimeTicks},
		{"starttime", startIdx, &st.StartTimeTicks},
	} {
		v, err := strconv.ParseInt(fields[f.idx], 10, 64)
		if err != nil {
			return procStat{}, fmt.Errorf("parse %s: %w", f.name, err)
		}
		if v < 0 {
			return procStat{}, fmt.Errorf("negative %s %d", f.name, v)
		}
		*f.dst = v
	}
	return st, nil
}

func truncateForError(s string) string {
	const limit = 80
	if len(s) > limit {
		return s[:limit] + "..."
	}
	return s
}

func readProcStat(pid int) (procStat, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return procStat{}, fmt.Errorf("read /proc/%d/stat: %w", pid, err)
	}
	st, err := parseProcStat(string(data))
	if err != nil {
		return procStat{}, fmt.Errorf("/proc/%d/stat: %w", pid, err)
	}
	return st, nil
}

// readCPUTicks returns /proc/[pid]/stat's utime and stime in clock ticks.
func readCPUTicks(pid int) (utime, stime int64, err error) {
	st, err := readProcStat(pid)
	if err != nil {
		return 0, 0, err
	}
	return st.UtimeTicks, st.StimeTicks, nil
}

// statusMem holds the /proc/[pid]/status memory fields this tool reads, in
// bytes.
type statusMem struct {
	VmRSSBytes uint64
	VmHWMBytes uint64
}

// parseStatus parses the contents of /proc/[pid]/status. Both VmRSS and
// VmHWM must be present: a zombie or kernel thread has neither, and
// reporting zero for it would be a fabricated measurement.
func parseStatus(content string) (statusMem, error) {
	var m statusMem
	var haveRSS, haveHWM bool
	for _, line := range strings.Split(content, "\n") {
		var dst *uint64
		var have *bool
		switch {
		case strings.HasPrefix(line, "VmRSS:"):
			dst, have = &m.VmRSSBytes, &haveRSS
		case strings.HasPrefix(line, "VmHWM:"):
			dst, have = &m.VmHWMBytes, &haveHWM
		default:
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[2] != "kB" {
			return statusMem{}, fmt.Errorf("unexpected status line %q", line)
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return statusMem{}, fmt.Errorf("parse %s value %q: %w", fields[0], fields[1], err)
		}
		if kb > math.MaxUint64/1024 {
			return statusMem{}, fmt.Errorf("%s value %d kB overflows", fields[0], kb)
		}
		*dst, *have = kb*1024, true
	}
	if !haveRSS {
		return statusMem{}, fmt.Errorf("VmRSS not found in status")
	}
	if !haveHWM {
		return statusMem{}, fmt.Errorf("VmHWM not found in status")
	}
	return m, nil
}

func readStatusMem(pid int) (statusMem, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return statusMem{}, fmt.Errorf("open /proc/%d/status: %w", pid, err)
	}
	m, err := parseStatus(string(data))
	if err != nil {
		return statusMem{}, fmt.Errorf("/proc/%d/status: %w", pid, err)
	}
	return m, nil
}

// readVmRSSBytes returns /proc/[pid]/status's VmRSS in bytes.
func readVmRSSBytes(pid int) (uint64, error) {
	m, err := readStatusMem(pid)
	if err != nil {
		return 0, err
	}
	return m.VmRSSBytes, nil
}

// parseUptime parses /proc/uptime's first field (seconds since boot).
func parseUptime(content string) (float64, error) {
	fields := strings.Fields(content)
	if len(fields) < 1 {
		return 0, fmt.Errorf("empty uptime %q", content)
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, fmt.Errorf("parse uptime: %w", err)
	}
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, fmt.Errorf("invalid uptime %v", v)
	}
	return v, nil
}

// readComm returns /proc/[pid]/comm without its trailing newline.
func readComm(pid int) (string, error) {
	return readCommFile(fmt.Sprintf("/proc/%d/comm", pid))
}

func readCommFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	return strings.TrimSuffix(string(data), "\n"), nil
}

// selfComm returns this process's own comm. It is a variable so tests can
// pin it; the daemon's edges carry comm, not PID, because a process launched
// through wsl.exe sees a PID from os.Getpid() that differs from the kernel's.
var selfComm = func() (string, error) { return readCommFile("/proc/self/comm") }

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

	startTicks int64
	startTime  time.Time
	sampled    bool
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
	c.startTicks, c.startTime, c.sampled = u+s, c.lastSample, false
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
	c.sampled = true
	return pct, nil
}

// Mean returns the CPU% over the whole span from Prime to the last Sample,
// computed from cumulative ticks. Unlike the per-sample values it is not
// quantized to 1/CLK_TCK per sample and it weights bursts by their duration.
func (c *cpuSampler) Mean() (float64, error) {
	if !c.sampled {
		return 0, fmt.Errorf("no cpu sample taken since Prime for pid %d", c.pid)
	}
	elapsed := c.lastSample.Sub(c.startTime).Seconds()
	if elapsed <= 0 {
		return 0, fmt.Errorf("non-positive elapsed time (%v) for pid %d", elapsed, c.pid)
	}
	return 100 * float64((c.lastUtime+c.lastStime)-c.startTicks) / (elapsed * float64(c.clkTck)), nil
}

// Span is the time from Prime to the last Sample: the span Mean covers.
func (c *cpuSampler) Span() time.Duration {
	if !c.sampled {
		return 0
	}
	return c.lastSample.Sub(c.startTime)
}
