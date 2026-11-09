package main

import (
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"
)

// spin burns CPU on the calling goroutine for roughly d of wall time.
func spin(d time.Duration) uint64 {
	var x uint64 = 1
	for start := time.Now(); time.Since(start) < d; {
		for i := 0; i < 10000; i++ {
			x = x*6364136223846793005 + 1442695040888963407
		}
	}
	return x
}

var spinSink uint64

// spinUntilTicks burns CPU until this process's utime+stime has advanced by
// at least delta ticks, failing after a generous safety deadline.
func spinUntilTicks(t *testing.T, delta int64) {
	t.Helper()
	pid := os.Getpid()
	u0, s0, err := readCPUTicks(pid)
	if err != nil {
		t.Fatalf("readCPUTicks: %v", err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		spinSink += spin(5 * time.Millisecond)
		u, s, err := readCPUTicks(pid)
		if err != nil {
			t.Fatalf("readCPUTicks: %v", err)
		}
		if u < u0 || s < s0 {
			t.Fatalf("cpu ticks went backwards: (%d,%d) -> (%d,%d)", u0, s0, u, s)
		}
		if (u+s)-(u0+s0) >= delta {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("utime+stime advanced only %d ticks while spinning, want %d", (u+s)-(u0+s0), delta)
		}
	}
}

func TestReadCPUTicksSelf(t *testing.T) {
	u, s, err := readCPUTicks(os.Getpid())
	if err != nil {
		t.Fatalf("readCPUTicks: %v", err)
	}
	if u < 0 || s < 0 {
		t.Fatalf("readCPUTicks = (%d, %d), want non-negative", u, s)
	}
	// If the wrong stat fields were parsed (e.g. cutime/cstime, which stay
	// 0 for a process with no reaped children), this never advances.
	spinUntilTicks(t, 3)
}

// /proc/<pid>/stat's comm field may itself contain ") " and digits;
// readCPUTicks must anchor on the last ')' to find utime/stime.
func TestReadCPUTicksHostileComm(t *testing.T) {
	const commPath = "/proc/self/comm"
	orig, err := os.ReadFile(commPath)
	if err != nil {
		t.Skipf("read %s: %v", commPath, err)
	}
	setComm := func(name string) error {
		f, err := os.OpenFile(commPath, os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		_, werr := f.WriteString(name)
		cerr := f.Close()
		if werr != nil {
			return werr
		}
		return cerr
	}
	restore := strings.TrimRight(string(orig), "\n")
	t.Cleanup(func() {
		if err := setComm(restore); err != nil {
			t.Errorf("restore comm: %v", err)
		}
	})

	pid := os.Getpid()
	u0, s0, err := readCPUTicks(pid)
	if err != nil {
		t.Fatalf("readCPUTicks before: %v", err)
	}

	const hostile = "x) R 1 2 3 4 5" // 14 bytes, under TASK_COMM_LEN
	if err := setComm(hostile); err != nil {
		t.Skipf("set comm: %v", err)
	}
	stat, err := os.ReadFile("/proc/self/stat")
	if err != nil || !strings.Contains(string(stat), "("+hostile+")") {
		t.Skipf("hostile comm not visible in /proc/self/stat (err=%v): %q", err, stat)
	}
	um, sm, err := readCPUTicks(pid)
	if err != nil {
		t.Fatalf("readCPUTicks with comm %q: %v", hostile, err)
	}

	if err := setComm(restore); err != nil {
		t.Fatalf("restore comm: %v", err)
	}
	u1, s1, err := readCPUTicks(pid)
	if err != nil {
		t.Fatalf("readCPUTicks after: %v", err)
	}

	if um < u0 || um > u1 || sm < s0 || sm > s1 {
		t.Errorf("with comm %q: (utime, stime) = (%d, %d), want within [(%d, %d), (%d, %d)]",
			hostile, um, sm, u0, s0, u1, s1)
	}
}

func TestReadCPUTicksMissingPID(t *testing.T) {
	_, _, err := readCPUTicks(missingPID)
	if err == nil || !strings.Contains(err.Error(), "/proc/"+strconv.Itoa(missingPID)+"/stat") {
		t.Fatalf("readCPUTicks(missing pid) error = %v, want a /proc read error naming the pid", err)
	}
}

// statusVmRSSBytes is an independent reading of VmRSS for cross-checking.
func statusVmRSSBytes(t *testing.T) uint64 {
	t.Helper()
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		rest, found := strings.CutPrefix(line, "VmRSS:")
		if !found {
			continue
		}
		kb, err := strconv.ParseUint(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), "kB")), 10, 64)
		if err != nil {
			t.Fatalf("parse %q: %v", line, err)
		}
		return kb * 1024
	}
	t.Fatal("VmRSS not found in /proc/self/status")
	return 0
}

func TestReadVmRSSBytesSelf(t *testing.T) {
	got, err := readVmRSSBytes(os.Getpid())
	if err != nil {
		t.Fatalf("readVmRSSBytes: %v", err)
	}
	if got == 0 || got%1024 != 0 {
		t.Fatalf("readVmRSSBytes = %d, want a positive multiple of 1024 (kB converted to bytes)", got)
	}
	indep := statusVmRSSBytes(t)
	const slack = 64 << 20
	if got+slack < indep || got > indep+slack {
		t.Errorf("readVmRSSBytes = %d, independent VmRSS reading = %d; want within %d bytes", got, indep, slack)
	}
}

func TestReadVmRSSBytesTracksAllocation(t *testing.T) {
	pid := os.Getpid()
	// Release freed heap back to the OS first; otherwise the allocation
	// below can reuse still-resident pages (e.g. from a previous -count
	// iteration) and RSS does not move.
	debug.FreeOSMemory()
	before, err := readVmRSSBytes(pid)
	if err != nil {
		t.Fatalf("readVmRSSBytes: %v", err)
	}
	const size = 64 << 20
	buf := make([]byte, size)
	for i := 0; i < len(buf); i += 4096 {
		buf[i] = 1
	}
	after, err := readVmRSSBytes(pid)
	runtime.KeepAlive(buf)
	if err != nil {
		t.Fatalf("readVmRSSBytes: %v", err)
	}
	if after < before+size/2 {
		t.Errorf("RSS went %d -> %d after touching %d bytes, want an increase of at least %d", before, after, size, size/2)
	}
}

func TestReadVmRSSBytesMissingPID(t *testing.T) {
	_, err := readVmRSSBytes(missingPID)
	if err == nil || !strings.Contains(err.Error(), "/proc/"+strconv.Itoa(missingPID)+"/status") {
		t.Fatalf("readVmRSSBytes(missing pid) error = %v, want an open error naming the pid", err)
	}
}

// A daemon that died but has not been reaped keeps a readable
// /proc/<pid>/stat (with frozen tick counts, i.e. ~0% CPU) but loses its
// VmRSS line. readVmRSSBytes erroring here is what stops a run from
// reporting a dead daemon's 0% CPU as a measurement.
func TestReadVmRSSBytesZombie(t *testing.T) {
	pid := startZombie(t)
	_, err := readVmRSSBytes(pid)
	if err == nil || !strings.Contains(err.Error(), "VmRSS not found") {
		t.Fatalf("readVmRSSBytes(zombie) error = %v, want VmRSS not found", err)
	}
}

func TestCPUSamplerKnownTickDelta(t *testing.T) {
	tests := []struct {
		name      string
		clkTck    int64
		backTicks int64
		backTime  time.Duration
		nominal   float64 // 100 * backTicks / (backTime.Seconds() * clkTck)
	}{
		{"clk 100, 200 ticks over 4s", 100, 200, 4 * time.Second, 50},
		{"clk 250, 200 ticks over 4s", 250, 200, 4 * time.Second, 20},
		{"clk 100, 1000 ticks over 2s (several cores)", 100, 1000, 2 * time.Second, 500},
		{"clk 100, 0 ticks over 10s", 100, 0, 10 * time.Second, 0},
	}
	pid := os.Getpid()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u0, s0, err := readCPUTicks(pid)
			if err != nil {
				t.Fatalf("readCPUTicks: %v", err)
			}
			c := newCPUSampler(pid, tt.clkTck)
			c.lastUtime = u0 - tt.backTicks*3/4
			c.lastStime = s0 - (tt.backTicks - tt.backTicks*3/4)
			start := time.Now()
			c.lastSample = start.Add(-tt.backTime)

			pct, err := c.Sample()
			end := time.Now()
			if err != nil {
				t.Fatalf("Sample: %v", err)
			}
			u1, s1, err := readCPUTicks(pid)
			if err != nil {
				t.Fatalf("readCPUTicks: %v", err)
			}

			// Sample read the ticks and the clock somewhere between the
			// two readings above, so the exact answer is bracketed.
			extra := (u1 + s1) - (u0 + s0)
			maxElapsed := (tt.backTime + end.Sub(start)).Seconds()
			lo := 100 * float64(tt.backTicks) / (maxElapsed * float64(tt.clkTck))
			hi := 100 * float64(tt.backTicks+extra) / (tt.backTime.Seconds() * float64(tt.clkTck))
			if pct < lo-1e-9 || pct > hi+1e-9 {
				t.Errorf("Sample() = %.6f, want within [%.6f, %.6f] (nominal %.1f)", pct, lo, hi, tt.nominal)
			}

			if sum := c.lastUtime + c.lastStime; sum < u0+s0 || sum > u1+s1 {
				t.Errorf("after Sample, last ticks = %d, want within [%d, %d]", sum, u0+s0, u1+s1)
			}
			if c.lastSample.Before(start) || c.lastSample.After(end) {
				t.Errorf("after Sample, lastSample = %v, want within [%v, %v]", c.lastSample, start, end)
			}
		})
	}
}

func TestCPUSamplerNegativeDelta(t *testing.T) {
	pid := os.Getpid()
	u0, s0, err := readCPUTicks(pid)
	if err != nil {
		t.Fatalf("readCPUTicks: %v", err)
	}
	c := newCPUSampler(pid, 100)
	c.lastUtime, c.lastStime = u0+1_000_000, s0
	prev := time.Now().Add(-time.Second)
	c.lastSample = prev

	if _, err := c.Sample(); err == nil || !strings.Contains(err.Error(), "negative cpu tick delta") {
		t.Fatalf("Sample error = %v, want negative tick delta error", err)
	}
	if c.lastUtime != u0+1_000_000 || c.lastStime != s0 || !c.lastSample.Equal(prev) {
		t.Error("Sample updated sampler state despite returning an error")
	}
}

func TestCPUSamplerNonPositiveElapsed(t *testing.T) {
	c := newCPUSampler(os.Getpid(), 100)
	if err := c.Prime(); err != nil {
		t.Fatalf("Prime: %v", err)
	}
	c.lastSample = time.Now().Add(time.Hour)
	if _, err := c.Sample(); err == nil || !strings.Contains(err.Error(), "non-positive elapsed") {
		t.Fatalf("Sample error = %v, want non-positive elapsed error", err)
	}
}

func TestCPUSamplerMissingPID(t *testing.T) {
	c := newCPUSampler(missingPID, 100)
	if err := c.Prime(); err == nil {
		t.Error("Prime on a missing pid succeeded, want error")
	}
	c.lastSample = time.Now().Add(-time.Second)
	if _, err := c.Sample(); err == nil {
		t.Error("Sample on a missing pid succeeded, want error")
	}
}

func TestCPUSamplerMeasuresBusyLoop(t *testing.T) {
	c := newCPUSampler(os.Getpid(), detectClkTck())
	if err := c.Prime(); err != nil {
		t.Fatalf("Prime: %v", err)
	}
	spinUntilTicks(t, 5)
	pct, err := c.Sample()
	if err != nil {
		t.Fatalf("Sample: %v", err)
	}
	if limit := 100*float64(runtime.NumCPU()) + 1; pct <= 0 || pct > limit {
		t.Errorf("Sample() after spinning = %.2f%%, want in (0, %.0f]", pct, limit)
	}
}

func TestDetectClkTck(t *testing.T) {
	tests := []struct {
		name  string
		tools map[string]string
		want  int64
	}{
		{"getconf missing falls back", map[string]string{}, defaultClkTck},
		{"default value", map[string]string{"getconf": "echo 100"}, 100},
		{"non-default value is used", map[string]string{"getconf": "echo 250"}, 250},
		{"surrounding whitespace", map[string]string{"getconf": "printf '  64 \\n\\n'"}, 64},
		{"unparseable falls back", map[string]string{"getconf": "echo abc"}, defaultClkTck},
		{"zero falls back", map[string]string{"getconf": "echo 0"}, defaultClkTck},
		{"negative falls back", map[string]string{"getconf": "echo -5"}, defaultClkTck},
		{"failing getconf falls back", map[string]string{"getconf": "echo 250; exit 3"}, defaultClkTck},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakePATH(t, tt.tools)
			if got := detectClkTck(); got != tt.want {
				t.Errorf("detectClkTck() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestDetectClkTckReal(t *testing.T) {
	if got := detectClkTck(); got <= 0 {
		t.Errorf("detectClkTck() = %d, want > 0", got)
	}
}

func TestCPUSamplerMean(t *testing.T) {
	pid := os.Getpid()
	c := newCPUSampler(pid, 100)
	if _, err := c.Mean(); err == nil {
		t.Fatal("Mean before Prime/Sample succeeded, want an error")
	}
	if err := c.Prime(); err != nil {
		t.Fatalf("Prime: %v", err)
	}
	if _, err := c.Mean(); err == nil {
		t.Fatal("Mean after Prime but before Sample succeeded, want an error")
	}

	// Pretend Prime happened 4s ago with 200 fewer ticks on the clock.
	c.startTicks = c.lastUtime + c.lastStime - 200
	c.startTime = time.Now().Add(-4 * time.Second)
	if _, err := c.Sample(); err != nil {
		t.Fatalf("Sample: %v", err)
	}
	mean, err := c.Mean()
	if err != nil {
		t.Fatalf("Mean: %v", err)
	}
	// 200 ticks / 4s at CLK_TCK 100 is 50%; a few extra ticks may have run.
	if mean < 49 || mean > 56 {
		t.Errorf("Mean = %.3f, want about 50", mean)
	}

	// Prime restarts the span.
	if err := c.Prime(); err != nil {
		t.Fatalf("second Prime: %v", err)
	}
	if _, err := c.Mean(); err == nil {
		t.Error("Mean after a second Prime with no new Sample succeeded, want an error")
	}
}
