package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// systemStatPath holds the aggregate "cpu" line steal time is read from.
const systemStatPath = "/proc/stat"

// readSystemStat reads /proc/stat; tests replace it.
var readSystemStat = func() ([]byte, error) { return os.ReadFile(systemStatPath) }

// cpuTimes is the aggregate cpu line of /proc/stat in clock ticks. Total is
// user+nice+system+idle+iowait+irq+softirq+steal; guest and guest_nice are
// already counted inside user and nice, so they are left out.
type cpuTimes struct {
	User, Nice, System, Idle, Iowait, Irq, Softirq uint64
	Total                                          uint64
	Steal                                          uint64
}

// parseCPUStat parses the aggregate "cpu" line of /proc/stat. A line with
// fewer than eight counters (a kernel without a steal column) is an error,
// not a zero steal.
func parseCPUStat(stat string) (cpuTimes, error) {
	for _, line := range strings.Split(stat, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "cpu" {
			continue
		}
		if len(fields) < 9 {
			return cpuTimes{}, fmt.Errorf("aggregate cpu line has %d counters, want at least 8 (through steal)", len(fields)-1)
		}
		var t cpuTimes
		cols := [8]*uint64{&t.User, &t.Nice, &t.System, &t.Idle, &t.Iowait, &t.Irq, &t.Softirq, &t.Steal}
		for i, f := range fields[1:9] {
			v, err := strconv.ParseUint(f, 10, 64)
			if err != nil {
				return cpuTimes{}, fmt.Errorf("parse cpu counter %d %q: %w", i, f, err)
			}
			if t.Total+v < t.Total {
				return cpuTimes{}, fmt.Errorf("cpu counters overflow uint64")
			}
			t.Total += v
			*cols[i] = v
		}
		return t, nil
	}
	return cpuTimes{}, fmt.Errorf("no aggregate cpu line in %s", systemStatPath)
}

// stealSample is one reading of the aggregate cpu line, or why it failed.
type stealSample struct {
	times cpuTimes
	err   error
}

func readStealSample() stealSample {
	data, err := readSystemStat()
	if err != nil {
		return stealSample{err: fmt.Errorf("%s", strings.TrimPrefix(unavailableErr(err), "unavailable: "))}
	}
	t, err := parseCPUStat(string(data))
	return stealSample{times: t, err: err}
}

// stealResult is the steal time over one measured window. The numeric fields
// are nil, never 0, when the window could not be measured; Unavailable then
// says why. StealPct is steal jiffies over total CPU jiffies in the window and
// is nil when no CPU time elapsed even if StealJiffies is set.
type stealResult struct {
	StealJiffies *uint64  `json:"steal_jiffies"`
	TotalJiffies *uint64  `json:"total_jiffies"`
	StealPct     *float64 `json:"steal_pct"`
	Unavailable  string   `json:"unavailable,omitempty"`
}

// stealBetween computes the steal delta between two samples. It is pure.
func stealBetween(pre, post stealSample) stealResult {
	switch {
	case pre.err != nil:
		return stealResult{Unavailable: unavailable("start of window: " + pre.err.Error())}
	case post.err != nil:
		return stealResult{Unavailable: unavailable("end of window: " + post.err.Error())}
	case post.times.Total < pre.times.Total || post.times.Steal < pre.times.Steal:
		return stealResult{Unavailable: unavailable("cpu counters went down across the window")}
	}
	steal := post.times.Steal - pre.times.Steal
	total := post.times.Total - pre.times.Total
	r := stealResult{StealJiffies: &steal, TotalJiffies: &total}
	if total == 0 {
		r.Unavailable = unavailable("no CPU time elapsed in the window, steal_pct undefined")
		return r
	}
	pct := float64(steal) / float64(total) * 100
	r.StealPct = &pct
	return r
}
