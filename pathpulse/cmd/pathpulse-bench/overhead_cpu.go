package main

import (
	"fmt"
	"time"
)

// busyJiffies is the CPU time spent doing work: user+nice+system+irq+softirq.
// Idle, iowait and steal are not busy.
func busyJiffies(t cpuTimes) uint64 {
	return t.User + t.Nice + t.System + t.Irq + t.Softirq
}

// sysCPU is the system-wide CPU over one window, from the cumulative
// counters of the aggregate /proc/stat line. The *Pct fields are percent of
// one CPU summed across CPUs (two fully busy CPUs read 200); StealPctOfTotal
// is steal over all CPU time in the window, the figure --steal-limit-pct is
// compared with; IdlePctOfTotal is idle (not iowait) over all CPU time, the
// figure --max-idle-pct is compared with.
type sysCPU struct {
	ElapsedSeconds  float64 `json:"elapsed_seconds"`
	BusyJiffies     uint64  `json:"busy_jiffies"`
	StealJiffies    uint64  `json:"steal_jiffies"`
	IdleJiffies     uint64  `json:"idle_jiffies"`
	IowaitJiffies   uint64  `json:"iowait_jiffies"`
	TotalJiffies    uint64  `json:"total_jiffies"`
	BusyPct         float64 `json:"busy_pct_of_one_cpu"`
	StealPct        float64 `json:"steal_pct_of_one_cpu"`
	IowaitPct       float64 `json:"iowait_pct_of_one_cpu"`
	StealPctOfTotal float64 `json:"steal_pct_of_total"`
	IdlePctOfTotal  float64 `json:"idle_pct_of_total"`
}

func jiffiesDelta(name string, pre, post uint64) (uint64, error) {
	if post < pre {
		return 0, fmt.Errorf("%s counter went down (%d -> %d)", name, pre, post)
	}
	return post - pre, nil
}

// computeSysCPU computes the window's system CPU. A counter that went down,
// a non-positive window or no CPU time elapsed is an error.
func computeSysCPU(pre, post cpuTimes, elapsed time.Duration, clkTck int64) (sysCPU, error) {
	if clkTck <= 0 {
		return sysCPU{}, fmt.Errorf("invalid CLK_TCK %d", clkTck)
	}
	if elapsed <= 0 {
		return sysCPU{}, fmt.Errorf("window elapsed %v is not positive", elapsed)
	}
	var s sysCPU
	var err error
	cols := []struct {
		name      string
		pre, post uint64
		dst       *uint64
	}{
		{"busy", busyJiffies(pre), busyJiffies(post), &s.BusyJiffies},
		{"steal", pre.Steal, post.Steal, &s.StealJiffies},
		{"idle", pre.Idle, post.Idle, &s.IdleJiffies},
		{"iowait", pre.Iowait, post.Iowait, &s.IowaitJiffies},
		{"total", pre.Total, post.Total, &s.TotalJiffies},
	}
	for _, c := range cols {
		if *c.dst, err = jiffiesDelta(c.name, c.pre, c.post); err != nil {
			return sysCPU{}, err
		}
	}
	if s.TotalJiffies == 0 {
		return sysCPU{}, fmt.Errorf("no CPU time elapsed in the window")
	}
	s.ElapsedSeconds = elapsed.Seconds()
	perCPU := s.ElapsedSeconds * float64(clkTck)
	s.BusyPct = 100 * float64(s.BusyJiffies) / perCPU
	s.StealPct = 100 * float64(s.StealJiffies) / perCPU
	s.IowaitPct = 100 * float64(s.IowaitJiffies) / perCPU
	s.StealPctOfTotal = 100 * float64(s.StealJiffies) / float64(s.TotalJiffies)
	s.IdlePctOfTotal = 100 * float64(s.IdleJiffies) / float64(s.TotalJiffies)
	return s, nil
}

// procCPU splits the system busy time into the workload process (this
// tool, which also hosts the self-target listener), the agent process, and
// the remainder: kernel work in softirq and in other tasks' context that a
// per-PID reading misses. The remainder is signed, since the per-process and
// system counters are accounted separately.
type procCPU struct {
	WorkloadTicks  int64   `json:"workload_ticks"`
	AgentTicks     int64   `json:"agent_ticks"`
	RemainderTicks int64   `json:"remainder_ticks"`
	WorkloadPct    float64 `json:"workload_pct_of_one_cpu"`
	AgentPct       float64 `json:"agent_pct_of_one_cpu"`
	RemainderPct   float64 `json:"remainder_pct_of_one_cpu"`
	AgentPresent   bool    `json:"agent_present"`
}

func ticksDelta(name string, pre, post procStat) (int64, error) {
	if pre.StartTimeTicks != post.StartTimeTicks {
		return 0, fmt.Errorf("%s process changed during the window (start time %d -> %d)", name, pre.StartTimeTicks, post.StartTimeTicks)
	}
	d := (post.UtimeTicks + post.StimeTicks) - (pre.UtimeTicks + pre.StimeTicks)
	if d < 0 {
		return 0, fmt.Errorf("%s cpu ticks went down across the window", name)
	}
	return d, nil
}

// computeProcCPU derives the process split. agentPre and agentPost are nil
// for an arm with no agent.
func computeProcCPU(sys sysCPU, selfPre, selfPost procStat, agentPre, agentPost *procStat, clkTck int64) (procCPU, error) {
	if clkTck <= 0 || sys.ElapsedSeconds <= 0 {
		return procCPU{}, fmt.Errorf("invalid window (CLK_TCK %d, elapsed %v)", clkTck, sys.ElapsedSeconds)
	}
	var p procCPU
	var err error
	if p.WorkloadTicks, err = ticksDelta("workload", selfPre, selfPost); err != nil {
		return procCPU{}, err
	}
	if (agentPre == nil) != (agentPost == nil) {
		return procCPU{}, fmt.Errorf("agent stat read at only one window edge")
	}
	if agentPre != nil {
		p.AgentPresent = true
		if p.AgentTicks, err = ticksDelta("agent", *agentPre, *agentPost); err != nil {
			return procCPU{}, err
		}
	}
	p.RemainderTicks = int64(sys.BusyJiffies) - p.WorkloadTicks - p.AgentTicks
	perCPU := sys.ElapsedSeconds * float64(clkTck)
	p.WorkloadPct = 100 * float64(p.WorkloadTicks) / perCPU
	p.AgentPct = 100 * float64(p.AgentTicks) / perCPU
	p.RemainderPct = 100 * float64(p.RemainderTicks) / perCPU
	return p, nil
}

// cpuMicrosPerSuccess is system busy CPU microseconds per successful
// connection. Zero successes is an error, not a zero cost.
func cpuMicrosPerSuccess(busy uint64, clkTck int64, successes int64) (float64, error) {
	if clkTck <= 0 {
		return 0, fmt.Errorf("invalid CLK_TCK %d", clkTck)
	}
	if successes <= 0 {
		return 0, fmt.Errorf("no successful connections in the window")
	}
	return float64(busy) / float64(clkTck) * 1e6 / float64(successes), nil
}
