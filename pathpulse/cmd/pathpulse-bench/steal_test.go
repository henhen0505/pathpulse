package main

import (
	"fmt"
	"io/fs"
	"strings"
	"testing"
)

func TestParseCPUStat(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    cpuTimes
		wantErr string
	}{
		{"ten counters", "cpu  100 20 30 400 5 6 7 8 90 10\ncpu0 1 1 1 1 1 1 1 1 1 1\n", cpuTimes{User: 100, Nice: 20, System: 30, Idle: 400, Iowait: 5, Irq: 6, Softirq: 7, Total: 576, Steal: 8}, ""},
		{"eight counters", "cpu 1 2 3 4 5 6 7 8\n", cpuTimes{User: 1, Nice: 2, System: 3, Idle: 4, Iowait: 5, Irq: 6, Softirq: 7, Total: 36, Steal: 8}, ""},
		{"aggregate not first", "intr 1\ncpu  1 1 1 1 1 1 1 1 0 0\n", cpuTimes{User: 1, Nice: 1, System: 1, Idle: 1, Iowait: 1, Irq: 1, Softirq: 1, Total: 8, Steal: 1}, ""},
		{"per-cpu lines are not the aggregate", "cpu0 1 1 1 1 1 1 1 1\n", cpuTimes{}, "no aggregate cpu line"},
		{"no steal column", "cpu 1 2 3 4 5 6 7\n", cpuTimes{}, "7 counters"},
		{"non-numeric", "cpu 1 2 x 4 5 6 7 8\n", cpuTimes{}, "parse cpu counter 2"},
		{"overflow", "cpu 18446744073709551615 1 0 0 0 0 0 0\n", cpuTimes{}, "overflow"},
		{"empty", "", cpuTimes{}, "no aggregate cpu line"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseCPUStat(tt.in)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Errorf("parseCPUStat = %+v, %v; want %+v", got, err, tt.want)
			}
		})
	}
}

func TestStealBetween(t *testing.T) {
	ok := func(total, steal uint64) stealSample { return stealSample{times: cpuTimes{Total: total, Steal: steal}} }
	bad := stealSample{err: fmt.Errorf("boom")}
	tests := []struct {
		name        string
		pre, post   stealSample
		wantSteal   *uint64
		wantTotal   *uint64
		wantPct     *float64
		wantUnavail string
	}{
		{name: "normal", pre: ok(1000, 10), post: ok(2000, 60), wantSteal: u64(50), wantTotal: u64(1000), wantPct: f64(5)},
		{name: "zero steal", pre: ok(1000, 10), post: ok(1400, 10), wantSteal: u64(0), wantTotal: u64(400), wantPct: f64(0)},
		{name: "no time elapsed", pre: ok(1000, 10), post: ok(1000, 10), wantSteal: u64(0), wantTotal: u64(0), wantUnavail: "no CPU time elapsed"},
		{name: "start failed", pre: bad, post: ok(1, 1), wantUnavail: "start of window: boom"},
		{name: "end failed", pre: ok(1, 1), post: bad, wantUnavail: "end of window: boom"},
		{name: "total went down", pre: ok(1000, 10), post: ok(900, 10), wantUnavail: "went down"},
		{name: "steal went down", pre: ok(1000, 10), post: ok(2000, 5), wantUnavail: "went down"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := stealBetween(tt.pre, tt.post)
			if !eqPtr(got.StealJiffies, tt.wantSteal) || !eqPtr(got.TotalJiffies, tt.wantTotal) || !eqPtr(got.StealPct, tt.wantPct) {
				t.Errorf("stealBetween = %+v, want steal %v total %v pct %v", got, deref(tt.wantSteal), deref(tt.wantTotal), tt.wantPct)
			}
			if (tt.wantUnavail == "") != (got.Unavailable == "") || !strings.Contains(got.Unavailable, tt.wantUnavail) {
				t.Errorf("unavailable = %q, want containing %q", got.Unavailable, tt.wantUnavail)
			}
			if got.Unavailable != "" && !strings.HasPrefix(got.Unavailable, "unavailable: ") {
				t.Errorf("unavailable = %q lacks the prefix", got.Unavailable)
			}
		})
	}
}

func TestReadStealSample(t *testing.T) {
	orig := readSystemStat
	t.Cleanup(func() { readSystemStat = orig })

	readSystemStat = func() ([]byte, error) { return []byte("cpu 1 1 1 1 1 1 1 4 0 0\n"), nil }
	if s := readStealSample(); s.err != nil || s.times != (cpuTimes{User: 1, Nice: 1, System: 1, Idle: 1, Iowait: 1, Irq: 1, Softirq: 1, Total: 11, Steal: 4}) {
		t.Errorf("sample = %+v", s)
	}
	readSystemStat = func() ([]byte, error) { return nil, fmt.Errorf("open: %w", fs.ErrPermission) }
	if s := readStealSample(); s.err == nil || !strings.Contains(s.err.Error(), "run pathpulse-bench with sudo") {
		t.Errorf("sample = %+v, want the sudo hint", s)
	}
	readSystemStat = func() ([]byte, error) { return nil, fs.ErrNotExist }
	if s := readStealSample(); s.err == nil {
		t.Error("missing /proc/stat did not fail")
	}
}

func u64(v uint64) *uint64   { return &v }
func f64(v float64) *float64 { return &v }
func deref[T any](p *T) any {
	if p == nil {
		return nil
	}
	return *p
}
func eqPtr[T comparable](a, b *T) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}
