package main

import (
	"math"
	"strings"
	"testing"
	"time"
)

const statTail = " S 1 1234 1234 0 -1 4194560 100 0 0 0 150 50 0 0 20 0 8 0 98765 1000000 500 18446744073709551615"

func TestParseProcStat(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    procStat
		wantErr string
	}{
		{name: "plain", in: "1234 (pathpulse)" + statTail + "\n", want: procStat{"pathpulse", 150, 50, 98765}},
		{name: "comm with spaces", in: "1234 (my daemon)" + statTail, want: procStat{"my daemon", 150, 50, 98765}},
		{name: "hostile comm", in: "1234 (x) R 1 2 3 4 5)" + statTail, want: procStat{"x) R 1 2 3 4 5", 150, 50, 98765}},
		{name: "comm with open paren", in: "1234 ((a)" + statTail, want: procStat{"(a", 150, 50, 98765}},
		{name: "empty", in: "", wantErr: "unexpected stat format"},
		{name: "no parens", in: "1234 pathpulse S 1", wantErr: "unexpected stat format"},
		{name: "close before open", in: ") (", wantErr: "unexpected stat format"},
		{name: "nothing after comm", in: "1234 (pathpulse)", wantErr: "unexpected stat format"},
		{name: "too few fields", in: "1234 (pathpulse) S 1 1234 1234 0 -1 4194560 100 0 0 0 150 50", wantErr: "field count"},
		{name: "one short of starttime", in: "1 (a) S 1 1 1 0 -1 0 0 0 0 0 150 50 0 0 20 0 8 0", wantErr: "field count"},
		{name: "non-numeric utime", in: "1234 (pathpulse) S 1 1234 1234 0 -1 4194560 100 0 0 0 abc 50 0 0 20 0 8 0 98765", wantErr: "parse utime"},
		{name: "non-numeric starttime", in: "1234 (pathpulse) S 1 1234 1234 0 -1 4194560 100 0 0 0 150 50 0 0 20 0 8 0 x", wantErr: "parse starttime"},
		{name: "negative stime", in: "1234 (pathpulse) S 1 1234 1234 0 -1 4194560 100 0 0 0 150 -5 0 0 20 0 8 0 98765", wantErr: "negative stime"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseProcStat(tt.in)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("parseProcStat error = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseProcStat: %v", err)
			}
			if got != tt.want {
				t.Errorf("parseProcStat = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestParseStatus(t *testing.T) {
	const body = "Name:\tpathpulse\nVmPeak:\t  300000 kB\nVmHWM:\t   40960 kB\nVmRSS:\t   30720 kB\nThreads:\t8\n"
	tests := []struct {
		name    string
		in      string
		want    statusMem
		wantErr string
	}{
		{name: "both fields", in: body, want: statusMem{VmRSSBytes: 30720 * 1024, VmHWMBytes: 40960 * 1024}},
		{name: "order swapped", in: "VmRSS:\t1 kB\nVmHWM:\t2 kB\n", want: statusMem{VmRSSBytes: 1024, VmHWMBytes: 2048}},
		{name: "no trailing newline", in: "VmHWM:\t2 kB\nVmRSS:\t1 kB", want: statusMem{VmRSSBytes: 1024, VmHWMBytes: 2048}},
		{name: "zombie has neither", in: "Name:\tx\nState:\tZ (zombie)\n", wantErr: "VmRSS not found"},
		{name: "missing hwm", in: "VmRSS:\t1 kB\n", wantErr: "VmHWM not found"},
		{name: "missing rss", in: "VmHWM:\t1 kB\n", wantErr: "VmRSS not found"},
		{name: "empty", in: "", wantErr: "VmRSS not found"},
		{name: "non-numeric", in: "VmRSS:\tabc kB\nVmHWM:\t1 kB\n", wantErr: "parse VmRSS"},
		{name: "negative", in: "VmRSS:\t-4 kB\nVmHWM:\t1 kB\n", wantErr: "parse VmRSS"},
		{name: "no value", in: "VmRSS:\nVmHWM:\t1 kB\n", wantErr: "unexpected status line"},
		{name: "wrong unit", in: "VmRSS:\t4 MB\nVmHWM:\t1 kB\n", wantErr: "unexpected status line"},
		{name: "kB overflow", in: "VmRSS:\t18446744073709551615 kB\nVmHWM:\t1 kB\n", wantErr: "overflows"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseStatus(tt.in)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("parseStatus error = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseStatus: %v", err)
			}
			if got != tt.want {
				t.Errorf("parseStatus = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestParseUptime(t *testing.T) {
	tests := []struct {
		in      string
		want    float64
		wantErr bool
	}{
		{"12345.67 98765.43\n", 12345.67, false},
		{"0.00 0.00", 0, false},
		{"", 0, true},
		{"abc 1", 0, true},
		{"-5.0 1", 0, true},
		{"NaN 1", 0, true},
		{"Inf 1", 0, true},
	}
	for _, tt := range tests {
		got, err := parseUptime(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("parseUptime(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
			continue
		}
		if !tt.wantErr && math.Abs(got-tt.want) > 1e-9 {
			t.Errorf("parseUptime(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestCPUSamplerSpan(t *testing.T) {
	c := newCPUSampler(1, 100)
	if got := c.Span(); got != 0 {
		t.Errorf("span before a sample is %v", got)
	}
	start := time.Now()
	c.startTime, c.lastSample, c.sampled = start, start.Add(3*time.Second), true
	if got := c.Span(); got != 3*time.Second {
		t.Errorf("span %v, want 3s", got)
	}
}
