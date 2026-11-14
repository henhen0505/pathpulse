package main

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCheckAgentIdentity(t *testing.T) {
	// Process started at tick 100_000 (1000s after boot at CLK_TCK 100) on a
	// host up 1500s: the process is 500s old.
	src := func(comm string, commErr error, startTicks int64, sysUptime float64) procSource {
		return procSource{
			comm:       func(int) (string, error) { return comm, commErr },
			startTicks: func(int) (int64, error) { return startTicks, nil },
			uptime:     func() (float64, error) { return sysUptime, nil },
		}
	}
	tests := []struct {
		name    string
		src     procSource
		clk     int64
		uptime  uint64
		wantErr string
	}{
		{name: "good", src: src("pathpulse", nil, 100_000, 1500), clk: 100, uptime: 498},
		{name: "daemon uptime lags by the startup allowance", src: src("pathpulse", nil, 100_000, 1500), clk: 100, uptime: 475},
		{name: "age one second under uptime", src: src("pathpulse", nil, 100_000, 1500), clk: 100, uptime: 501},
		{name: "wrong comm", src: src("sudo", nil, 100_000, 1500), clk: 100, uptime: 498, wantErr: "pgrep -x pathpulse"},
		{name: "comm prefix is not enough", src: src("pathpulse-bench", nil, 100_000, 1500), clk: 100, uptime: 498, wantErr: "pgrep -x pathpulse"},
		{name: "pid gone", src: src("", errors.New("no such file"), 0, 0), clk: 100, uptime: 498, wantErr: "pgrep -x pathpulse"},
		{name: "process much older than daemon", src: src("pathpulse", nil, 100_000, 1500), clk: 100, uptime: 400, wantErr: "not the same daemon"},
		{name: "process younger than daemon", src: src("pathpulse", nil, 100_000, 1500), clk: 100, uptime: 510, wantErr: "not the same daemon"},
		{name: "clk tck matters", src: src("pathpulse", nil, 100_000, 1500), clk: 250, uptime: 498, wantErr: "not the same daemon"},
		{name: "bad clk tck", src: src("pathpulse", nil, 100_000, 1500), clk: 0, uptime: 498, wantErr: "CLK_TCK"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkAgentIdentity(tt.src, 42, tt.clk, tt.uptime)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("checkAgentIdentity: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("checkAgentIdentity error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestCheckAgentIdentityProcErrors(t *testing.T) {
	ok := procSource{
		comm:       func(int) (string, error) { return "pathpulse", nil },
		startTicks: func(int) (int64, error) { return 100, nil },
		uptime:     func() (float64, error) { return 10, nil },
	}
	badStart := ok
	badStart.startTicks = func(int) (int64, error) { return 0, errors.New("stat gone") }
	badUptime := ok
	badUptime.uptime = func() (float64, error) { return 0, errors.New("no uptime") }
	if err := checkAgentIdentity(badStart, 1, 100, 9); err == nil || !strings.Contains(err.Error(), "stat gone") {
		t.Errorf("start ticks error = %v, want stat gone", err)
	}
	if err := checkAgentIdentity(badUptime, 1, 100, 9); err == nil || !strings.Contains(err.Error(), "no uptime") {
		t.Errorf("uptime error = %v, want no uptime", err)
	}
}

func TestVerifyAgent(t *testing.T) {
	stubIdentity(t)
	t.Run("matches", func(t *testing.T) {
		d := newFakeDaemon(t, script(t, "metrics", okReply(allCounters(nil))), nil)
		if _, err := verifyAgent(d.srv.Client(), d.URL(), 1, 100); err != nil {
			t.Fatalf("verifyAgent: %v", err)
		}
	})
	t.Run("uptime mismatch", func(t *testing.T) {
		d := newFakeDaemon(t, script(t, "metrics", okReply(allCounters(map[string]uint64{"uptime_seconds": 9000}))), nil)
		if _, err := verifyAgent(d.srv.Client(), d.URL(), 1, 100); err == nil || !strings.Contains(err.Error(), "not the same daemon") {
			t.Fatalf("verifyAgent error = %v, want not the same daemon", err)
		}
	})
	t.Run("no uptime key", func(t *testing.T) {
		d := newFakeDaemon(t, script(t, "metrics", okReply(map[string]uint64{"go_queue_overflow": 0})), nil)
		if _, err := verifyAgent(d.srv.Client(), d.URL(), 1, 100); err == nil || !strings.Contains(err.Error(), "no uptime_seconds") {
			t.Fatalf("verifyAgent error = %v, want no uptime_seconds", err)
		}
	})
	t.Run("daemon down", func(t *testing.T) {
		d := newFakeDaemon(t, nil, nil)
		if _, err := verifyAgent(d.srv.Client(), d.URL(), 1, 100); err == nil || !strings.Contains(err.Error(), "verifying agent identity") {
			t.Fatalf("verifyAgent error = %v, want a verifying error", err)
		}
	})
}

func TestRequireUptimeAdvanced(t *testing.T) {
	up := func(v uint64) map[string]uint64 { return map[string]uint64{"uptime_seconds": v} }
	tests := []struct {
		name      string
		pre, post map[string]uint64
		elapsed   time.Duration
		wantErr   string
	}{
		{"advanced by elapsed", up(100), up(130), 30 * time.Second, ""},
		{"exactly at slack", up(100), up(128), 30 * time.Second, ""},
		{"one second past slack", up(100), up(127), 30 * time.Second, "restarted"},
		{"restart to near zero", up(100), up(3), 30 * time.Second, "restarted"},
		{"restart after long uptime", up(5000), up(31), 30 * time.Second, "restarted"},
		{"did not advance", up(100), up(100), 30 * time.Second, "restarted"},
		{"short window no advance", up(100), up(100), time.Second, ""},
		{"missing pre", map[string]uint64{}, up(5), time.Second, "missing from pre"},
		{"missing post", up(5), map[string]uint64{}, time.Second, "missing from post"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := requireUptimeAdvanced(tt.pre, tt.post, tt.elapsed)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("requireUptimeAdvanced: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}
