package main

import (
	"context"
	"strings"
	"testing"
)

func TestParseNetstatCounter(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    uint64
		wantErr string
	}{
		{"by name", "TcpExt: SyncookiesSent SyncookiesRecv TCPTimeWaitOverflow ListenDrops\nTcpExt: 1 2 42 7\nIpExt: InNoRoutes\nIpExt: 0\n", 42, ""},
		{"reordered columns", "TcpExt: ListenDrops TCPTimeWaitOverflow\nTcpExt: 5 9\n", 9, ""},
		{"section after others", "IpExt: A\nIpExt: 1\nTcpExt: TCPTimeWaitOverflow\nTcpExt: 3\n", 3, ""},
		{"zero", "TcpExt: TCPTimeWaitOverflow\nTcpExt: 0\n", 0, ""},
		{"missing field", "TcpExt: ListenDrops\nTcpExt: 1\n", 0, "no TCPTimeWaitOverflow counter"},
		{"no tcpext", "IpExt: A\nIpExt: 1\n", 0, "no TcpExt: section"},
		{"empty", "", 0, "no TcpExt: section"},
		{"header without values", "TcpExt: TCPTimeWaitOverflow", 0, "no value line"},
		{"header then blank line", "TcpExt: TCPTimeWaitOverflow\n", 0, "not followed"},
		{"value line is another protocol", "TcpExt: TCPTimeWaitOverflow\nIpExt: 3\n", 0, "not followed"},
		{"count mismatch", "TcpExt: A TCPTimeWaitOverflow\nTcpExt: 3\n", 0, "2 names but 1 values"},
		{"non-numeric", "TcpExt: TCPTimeWaitOverflow\nTcpExt: x\n", 0, "parse"},
		{"negative", "TcpExt: TCPTimeWaitOverflow\nTcpExt: -1\n", 0, "parse"},
		{"overflowing", "TcpExt: TCPTimeWaitOverflow\nTcpExt: 99999999999999999999999\n", 0, "parse"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseNetstatCounter(tt.in, counterTWOverflow)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Errorf("got %d, %v; want %d", got, err, tt.want)
			}
		})
	}
}

func TestNetstatDelta(t *testing.T) {
	if d, err := netstatDelta(5, 9); err != nil || d != 4 {
		t.Errorf("delta = %d, %v", d, err)
	}
	if d, err := netstatDelta(5, 5); err != nil || d != 0 {
		t.Errorf("delta = %d, %v", d, err)
	}
	if _, err := netstatDelta(9, 5); err == nil {
		t.Error("a backwards counter has a delta")
	}
}

func TestArmRecordsTWOverflowDelta(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.overflow = []uint64{100, 130}
	arm, err := runArm(context.Background(), h.env(), testOverheadConfig(t, overheadOnOff), 0, 0, "off")
	if err != nil || len(arm.InvalidReasons) != 0 {
		t.Fatalf("arm = %+v, %v", arm.InvalidReasons, err)
	}
	if arm.TWOverflowDelta == nil || *arm.TWOverflowDelta != 30 || arm.TWOverflowNote != "" {
		t.Errorf("delta = %v note %q, want 30", arm.TWOverflowDelta, arm.TWOverflowNote)
	}
}

func TestArmTWOverflowFailuresDoNotInvalidate(t *testing.T) {
	for _, tt := range []struct {
		name     string
		overflow []uint64
	}{
		{"file unreadable", nil},
		{"counter went backwards", []uint64{10, 3}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fastWaits(t)
			h := newFakeHost(t)
			h.overflow = tt.overflow
			arm, err := runArm(context.Background(), h.env(), testOverheadConfig(t, overheadOnOff), 0, 0, "off")
			if err != nil || len(arm.InvalidReasons) != 0 {
				t.Fatalf("arm = %+v, %v; a netstat failure must not invalidate", arm.InvalidReasons, err)
			}
			if arm.TWOverflowDelta != nil {
				t.Errorf("delta = %d, want none", *arm.TWOverflowDelta)
			}
			wantUnavailable(t, "tcp_tw_overflow_note", arm.TWOverflowNote)
		})
	}
}

func TestOnArmRecordsTWOverflowDelta(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.overflow = []uint64{0, 4}
	arm, err := runArm(context.Background(), h.env(), testOverheadConfig(t, overheadOnOff), 0, 1, "on")
	if err != nil {
		t.Fatal(err)
	}
	if arm.TWOverflowDelta == nil || *arm.TWOverflowDelta != 4 {
		t.Errorf("on arm delta = %v", arm.TWOverflowDelta)
	}
}

func TestRunOverheadFinishesProvenance(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.bootID = "boot-end"
	cfg := testOverheadConfig(t, overheadAA)
	cfg.Provenance.Host.BootID = "boot-start"
	report, err := runOverhead(context.Background(), h.env(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if report.Provenance.EndedAt == "" || report.Provenance.Host.BootID != "boot-start" || report.Provenance.Host.BootIDEnd != "boot-end" {
		t.Errorf("provenance = %+v", report.Provenance)
	}
}

func TestRunOverheadPartialFinishesProvenance(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.bootID = "boot-end"
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cfg := testOverheadConfig(t, overheadAA)
	report, err := runOverhead(ctx, h.env(), cfg)
	if err == nil || report.Complete {
		t.Fatalf("err = %v complete %v, want a failed partial", err, report.Complete)
	}
	if report.Provenance.EndedAt == "" || report.Provenance.Host.BootIDEnd != "boot-end" {
		t.Errorf("partial provenance = %+v", report.Provenance)
	}
	if !fileExists(partialPath(cfg.Out)) {
		t.Error("no partial written")
	}
}

func TestRunCalibrateFinishesProvenance(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.bootID = "boot-end"
	h.sysScript = armScript(500)
	cfg := closedCfg(t)
	cfg.Mode = overheadCalibrate
	cfg.Workers = []int{2}
	cfg.Blocks = 1
	report, err := runCalibrate(context.Background(), h.env(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if report.Provenance.EndedAt == "" || report.Provenance.Host.BootIDEnd != "boot-end" {
		t.Errorf("provenance = %+v", report.Provenance)
	}
}

func TestRunCalibratePartialFinishesProvenance(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	h.bootID = "boot-end"
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cfg := closedCfg(t)
	cfg.Mode = overheadCalibrate
	cfg.Workers = []int{2}
	cfg.Blocks = 1
	report, err := runCalibrate(ctx, h.env(), cfg)
	if err == nil || report.Complete {
		t.Fatalf("err = %v complete %v, want a failed partial", err, report.Complete)
	}
	if report.Provenance.EndedAt == "" || report.Provenance.Host.BootIDEnd != "boot-end" {
		t.Errorf("partial provenance = %+v", report.Provenance)
	}
}
