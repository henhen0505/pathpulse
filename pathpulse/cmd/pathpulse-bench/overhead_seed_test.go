package main

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func countTestFirst(flags []bool) int {
	n := 0
	for _, f := range flags {
		if f {
			n++
		}
	}
	return n
}

func TestTestFirstScheduleIsBalanced(t *testing.T) {
	for _, n := range []int{2, 4, 8, 10, 40} {
		for seed := uint64(0); seed < 300; seed++ {
			if got := countTestFirst(testFirstSchedule(n, seed)); got != n/2 {
				t.Fatalf("n=%d seed=%d: %d test-first, want %d", n, seed, got, n/2)
			}
		}
	}
}

func TestBlockOrdersBalancedAndSeedDependent(t *testing.T) {
	for _, mode := range []string{overheadOnOff, overheadAA} {
		labels := armLabels(mode)
		a, err := blockOrders(mode, 40, 7)
		if err != nil {
			t.Fatal(err)
		}
		again, _ := blockOrders(mode, 40, 7)
		other, _ := blockOrders(mode, 40, 8)
		if !slices.Equal(a, again) {
			t.Errorf("%s: same seed gave different orders", mode)
		}
		if slices.Equal(a, other) {
			t.Errorf("%s: different seeds gave the same 40 orders", mode)
		}
		first := 0
		for _, o := range a {
			switch o {
			case labels:
				first++
			case [2]string{labels[1], labels[0]}:
			default:
				t.Fatalf("%s: unexpected order %v", mode, o)
			}
		}
		if first != 20 {
			t.Errorf("%s: %d test-first of 40, want 20", mode, first)
		}
	}
}

// The order for a seed must not change across Go versions or edits: it is the
// recorded pre-registration of the run.
func TestBlockOrdersGolden(t *testing.T) {
	got, err := blockOrders(overheadOnOff, 10, 1)
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	for _, o := range got {
		if o[0] == "on" {
			sb.WriteByte('T')
		} else {
			sb.WriteByte('C')
		}
	}
	if sb.String() != goldenOrderSeed1 {
		t.Errorf("seed 1, 10 blocks = %s, want %s", sb.String(), goldenOrderSeed1)
	}
	big := testFirstSchedule(16, 0x0123456789abcdef)
	var sb2 strings.Builder
	for _, f := range big {
		if f {
			sb2.WriteByte('T')
		} else {
			sb2.WriteByte('C')
		}
	}
	if sb2.String() != goldenOrderBigSeed {
		t.Errorf("big seed, 16 blocks = %s, want %s", sb2.String(), goldenOrderBigSeed)
	}
}

func TestBlockOrdersRefuseOddCount(t *testing.T) {
	for _, mode := range []string{overheadOnOff, overheadAA} {
		if _, err := blockOrders(mode, 5, 1); err == nil || !strings.Contains(err.Error(), "odd") {
			t.Errorf("%s: err = %v, want an odd-count refusal", mode, err)
		}
		cfg := testOverheadConfig(t, mode)
		cfg.Blocks = 3
		if _, err := runOverhead(context.Background(), newFakeHost(t).env(), cfg); err == nil || !strings.Contains(err.Error(), "odd") {
			t.Errorf("%s: runOverhead err = %v", mode, err)
		}
		args := []string{"--mode", mode, "--load", "fixed:1000", "--blocks", "3", "--steal-limit-pct", "5", "--seed", "1"}
		if err := runOverheadCmd(context.Background(), args); err == nil || !strings.Contains(err.Error(), "--blocks: 3 is odd") {
			t.Errorf("%s: command err = %v", mode, err)
		}
	}
}

func TestDeriveSeedGolden(t *testing.T) {
	// sha256("pathpulse-bench/overhead/v1|<boot>|on-off|fixed:1000"), first
	// 8 bytes big-endian, checked with sha256sum.
	const boot = "0b1a2c3d-0000-4000-8000-000000000001"
	if got := deriveSeed(boot, "on-off", "fixed:1000"); got != 4883870250472041343 {
		t.Errorf("seed = %d, want 4883870250472041343", got)
	}
	if seedMethod != "pathpulse-bench/overhead/v1" {
		t.Errorf("seedMethod = %q", seedMethod)
	}
	base := deriveSeed(boot, "on-off", "fixed:1000")
	for name, got := range map[string]uint64{
		"boot": deriveSeed(boot+"x", "on-off", "fixed:1000"),
		"mode": deriveSeed(boot, "aa", "fixed:1000"),
		"load": deriveSeed(boot, "on-off", "fixed:1001"),
	} {
		if got == base {
			t.Errorf("changing the %s did not change the seed", name)
		}
	}
}

func TestResolveSeed(t *testing.T) {
	const boot = "b-1"
	seed, src, err := resolveSeed(nil, boot, "aa", "fixed:1000")
	if err != nil || src != seedDerived || seed != deriveSeed(boot, "aa", "fixed:1000") {
		t.Errorf("derived = %d %q %v", seed, src, err)
	}
	five := uint64(5)
	seed, src, err = resolveSeed(&five, boot, "aa", "fixed:1000")
	if err != nil || src != seedExplicit || seed != 5 {
		t.Errorf("explicit = %d %q %v", seed, src, err)
	}
	// An explicit seed does not need a boot id; a derived one does.
	if _, src, err = resolveSeed(&five, "unavailable: nope", "aa", "x"); err != nil || src != seedExplicit {
		t.Errorf("explicit without boot id: %q %v", src, err)
	}
	for _, bad := range []string{"", "unavailable: open /proc/sys/kernel/random/boot_id: no such file"} {
		_, _, err := resolveSeed(nil, bad, "on-off", "fixed:1000")
		if err == nil || !strings.Contains(err.Error(), "boot id") {
			t.Errorf("boot id %q: err = %v, want a refusal naming the boot id", bad, err)
		}
	}
}

func TestReportsRecordSeedFields(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	cfg := testOverheadConfig(t, overheadAA)
	cfg.Seed, cfg.SeedSource = 99, seedDerived
	report, err := runOverhead(context.Background(), h.env(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if report.Seed != 99 || report.SeedSource != seedDerived || report.SeedMethod != seedMethod {
		t.Errorf("seed fields = %d %q %q", report.Seed, report.SeedSource, report.SeedMethod)
	}
	cal := calibrateCfg(t, 1)
	cal.Seed, cal.SeedSource = 7, seedExplicit
	cal.Blocks = 1
	h2 := newFakeHost(t)
	h2.sysScript = armScript(500)
	crep, err := runCalibrate(context.Background(), calibrateEnv(h2, map[int]uint64{1: 10}), cal)
	if err != nil {
		t.Fatal(err)
	}
	if crep.Seed != 7 || crep.SeedSource != seedExplicit || crep.SeedMethod != seedMethod {
		t.Errorf("calibrate seed fields = %d %q %q", crep.Seed, crep.SeedSource, crep.SeedMethod)
	}
}

// fakeProc serves /proc listing and comm files from a map of pid to comm.
func fakeProc(comms map[int]string, extra ...string) (func(string) ([]os.DirEntry, error), func(string) ([]byte, error)) {
	m := fstest.MapFS{}
	for pid, c := range comms {
		m[fmt.Sprintf("proc/%d/comm", pid)] = &fstest.MapFile{Data: []byte(c + "\n")}
	}
	for _, name := range extra {
		m["proc/"+name] = &fstest.MapFile{Data: []byte("x")}
	}
	return func(string) ([]os.DirEntry, error) { return fs.ReadDir(m, "proc") },
		func(path string) ([]byte, error) { return m.ReadFile(strings.TrimPrefix(path, "/")) }
}

func TestScanNotable(t *testing.T) {
	readDir, readFile := fakeProc(map[int]string{
		1:   "systemd",
		20:  "amazon-ssm-agen", // the kernel truncates comm to 15 bytes
		21:  "ssm-agent-worke",
		30:  "apt",
		31:  "apt.systemd.dai",
		32:  "unattended-upgr",
		40:  "snapd",
		50:  "bash",
		60:  "aptitude", // not on the list
		700: "dpkg",
	}, "self", "cpuinfo")
	scan := scanNotable(readDir, readFile)
	if scan.Error != "" {
		t.Fatalf("error = %q", scan.Error)
	}
	var got []string
	for _, p := range scan.Found {
		got = append(got, fmt.Sprintf("%d:%s", p.PID, p.Comm))
	}
	want := []string{"20:amazon-ssm-agen", "21:ssm-agent-worke", "30:apt", "31:apt.systemd.dai", "32:unattended-upgr", "40:snapd", "700:dpkg"}
	if !slices.Equal(got, want) {
		t.Errorf("found = %v, want %v", got, want)
	}
}

func TestScanNotableFailsSoft(t *testing.T) {
	boom := func(string) ([]os.DirEntry, error) { return nil, fmt.Errorf("denied") }
	scan := scanNotable(boom, nil)
	if scan.Error == "" || scan.Found == nil || len(scan.Found) != 0 {
		t.Errorf("list failure: %+v", scan)
	}
	if scan := scanNotable(nil, nil); scan.Error == "" {
		t.Errorf("no reader: %+v", scan)
	}
	// A process that vanishes between listing and reading is skipped.
	readDir, _ := fakeProc(map[int]string{5: "apt", 6: "dpkg"})
	scan = scanNotable(readDir, func(path string) ([]byte, error) {
		if strings.Contains(path, "/5/") {
			return nil, os.ErrNotExist
		}
		return []byte("dpkg\n"), nil
	})
	if scan.Error != "" || len(scan.Found) != 1 || scan.Found[0].PID != 6 {
		t.Errorf("vanished process: %+v", scan)
	}
}

func TestRunRecordsNotableSnapshotAtStartAndEnd(t *testing.T) {
	fastWaits(t)
	h := newFakeHost(t)
	env := h.env()
	calls := 0
	env.readDir = func(string) ([]os.DirEntry, error) {
		calls++
		m := fstest.MapFS{}
		if calls > 1 {
			m["proc/9/comm"] = &fstest.MapFile{Data: []byte("snapd\n")}
		}
		return fs.ReadDir(m, "proc")
	}
	inner := env.readFile
	env.readFile = func(path string) ([]byte, error) {
		if path == "/proc/9/comm" {
			return []byte("snapd\n"), nil
		}
		return inner(path)
	}
	report, err := runOverhead(context.Background(), env, testOverheadConfig(t, overheadAA))
	if err != nil {
		t.Fatal(err)
	}
	np := report.NotableProcesses
	if len(np.Start.Found) != 0 || len(np.End.Found) != 1 || np.End.Found[0].Comm != "snapd" {
		t.Errorf("notable = %+v", np)
	}
	if report.BlocksValid != 2 {
		t.Errorf("a notable process changed the gating: valid %d", report.BlocksValid)
	}
}

const (
	goldenOrderSeed1   = "TTTCTCCCTC"
	goldenOrderBigSeed = "TCCTCTTCCCTTTCTC"
)
