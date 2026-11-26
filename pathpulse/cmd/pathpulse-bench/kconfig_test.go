package main

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func gzipBytes(t *testing.T, s string) string {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

const sampleKconfig = `# Automatically generated
CONFIG_HZ=1000
CONFIG_IRQ_TIME_ACCOUNTING=y
# CONFIG_VIRT_CPU_ACCOUNTING_GEN is not set
CONFIG_HZ_1000=y
`

func TestKconfigValue(t *testing.T) {
	for _, tt := range []struct{ name, cfg, opt, want string }{
		{"enabled", sampleKconfig, "CONFIG_IRQ_TIME_ACCOUNTING", "y"},
		{"number", sampleKconfig, "CONFIG_HZ", "1000"},
		{"is not set line", sampleKconfig, "CONFIG_VIRT_CPU_ACCOUNTING_GEN", "not set"},
		{"absent", sampleKconfig, "CONFIG_NO_HZ_FULL", "not set"},
		{"prefix is not a match", sampleKconfig, "CONFIG_HZ_100", "not set"},
		{"module", "CONFIG_X=m\n", "CONFIG_X", "m"},
		{"crlf and spaces", "  CONFIG_X=y  \r\n", "CONFIG_X", "y"},
		{"empty", "", "CONFIG_X", "not set"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := kconfigValue(tt.cfg, tt.opt); got != tt.want {
				t.Errorf("kconfigValue(%s) = %q, want %q", tt.opt, got, tt.want)
			}
		})
	}
}

func TestReadKernelConfigOrder(t *testing.T) {
	boot := "CONFIG_HZ=250\n"
	gz := gzipBytes(t, "CONFIG_HZ=1000\n")
	rel := "6.6.0-test"
	tests := []struct {
		name       string
		files      map[string]string
		release    string
		wantText   string
		wantSource string
		wantErr    string
	}{
		{"boot file wins", map[string]string{"/boot/config-" + rel: boot, procConfigGzPath: gz}, rel, boot, kconfigBootFile, ""},
		{"gz when boot missing", map[string]string{procConfigGzPath: gz}, rel, "CONFIG_HZ=1000\n", kconfigProcGz, ""},
		{"boot only", map[string]string{"/boot/config-" + rel: boot}, rel, boot, kconfigBootFile, ""},
		{"gz when release unavailable", map[string]string{procConfigGzPath: gz}, unavailable("x"), "CONFIG_HZ=1000\n", kconfigProcGz, ""},
		{"boot ignored when release unavailable", map[string]string{"/boot/config-": boot}, unavailable("x"), "", "", "no kernel config"},
		{"neither", map[string]string{}, rel, "", "", "no kernel config"},
		{"corrupt gz", map[string]string{procConfigGzPath: "not gzip"}, rel, "", "", "read /proc/config.gz"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			text, source, err := readKernelConfig(goodSources(tt.files), tt.release)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || text != tt.wantText || source != tt.wantSource {
				t.Errorf("got %q, %q, %v; want %q, %q", text, source, err, tt.wantText, tt.wantSource)
			}
		})
	}
}

func TestReadKernelConfigGzSizeCap(t *testing.T) {
	big := gzipBytes(t, strings.Repeat("#", maxKernelConfigBytes+10))
	_, _, err := readKernelConfig(goodSources(map[string]string{procConfigGzPath: big}), "r")
	if err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("err = %v, want a size refusal", err)
	}
}

func TestKconfigReadErrorWrapsCause(t *testing.T) {
	src := goodSources(nil)
	src.readFile = func(string) ([]byte, error) { return nil, fmt.Errorf("open: %w", os.ErrPermission) }
	_, _, err := readKernelConfig(src, "r")
	if err == nil || !strings.Contains(err.Error(), "permission") {
		t.Errorf("err = %v", err)
	}
}

func TestReadAccountingConfig(t *testing.T) {
	files := map[string]string{"/boot/config-r": sampleKconfig}
	got := readAccountingConfig(goodSources(files), "r")
	want := accountingConfig{Source: kconfigBootFile, HZ: "1000", IRQTimeAccounting: "y", VirtCPUAccountGen: "not set", NoHZFull: "not set",
		PreemptRCU: "not set", PreemptDynamic: "not set", PreemptLazy: "not set"}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}

	none := readAccountingConfig(goodSources(nil), "r")
	for name, v := range map[string]string{"source": none.Source, "hz": none.HZ, "irq": none.IRQTimeAccounting, "gen": none.VirtCPUAccountGen, "nohz": none.NoHZFull} {
		wantUnavailable(t, name, v)
	}

	// A readable file with no options at all is not a config: do not report
	// every option as "not set".
	junk := readAccountingConfig(goodSources(map[string]string{"/boot/config-r": "hello\n"}), "r")
	wantUnavailable(t, "hz", junk.HZ)
	if junk.Source != kconfigBootFile {
		t.Errorf("source = %q", junk.Source)
	}
}

// TestReadPreemptConfig: the preemption build config is recorded next to the
// runtime preempt mode, as the config writes it or "not set", and is
// unavailable when no config can be read.
func TestReadPreemptConfig(t *testing.T) {
	files := map[string]string{"/boot/config-r": "CONFIG_PREEMPT_RCU=y\nCONFIG_PREEMPT_DYNAMIC=y\n# CONFIG_PREEMPT_LAZY is not set\nCONFIG_HZ=250\n"}
	got := readAccountingConfig(goodSources(files), "r")
	if got.PreemptRCU != "y" || got.PreemptDynamic != "y" || got.PreemptLazy != "not set" {
		t.Errorf("preempt config = rcu %q dynamic %q lazy %q", got.PreemptRCU, got.PreemptDynamic, got.PreemptLazy)
	}
	none := readAccountingConfig(goodSources(nil), "r")
	for name, v := range map[string]string{"rcu": none.PreemptRCU, "dynamic": none.PreemptDynamic, "lazy": none.PreemptLazy} {
		wantUnavailable(t, name, v)
	}
	hostFiles := fullFiles()
	hostFiles["/boot/config-6.6.0-test"] = "CONFIG_PREEMPT_LAZY=y\n"
	h := collectHost(goodSources(hostFiles))
	if h.ConfigPreemptLazy != "y" || h.ConfigPreemptRCU != "not set" {
		t.Errorf("host preempt config = %+v", h)
	}
}

func TestCollectHostKconfigFromGz(t *testing.T) {
	files := fullFiles()
	delete(files, "/boot/config-6.6.0-test")
	files[procConfigGzPath] = gzipBytes(t, "CONFIG_HZ=250\nCONFIG_NO_HZ_FULL=y\n")
	h := collectProvenance(goodSources(files), 42, nil, "", nil).Host
	if h.KconfigSource != kconfigProcGz || h.ConfigHZ != "250" || h.ConfigNoHZFull != "y" ||
		h.ConfigIRQTimeAccounting != "not set" || h.ConfigVirtCPUAccountGen != "not set" {
		t.Errorf("host kconfig = %+v", h)
	}
}

func TestPreemptModeFromGz(t *testing.T) {
	files := fullFiles()
	delete(files, preemptPath)
	delete(files, "/boot/config-6.6.0-test")
	files[procConfigGzPath] = gzipBytes(t, "CONFIG_PREEMPT_VOLUNTARY=y\n")
	h := collectProvenance(goodSources(files), 42, nil, "", nil).Host
	if h.PreemptSource != preemptBootConfig || h.PreemptMode != "voluntary (boot-config, not dynamic)" {
		t.Errorf("preempt = %q (%s)", h.PreemptMode, h.PreemptSource)
	}
}

func TestReadNoHZFull(t *testing.T) {
	for _, tt := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"cpu list", map[string]string{noHZFullPath: "1-3\n"}, "1-3"},
		{"empty means none", map[string]string{noHZFullPath: "\n"}, "none"},
	} {
		if got := readNoHZFull(goodSources(tt.files)); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
	wantUnavailable(t, "nohz_full", readNoHZFull(goodSources(nil)))
}

func TestInstanceIDPattern(t *testing.T) {
	for _, ok := range []string{"i-01234567", "i-0123456789abcdef0", "i-0a1b2c3d4e5f60718"} {
		got := readInstanceID(goodSources(map[string]string{assetTagPath: ok + "\n"}))
		if got != ok {
			t.Errorf("readInstanceID(%q) = %q, want accepted", ok, got)
		}
	}
	for _, bad := range []string{
		"i-0123456",            // 7 hex
		"i-0123456789abcdef01", // 18 hex
		"i-0123456G",           // not hex
		"i-0123ABCD",           // upper case
		"0123456789abcdef0",    // no prefix
		" i-01234567 x",        // junk
		"Not Specified",
		"i-0123456789abcdef0\ni-0123456789abcdef0",
		strings.Repeat("x", 200),
	} {
		got := readInstanceID(goodSources(map[string]string{assetTagPath: bad}))
		wantUnavailable(t, "instance_id for "+bad, got)
		if len(got) > 200 {
			t.Errorf("unavailable reason echoes the whole tag: %d bytes", len(got))
		}
	}
	wantUnavailable(t, "missing tag", readInstanceID(goodSources(nil)))
	wantUnavailable(t, "empty tag", readInstanceID(goodSources(map[string]string{assetTagPath: "\n"})))
}

func TestInstanceIDNeverReadsProductUUID(t *testing.T) {
	src := goodSources(fullFiles())
	inner := src.readFile
	src.readFile = func(name string) ([]byte, error) {
		if strings.Contains(name, "product_uuid") {
			t.Errorf("read %s", name)
		}
		return inner(name)
	}
	collectProvenance(src, 42, nil, "", nil)
}

func TestCollectHostIdentityAndTCP(t *testing.T) {
	files := fullFiles()
	files[bootIDPath] = "0a1b2c3d-1111-2222-3333-444455556666\n"
	files[machineIDPath] = "0123456789abcdef0123456789abcdef\n"
	files[assetTagPath] = "i-0123456789abcdef0\n"
	files[tcpMaxTWBucketsPath] = "32768\n"
	files[cmdlinePath] = "BOOT_IMAGE=/vmlinuz root=UUID=x ro nohz_full=1-3\n"
	files[noHZFullPath] = "1-3\n"
	h := collectProvenance(goodSources(files), 42, nil, "", nil).Host
	if h.BootID != "0a1b2c3d-1111-2222-3333-444455556666" || h.BootIDEnd != "" ||
		h.MachineID != "0123456789abcdef0123456789abcdef" || h.InstanceID != "i-0123456789abcdef0" {
		t.Errorf("identity = %+v", h)
	}
	if h.TCPMaxTWBuckets != "32768" || h.TCPTWReuse != "2" || h.IPLocalPortRange != "32768\t60999" {
		t.Errorf("tcp settings = %q %q %q", h.TCPMaxTWBuckets, h.TCPTWReuse, h.IPLocalPortRange)
	}
	if h.NoHZFull != "1-3" || h.Cmdline != "BOOT_IMAGE=/vmlinuz root=UUID=x ro nohz_full=1-3" {
		t.Errorf("nohz_full %q cmdline %q", h.NoHZFull, h.Cmdline)
	}
}

func TestCollectHostNewReadsFailSoft(t *testing.T) {
	files := fullFiles()
	for _, k := range []string{bootIDPath, machineIDPath, assetTagPath, tcpMaxTWBucketsPath, noHZFullPath, cmdlinePath, "/boot/config-6.6.0-test"} {
		delete(files, k)
	}
	p := collectProvenance(goodSources(files), 42, nil, "", nil)
	h := p.Host
	for name, v := range map[string]string{
		"boot_id": h.BootID, "machine_id": h.MachineID, "instance_id": h.InstanceID,
		"tcp_max_tw_buckets": h.TCPMaxTWBuckets, "kconfig_source": h.KconfigSource, "config_hz": h.ConfigHZ,
		"nohz_full": h.NoHZFull, "cmdline": h.Cmdline,
	} {
		wantUnavailable(t, name, v)
	}
	if p.StartedAt == "" || h.KernelRelease == "" {
		t.Errorf("a failed read dropped other fields: %+v", p)
	}
}

func TestFinishProvenance(t *testing.T) {
	files := fullFiles()
	files[bootIDPath] = "boot-a\n"
	src := goodSources(files)
	p := collectProvenance(src, 42, nil, "", nil)
	src.now = func() time.Time { return time.Date(2026, 1, 2, 4, 0, 0, 0, time.UTC) }
	files[bootIDPath] = "boot-b\n"
	finishProvenance(&p, src)
	if p.EndedAt != "2026-01-02T04:00:00Z" || p.Host.BootID != "boot-a" || p.Host.BootIDEnd != "boot-b" {
		t.Errorf("provenance = %q %q %q", p.EndedAt, p.Host.BootID, p.Host.BootIDEnd)
	}

	delete(files, bootIDPath)
	finishProvenance(&p, src)
	wantUnavailable(t, "boot_id_end", p.Host.BootIDEnd)
	if p.EndedAt == "" {
		t.Error("an unreadable boot id dropped the end time")
	}
}
