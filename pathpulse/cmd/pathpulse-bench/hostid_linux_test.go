package main

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var bootIDShape = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// TestLiveHostIdentityAndAccounting reads the real files on the machine the
// tests run on and checks that each new field parses. Files a host does not
// have (machine-id in a bare container, the asset tag off AWS) must come back
// as an unavailable reason, never as an empty value.
func TestLiveHostIdentityAndAccounting(t *testing.T) {
	h := collectProvenance(liveProvenance, os.Getpid(), nil, "", nil).Host

	if !bootIDShape.MatchString(h.BootID) {
		t.Errorf("boot_id = %q, want a UUID", h.BootID)
	}
	t.Logf("boot_id=%q machine_id=%q instance_id=%q", h.BootID, h.MachineID, h.InstanceID)
	if h.MachineID == "" || h.InstanceID == "" {
		t.Errorf("empty identity field: machine_id %q instance_id %q", h.MachineID, h.InstanceID)
	}
	if !strings.HasPrefix(h.InstanceID, "unavailable: ") && !instanceIDPattern.MatchString(h.InstanceID) {
		t.Errorf("instance_id = %q", h.InstanceID)
	}

	t.Logf("kconfig_source=%q hz=%q irq=%q virt_cpu_gen=%q no_hz_full=%q nohz_full=%q",
		h.KconfigSource, h.ConfigHZ, h.ConfigIRQTimeAccounting, h.ConfigVirtCPUAccountGen, h.ConfigNoHZFull, h.NoHZFull)
	if h.KconfigSource != kconfigBootFile && h.KconfigSource != kconfigProcGz {
		t.Errorf("kconfig_source = %q: no kernel config could be read here", h.KconfigSource)
	}
	if n, err := strconv.Atoi(h.ConfigHZ); err != nil || n <= 0 {
		t.Errorf("CONFIG_HZ = %q, want a positive number", h.ConfigHZ)
	}
	for name, v := range map[string]string{
		"CONFIG_IRQ_TIME_ACCOUNTING": h.ConfigIRQTimeAccounting, "CONFIG_VIRT_CPU_ACCOUNTING_GEN": h.ConfigVirtCPUAccountGen,
		"CONFIG_NO_HZ_FULL": h.ConfigNoHZFull,
	} {
		if v == "" || strings.HasPrefix(v, "unavailable: ") {
			t.Errorf("%s = %q, want a value or \"not set\"", name, v)
		}
	}
	if h.NoHZFull == "" {
		t.Error("nohz_full is empty")
	}

	t.Logf("cmdline=%q tw_buckets=%q tw_reuse=%q port_range=%q", h.Cmdline, h.TCPMaxTWBuckets, h.TCPTWReuse, h.IPLocalPortRange)
	if strings.HasPrefix(h.Cmdline, "unavailable: ") || h.Cmdline == "" {
		t.Errorf("cmdline = %q", h.Cmdline)
	}
	if n, err := strconv.Atoi(h.TCPMaxTWBuckets); err != nil || n <= 0 {
		t.Errorf("tcp_max_tw_buckets = %q", h.TCPMaxTWBuckets)
	}
	for name, v := range map[string]string{"tcp_tw_reuse": h.TCPTWReuse, "ip_local_port_range": h.IPLocalPortRange} {
		if v == "" || strings.HasPrefix(v, "unavailable: ") {
			t.Errorf("%s = %q", name, v)
		}
	}
}

func TestLiveFinishProvenanceKeepsBootID(t *testing.T) {
	p := collectProvenance(liveProvenance, os.Getpid(), nil, "", nil)
	finishProvenance(&p, liveProvenance)
	if p.EndedAt == "" || p.Host.BootIDEnd != p.Host.BootID {
		t.Errorf("boot_id %q, boot_id_end %q, ended %q", p.Host.BootID, p.Host.BootIDEnd, p.EndedAt)
	}
}

func TestLiveNetstatTWOverflow(t *testing.T) {
	v, err := readNetstatCounter(os.ReadFile, counterTWOverflow)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("TCPTimeWaitOverflow=%d", v)
	again, err := readNetstatCounter(os.ReadFile, counterTWOverflow)
	if err != nil || again < v {
		t.Errorf("second read = %d, %v; want a counter that did not go backwards from %d", again, err, v)
	}
}
