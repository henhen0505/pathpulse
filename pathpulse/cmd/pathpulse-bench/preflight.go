package main

// Host and daemon checks a run makes before its ledger start line, so a run
// that cannot be valid refuses without spending its role.

import (
	"fmt"
	"os"
	"slices"
	"strings"
)

// clocksourcePath is the kernel's current clocksource. The settle, the window
// bounds and the agent's timestamps all read CLOCK_MONOTONIC, so a coarse
// source (jiffies, hpet, acpi_pm) would make their comparisons meaningless.
const clocksourcePath = "/sys/devices/system/clocksource/clocksource0/current_clocksource"

// clocksourceAllowlist is the clocksources a run may use.
var clocksourceAllowlist = []string{"tsc", "kvm-clock", "hyperv_clocksource_tsc_page", "arch_sys_counter"}

// readSysfs is the reader the ground-truth subcommand checks the host with.
// Tests replace it.
var readSysfs = os.ReadFile

// clocksourceAllowed reports whether name is on the allowlist.
func clocksourceAllowed(name string) bool { return slices.Contains(clocksourceAllowlist, name) }

// requireClocksource refuses a host whose clocksource is unreadable or not on
// the allowlist.
func requireClocksource(read func(string) ([]byte, error)) error {
	data, err := read(clocksourcePath)
	if err != nil {
		return fmt.Errorf("cannot read the clocksource: %w", err)
	}
	if name := strings.TrimSpace(string(data)); !clocksourceAllowed(name) {
		return fmt.Errorf("clocksource is %q, not one of %s", name, strings.Join(clocksourceAllowlist, ", "))
	}
	return nil
}

// requireDaemonEndpoint refuses a --http base URL that is not an IPv4-literal
// host:port: the ground-truth join excludes the bench's own connects to the
// daemon by that address.
func requireDaemonEndpoint(metricsAddr string) error {
	if daemonEndpoint(metricsAddr) == "" {
		return fmt.Errorf("--http %q is not an IPv4-literal host:port, so the bench's connects to the daemon cannot be excluded from the ground truth", metricsAddr)
	}
	return nil
}
