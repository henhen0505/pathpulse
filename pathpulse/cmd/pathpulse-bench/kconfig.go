package main

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Kernel config sources.
const (
	kconfigBootFile = "boot-config"
	kconfigProcGz   = "proc-config.gz"

	procConfigGzPath = "/proc/config.gz"
	// maxKernelConfigBytes bounds the decompressed /proc/config.gz read. A
	// real config is a few hundred KiB.
	maxKernelConfigBytes = 16 << 20

	kconfigNotSet = "not set"
)

// readKernelConfig returns the running kernel's build config and where it
// came from: /boot/config-<release> first, then the gzip /proc/config.gz
// (the only source on kernels such as WSL2's). kernelRelease is the osrelease
// value, or an "unavailable: ..." string, in which case the /boot file is
// skipped. When neither source reads, the error names both.
func readKernelConfig(src provenanceSources, kernelRelease string) (text, source string, err error) {
	var bootErr error
	if kernelRelease == "" || strings.HasPrefix(kernelRelease, "unavailable: ") {
		bootErr = errors.New("kernel release unavailable")
	} else {
		data, err := src.readFile("/boot/config-" + kernelRelease)
		if err == nil {
			return string(data), kconfigBootFile, nil
		}
		bootErr = err
	}
	gz, err := src.readFile(procConfigGzPath)
	if err != nil {
		return "", "", fmt.Errorf("no kernel config: /boot/config-<release>: %v; %s: %w", bootErr, procConfigGzPath, err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return "", "", fmt.Errorf("read %s: %w", procConfigGzPath, err)
	}
	defer func() { _ = zr.Close() }()
	data, err := io.ReadAll(io.LimitReader(zr, maxKernelConfigBytes+1))
	if err != nil {
		return "", "", fmt.Errorf("decompress %s: %w", procConfigGzPath, err)
	}
	if len(data) > maxKernelConfigBytes {
		return "", "", fmt.Errorf("%s decompresses to more than %d bytes", procConfigGzPath, maxKernelConfigBytes)
	}
	return string(data), kconfigProcGz, nil
}

// kconfigValue returns the value of a CONFIG_ option: the text after "=" on
// its line ("y", "m", "1000"), or "not set" for a "# CONFIG_X is not set"
// line or an option that is absent from the config.
func kconfigValue(config, name string) string {
	for _, line := range strings.Split(config, "\n") {
		line = strings.TrimSpace(line)
		if n, v, ok := strings.Cut(line, "="); ok && n == name {
			return v
		}
	}
	return kconfigNotSet
}

// accountingConfig is the CPU-accounting build config that decides how far
// busy-CPU numbers below about 1% can be trusted, and the preemption build
// config that decides whether a BPF program can be preempted (PREEMPT_RCU makes
// fentry and fexit preemptible, which is what recursion misses depend on).
type accountingConfig struct {
	Source            string
	HZ                string
	IRQTimeAccounting string
	VirtCPUAccountGen string
	NoHZFull          string
	PreemptRCU        string
	PreemptDynamic    string
	PreemptLazy       string
}

// readAccountingConfig reads the options from the kernel config. When no
// config can be read every field is the same unavailable reason.
func readAccountingConfig(src provenanceSources, kernelRelease string) accountingConfig {
	text, source, err := readKernelConfig(src, kernelRelease)
	if err != nil {
		u := unavailableErr(err)
		return accountingConfig{Source: u, HZ: u, IRQTimeAccounting: u, VirtCPUAccountGen: u, NoHZFull: u, PreemptRCU: u, PreemptDynamic: u, PreemptLazy: u}
	}
	if !strings.Contains(text, "CONFIG_") {
		u := unavailable("kernel config from " + source + " has no CONFIG_ lines")
		return accountingConfig{Source: source, HZ: u, IRQTimeAccounting: u, VirtCPUAccountGen: u, NoHZFull: u, PreemptRCU: u, PreemptDynamic: u, PreemptLazy: u}
	}
	return accountingConfig{
		Source:            source,
		HZ:                kconfigValue(text, "CONFIG_HZ"),
		IRQTimeAccounting: kconfigValue(text, "CONFIG_IRQ_TIME_ACCOUNTING"),
		VirtCPUAccountGen: kconfigValue(text, "CONFIG_VIRT_CPU_ACCOUNTING_GEN"),
		NoHZFull:          kconfigValue(text, "CONFIG_NO_HZ_FULL"),
		PreemptRCU:        kconfigValue(text, "CONFIG_PREEMPT_RCU"),
		PreemptDynamic:    kconfigValue(text, "CONFIG_PREEMPT_DYNAMIC"),
		PreemptLazy:       kconfigValue(text, "CONFIG_PREEMPT_LAZY"),
	}
}
