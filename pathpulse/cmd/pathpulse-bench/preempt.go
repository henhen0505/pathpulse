package main

import (
	"fmt"
	"strings"
)

// Preempt mode sources.
const (
	preemptDebugfs    = "debugfs"
	preemptBootConfig = "boot-config"
)

// preemptMode reports the kernel's preemption model. The debugfs file names
// the runtime mode, but needs root and debugfs, and is absent under kernel
// lockdown and on kernels with a build-time model; then the model is read from
// /boot/config-<release>. kernelRelease is the value read from osrelease, or an
// "unavailable: ..." string, in which case the fallback is skipped. When
// neither source works the debugfs read error is returned as the mode.
func preemptMode(src provenanceSources, kernelRelease string) (mode, source string) {
	data, err := src.readFile(preemptPath)
	if err == nil {
		if s := strings.TrimSpace(string(data)); s != "" {
			return activePreemptMode(s), preemptDebugfs
		}
		err = fmt.Errorf("%s is empty", preemptPath)
	}
	debugfsReason := unavailableErr(err)
	if kernelRelease == "" || strings.HasPrefix(kernelRelease, "unavailable: ") {
		return debugfsReason, "unavailable"
	}
	cfgPath := "/boot/config-" + kernelRelease
	cfg, err := src.readFile(cfgPath)
	if err != nil {
		return debugfsReason, "unavailable"
	}
	m, err := preemptFromBootConfig(string(cfg))
	if err != nil {
		return debugfsReason + "; " + unavailable(err.Error()), "unavailable"
	}
	return m, preemptBootConfig
}

// preemptFromBootConfig derives the model from a kernel config. The model
// options form a choice, so exactly one of CONFIG_PREEMPT_NONE,
// CONFIG_PREEMPT_VOLUNTARY, CONFIG_PREEMPT (full), CONFIG_PREEMPT_LAZY or
// CONFIG_PREEMPT_RT must be set. With CONFIG_PREEMPT_DYNAMIC the choice is
// only the boot default and the runtime mode can differ, so the result says
// the runtime mode is unknown.
func preemptFromBootConfig(config string) (string, error) {
	set := map[string]bool{}
	for _, line := range strings.Split(config, "\n") {
		line = strings.TrimSpace(line)
		if name, val, ok := strings.Cut(line, "="); ok && val == "y" && strings.HasPrefix(name, "CONFIG_PREEMPT") {
			set[name] = true
		}
	}
	models := []struct{ key, name string }{
		{"CONFIG_PREEMPT_NONE", "none"},
		{"CONFIG_PREEMPT_VOLUNTARY", "voluntary"},
		{"CONFIG_PREEMPT", "full"},
		{"CONFIG_PREEMPT_LAZY", "lazy"},
		{"CONFIG_PREEMPT_RT", "rt"},
	}
	var found []string
	for _, m := range models {
		if set[m.key] {
			found = append(found, m.name)
		}
	}
	switch len(found) {
	case 0:
		return "", fmt.Errorf("no preemption model option is set in the boot config")
	case 1:
	default:
		return "", fmt.Errorf("boot config sets more than one preemption model (%s)", strings.Join(found, ", "))
	}
	if set["CONFIG_PREEMPT_DYNAMIC"] {
		return found[0] + " (boot-config, dynamic: runtime mode unknown)", nil
	}
	return found[0] + " (boot-config, not dynamic)", nil
}

// lockdownState returns the active lockdown value (the bracketed one in
// "none [integrity] confidentiality") and the raw line. Lockdown blocks the
// debugfs preempt read. Both are unavailable strings when the file cannot be
// read or has no bracketed value.
func lockdownState(src provenanceSources) (active, raw string) {
	data, err := src.readFile(lockdownPath)
	if err != nil {
		u := unavailableErr(err)
		return u, u
	}
	raw = strings.TrimSpace(string(data))
	if v, ok := parseLockdown(raw); ok {
		return v, raw
	}
	u := unavailable("no bracketed value in " + lockdownPath)
	return u, raw
}

// parseLockdown returns the bracketed value of a lockdown line.
func parseLockdown(line string) (string, bool) {
	for _, f := range strings.Fields(line) {
		if len(f) > 2 && strings.HasPrefix(f, "[") && strings.HasSuffix(f, "]") {
			return f[1 : len(f)-1], true
		}
	}
	return "", false
}
