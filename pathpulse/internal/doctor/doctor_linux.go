//go:build linux

package doctor

import (
	"fmt"
	"os"
	"runtime"
	"strings"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"

	pathbpf "pathpulse/internal/bpf"
)

func Run() Report {
	report := Report{}

	osArch := runtime.GOOS + "/" + runtime.GOARCH
	report.Checks = append(report.Checks, Check{
		Name:   "os/arch",
		Detail: osArch,
		Passed: osArch == "linux/amd64",
		Hint:   "M1 currently supports Linux on x86-64 only",
	})

	kernel, err := os.ReadFile("/proc/sys/kernel/osrelease")
	report.Checks = append(report.Checks, checkFromError(
		"kernel",
		strings.TrimSpace(string(kernel)),
		err,
		"run PathPulse on a Linux host with procfs mounted",
	))

	const kernelBTF = "/sys/kernel/btf/vmlinux"
	_, err = os.Stat(kernelBTF)
	report.Checks = append(report.Checks, checkFromError(
		"kernel BTF",
		kernelBTF,
		err,
		"use a distribution kernel built with CONFIG_DEBUG_INFO_BTF=y",
	))

	spec, specErr := btf.LoadKernelSpec()

	btfTargets := []struct {
		checkName string
		typeName  string
	}{
		{"BTF target: tcp_v4_connect", "tcp_v4_connect"},
		{"BTF target: inet_sock_set_state", "btf_trace_inet_sock_set_state"},
		{"BTF target: tcp_retransmit_skb", "btf_trace_tcp_retransmit_skb"},
	}
	for _, target := range btfTargets {
		btfErr := specErr
		if btfErr == nil {
			_, btfErr = spec.AnyTypeByName(target.typeName)
		}
		report.Checks = append(report.Checks, checkFromError(
			target.checkName,
			target.typeName,
			btfErr,
			"this kernel does not expose this M1 hook; internal kernel functions and tracepoints are not a stable ABI",
		))
	}

	const controllers = "/sys/fs/cgroup/cgroup.controllers"
	_, err = os.Stat(controllers)
	report.Checks = append(report.Checks, checkFromError(
		"cgroup mode",
		"v2",
		err,
		"boot with a unified cgroup v2 hierarchy",
	))

	err = features.HaveMapType(cebpf.RingBuf)
	report.Checks = append(report.Checks, checkFromError(
		"ring buffer",
		"supported",
		err,
		"use a kernel with BPF ring-buffer support; permission errors require elevated privileges",
	))

	source, err := pathbpf.Open()
	if err == nil {
		err = source.Close()
	}
	report.Checks = append(report.Checks, checkFromError(
		"load/attach",
		"fentry+fexit/tcp_v4_connect, tp_btf/inet_sock_set_state, tp_btf/tcp_retransmit_skb",
		err,
		"rerun with sudo; if it still fails, inspect kernel lockdown and BPF policy",
	))

	return report
}

func checkFromError(name, successDetail string, err error, hint string) Check {
	if err == nil {
		return Check{Name: name, Detail: successDetail, Passed: true}
	}
	return Check{
		Name:   name,
		Detail: fmt.Sprintf("%v", err),
		Hint:   hint,
		Passed: false,
	}
}
