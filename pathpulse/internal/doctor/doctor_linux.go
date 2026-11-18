//go:build linux

package doctor

import (
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"

	pathbpf "pathpulse/internal/bpf"
)

// Run checks host readiness. socketPath is the running daemon's Unix socket;
// if a daemon answers there, the load/attach check is skipped.
func Run(socketPath string) Report {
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

	report.Checks = append(report.Checks, retransmitSelectionCheck(pathbpf.KernelRetransmitVariant))

	state, probeErr := probeDaemon(socketPath)
	var loaded []Check
	report.Checks = append(report.Checks, loadAttachCheck(state, probeErr, func() error {
		source, err := pathbpf.Open()
		if err != nil {
			return err
		}
		loaded = sourceChecks(source, pathbpf.KernelRetransmitVariant)
		return source.Close()
	}))
	report.Checks = append(report.Checks, loaded...)

	return report
}

// daemonState is what dialing the daemon socket revealed.
type daemonState int

const (
	daemonAbsent  daemonState = iota // no socket, or nothing listening on it
	daemonRunning                    // something accepted the connection
	daemonUnknown                    // the dial failed for another reason
)

// probeDaemon dials socketPath. Like the daemon's own stale-socket check, only
// ENOENT and ECONNREFUSED mean no daemon is there; any other failure leaves
// the question open.
func probeDaemon(socketPath string) (daemonState, error) {
	conn, err := net.DialTimeout("unix", socketPath, 2*time.Second)
	if err == nil {
		_ = conn.Close()
	}
	return classifyDial(err), err
}

func classifyDial(err error) daemonState {
	switch {
	case err == nil:
		return daemonRunning
	case errors.Is(err, syscall.ENOENT), errors.Is(err, syscall.ECONNREFUSED), os.IsNotExist(err):
		return daemonAbsent
	default:
		return daemonUnknown
	}
}

// loadAttachCheck runs tryLoad only when no daemon is running. Loading and
// closing the programs attaches and detaches the tcp_v4_connect hooks, which
// updates the kernel trampoline; a connect already in flight on a live daemon
// can then skip its exit hook and leave a stale metadata entry behind.
func loadAttachCheck(state daemonState, probeErr error, tryLoad func() error) Check {
	const detail = "fentry+fexit/tcp_v4_connect, tp_btf/inet_sock_set_state, tp_btf/tcp_retransmit_skb"
	switch state {
	case daemonRunning:
		return Check{
			Name:    "load/attach",
			Detail:  "skipped: pathpulse run is active; stop it to test loading",
			Skipped: true,
		}
	case daemonUnknown:
		return Check{
			Name:    "load/attach",
			Detail:  fmt.Sprintf("skipped: could not determine whether pathpulse run is active: %v", probeErr),
			Skipped: true,
		}
	}
	return checkFromError(
		"load/attach",
		detail,
		tryLoad(),
		"rerun with sudo; if it still fails, inspect kernel lockdown and BPF policy",
	)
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
