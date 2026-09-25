//go:build linux

package batch

import (
	"syscall"
	"unsafe"
)

const clockMonotonic = 1 // CLOCK_MONOTONIC, the clock bpf_ktime_get_ns reads

// monotonicNowNS reads CLOCK_MONOTONIC via a raw syscall (stdlib only; called
// once per batch, so the lack of vDSO is irrelevant).
func monotonicNowNS() uint64 {
	var ts syscall.Timespec
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, clockMonotonic, uintptr(unsafe.Pointer(&ts)), 0)
	if errno != 0 {
		panic("batch: clock_gettime(CLOCK_MONOTONIC) failed: " + errno.Error())
	}
	return uint64(ts.Sec)*1_000_000_000 + uint64(ts.Nsec)
}
