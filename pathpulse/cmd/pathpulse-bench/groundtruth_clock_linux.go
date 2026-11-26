//go:build linux

package main

import "golang.org/x/sys/unix"

// monoNowNS reads CLOCK_MONOTONIC directly, the clock the agent's
// bpf_ktime_get_ns uses. Go's own monotonic reading is offset from process
// start and cannot be compared with the kernel's. It returns 0 if the clock
// cannot be read, which a dial record treats as unusable.
func monoNowNS() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return uint64(ts.Nano())
}
