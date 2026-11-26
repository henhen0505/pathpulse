//go:build !linux

package main

// monoNowNS is linux-only: the agent's clock is the kernel's CLOCK_MONOTONIC.
// Returning 0 makes every dial record unusable, so ground truth reports its
// records as missing instead of comparing unrelated clocks.
func monoNowNS() uint64 { return 0 }
