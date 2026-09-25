//go:build !linux

package batch

import "time"

// monotonicNowNS on non-Linux platforms returns wall-clock ns. There is no
// eBPF source here; aggregate.NewAggregator's default clock is also
// time.Now().UnixNano(), so window bounds are already wall-clock and the
// computed offset is ~0.
func monotonicNowNS() uint64 {
	return uint64(time.Now().UnixNano())
}
