//go:build linux

package agent

import (
	"fmt"
	"runtime"
	"testing"
	"time"

	"pathpulse/internal/aggregate"
)

// edgeWindow is a completed window with n distinct edges, shaped like real
// traffic: a few dozen processes with short commands, many destinations,
// stats with durations filled in.
func edgeWindow(seq, n int) aggregate.Window {
	start := uint64(seq) * 5_000_000_000
	w := aggregate.Window{StartNS: start, EndNS: start + 5_000_000_000, Edges: make(map[aggregate.EdgeKey]*aggregate.EdgeStats, n)}
	commands := []string{"curl", "python3", "postgres", "node", "envoy", "redis-server", "nginx", "java"}
	for i := 0; i < n; i++ {
		key := aggregate.EdgeKey{
			CgroupID:        uint64(1000 + i%40),
			TGID:            uint32(2000 + i%300),
			Command:         commands[i%len(commands)],
			DestinationAddr: fmt.Sprintf("10.%d.%d.%d", i/65025%256, i/255%255, i%255+1),
			DestinationPort: uint16(80 + i%4*363),
			AddressFamily:   4,
		}
		w.Edges[key] = &aggregate.EdgeStats{
			Attempts: 12, Established: 11, Failed: 1, Retransmits: 2,
			DurationMin: 90 * time.Microsecond, DurationMax: 4 * time.Millisecond,
			DurationSum: 11 * time.Millisecond, DurationCount: 11,
		}
	}
	return w
}

// BenchmarkWindowHistoryHeap fills the history to both caps (24 windows,
// 20,000 edges in total) and reports the heap it holds. The windows are built
// inside the measured region because the history keeps them as handed over by
// the aggregator, so their maps are the history's memory.
func BenchmarkWindowHistoryHeap(b *testing.B) {
	perWindow := HistoryMaxEdges / HistoryMaxWindows
	var heapBytes, edges float64
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		b.StartTimer()

		h := newWindowHistory(HistoryMaxWindows, HistoryMaxEdges)
		for w := 0; w < HistoryMaxWindows; w++ {
			h.add(edgeWindow(w, perWindow), 0)
		}

		b.StopTimer()
		runtime.GC()
		runtime.ReadMemStats(&after)
		if got := h.edgeCount(); got != uint64(perWindow*HistoryMaxWindows) || len(h.windows) != HistoryMaxWindows {
			b.Fatalf("history holds %d edges in %d windows, want it full", got, len(h.windows))
		}
		heapBytes = float64(after.HeapAlloc) - float64(before.HeapAlloc)
		edges = float64(h.edgeCount())
		runtime.KeepAlive(h)
	}
	b.ReportMetric(heapBytes, "heap-bytes")
	b.ReportMetric(heapBytes/edges, "heap-bytes/edge")
}
