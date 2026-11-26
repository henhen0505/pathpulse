package agent

import (
	"cmp"
	"slices"
	"strings"
	"sync"

	"pathpulse/internal/aggregate"
)

// Window history bounds. The history is always on and has no flag: it is part
// of the shipped agent's memory and CPU. 24 windows is two minutes at the
// default 5 s window.
const (
	HistoryMaxWindows = 24
	// HistoryMaxEdges is the total across the retained windows. One window holds
	// at most aggregate.DefaultMaxEdges (10,000), so two full windows fit.
	HistoryMaxEdges = 20000
)

// windowHistory keeps the last completed aggregation windows, newest last,
// within HistoryMaxWindows windows and HistoryMaxEdges edges in total. When a
// new window would break either bound the oldest windows go first and are
// counted.
//
// A completed window is stored as the aggregator handed it over, without a
// copy: the aggregator replaces (rotation) or discards (Flush) its current
// window right after the completion callback, so nothing writes to a completed
// window's Edges map or *EdgeStats again, and any number of readers may read it.
// The mutex guards only the ring bookkeeping; readers take a copy of the
// slice of windows and convert to the wire form outside the lock.
type windowHistory struct {
	mu         sync.Mutex
	maxWindows int
	maxEdges   int

	windows []histWindow // oldest first
	edges   int
	dropped uint64
	// droppedThroughEnd is the largest EndNS among dropped windows. Windows are
	// completed in time order, so every dropped window ended at or before it.
	droppedThroughEnd uint64
	// lastOverflow is the aggregator's cumulative edge-cardinality overflow
	// count at the previous completion, so each window gets its own share.
	lastOverflow uint64
}

type histWindow struct {
	win      aggregate.Window
	overflow uint64
}

func newWindowHistory(maxWindows, maxEdges int) *windowHistory {
	return &windowHistory{maxWindows: maxWindows, maxEdges: maxEdges}
}

// add appends a completed window. overflowTotal is the aggregator's cumulative
// overflow count at completion. It runs inside pipelineG's completion callback
// and only does bookkeeping.
func (h *windowHistory) add(w aggregate.Window, overflowTotal uint64) {
	n := len(w.Edges)
	h.mu.Lock()
	defer h.mu.Unlock()

	own := overflowTotal - h.lastOverflow
	if overflowTotal < h.lastOverflow {
		own = 0
	}
	h.lastOverflow = overflowTotal

	if n > h.maxEdges {
		// It can never fit, so it is dropped itself; the older windows stay.
		h.noteDropped(w.EndNS)
		return
	}
	drop := 0
	edges := h.edges
	for drop < len(h.windows) && (len(h.windows)-drop >= h.maxWindows || edges+n > h.maxEdges) {
		edges -= len(h.windows[drop].win.Edges)
		h.noteDropped(h.windows[drop].win.EndNS)
		drop++
	}
	if drop > 0 {
		// Shift down in place and clear the tail so the dropped windows' maps
		// can be collected.
		kept := copy(h.windows, h.windows[drop:])
		clear(h.windows[kept:])
		h.windows = h.windows[:kept]
	}
	h.windows = append(h.windows, histWindow{win: w, overflow: own})
	h.edges = edges + n
}

func (h *windowHistory) noteDropped(endNS uint64) {
	h.dropped++
	h.droppedThroughEnd = max(h.droppedThroughEnd, endNS)
}

// edgeCount is the edges held across the retained windows (the
// go_window_history_edges gauge).
func (h *windowHistory) edgeCount() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return uint64(h.edges)
}

// droppedCount is the windows evicted so far (go_window_history_dropped).
func (h *windowHistory) droppedCount() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dropped
}

// since returns the retained windows that ended after sinceNS, oldest first.
// Dropped is set when an evicted window also ended after sinceNS.
func (h *windowHistory) since(sinceNS uint64) WindowsResponse {
	h.mu.Lock()
	var sel []histWindow
	for _, hw := range h.windows {
		if hw.win.EndNS > sinceNS {
			sel = append(sel, hw)
		}
	}
	resp := WindowsResponse{
		Dropped:      h.droppedThroughEnd > sinceNS,
		DroppedTotal: h.dropped,
	}
	h.mu.Unlock()

	resp.Windows = make([]WindowRecord, 0, len(sel))
	for _, hw := range sel {
		resp.Windows = append(resp.Windows, windowRecord(hw))
	}
	return resp
}

// windowRecord converts one completed window, edges ordered by command,
// destination, then tgid so the output is stable.
func windowRecord(hw histWindow) WindowRecord {
	edges := make([]WindowEdge, 0, len(hw.win.Edges))
	for k, s := range hw.win.Edges {
		edges = append(edges, WindowEdge{
			CgroupID: k.CgroupID, TGID: k.TGID, Command: k.Command,
			DestinationAddr: k.DestinationAddr, DestinationPort: k.DestinationPort, AddressFamily: k.AddressFamily,
			Attempts: s.Attempts, Established: s.Established, Failed: s.Failed, Retransmits: s.Retransmits,
			DurationMinNS: int64(s.DurationMin), DurationMaxNS: int64(s.DurationMax),
			DurationSumNS: int64(s.DurationSum), DurationCount: s.DurationCount,
		})
	}
	slices.SortFunc(edges, func(a, b WindowEdge) int {
		return cmp.Or(
			strings.Compare(a.Command, b.Command),
			strings.Compare(a.DestinationAddr, b.DestinationAddr),
			cmp.Compare(a.DestinationPort, b.DestinationPort),
			cmp.Compare(a.TGID, b.TGID),
			cmp.Compare(a.CgroupID, b.CgroupID),
			cmp.Compare(a.AddressFamily, b.AddressFamily),
		)
	})
	return WindowRecord{
		StartNS: hw.win.StartNS, EndNS: hw.win.EndNS,
		EdgeCardinalityOverflow: hw.overflow, Edges: edges,
	}
}
