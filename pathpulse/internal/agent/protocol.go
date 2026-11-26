// Package agent implements PathPulse's daemon: the bounded event pipeline
// (Engine) and the two read-only transports in front of it, per ADR 0005.
package agent

import "pathpulse/internal/aggregate"

// Request types for the Unix socket protocol (ADR 0005, "Unix socket
// protocol"). One newline-terminated JSON line per request.
const (
	RequestTypeLive = "live"
	RequestTypeTop  = "top"
	// RequestTypeCensus asks for a census of the kernel connections map. It
	// is served on the Unix socket only, so the request itself makes no
	// tracked connect.
	RequestTypeCensus = "census"
	// RequestTypeWindows asks for the retained completed aggregation windows.
	// Unix socket only, read-only.
	RequestTypeWindows = "windows"
)

// Request is the single request shape both "live" and "top" send. Fields
// only meaningful for one type are omitempty so the wire line stays small.
type Request struct {
	Type      string `json:"type"`
	MaxEvents uint64 `json:"max_events,omitempty"`
	WindowNS  uint64 `json:"window_ns,omitempty"`
	Limit     int    `json:"limit,omitempty"`
	// SinceNS (windows only) selects the windows that ended after it, on the
	// monotonic clock WindowsResponse documents.
	SinceNS uint64 `json:"since_ns,omitempty"`
}

// WindowSummary is the window-bounds half of a TopResponse. It deliberately
// omits aggregate.Window's Edges map: map[aggregate.EdgeKey]*aggregate.EdgeStats
// has a struct key, which encoding/json cannot marshal ("unsupported type"),
// and the ranked slice below already carries every edge a client needs.
type WindowSummary struct {
	StartNS uint64 `json:"start_ns"`
	EndNS   uint64 `json:"end_ns"`
}

// TopResponse is the one-shot JSON object sent for a "top" request, over
// both the Unix socket and /api/v1/top. aggregate.RankedEdge marshals
// cleanly on its own -- EdgeKey and EdgeStats are both plain scalar-field
// structs (EdgeStats' time.Duration fields marshal as their underlying
// int64 nanosecond count, no custom MarshalJSON involved) -- so it is used
// here unmodified rather than flattened into a wire-only duplicate type.
type TopResponse struct {
	Window WindowSummary          `json:"window"`
	Ranked []aggregate.RankedEdge `json:"ranked"`
}

// WindowsResponse is the one-shot JSON object sent for a "windows" request.
// It carries the completed aggregation windows the agent still holds (see
// windowHistory) whose end is after the request's since_ns, oldest first.
//
// Every timestamp is the kernel's CLOCK_MONOTONIC in nanoseconds, the clock
// the events' observed_at_ns use and the aggregator's windows are built from.
// It is not wall-clock time. A window's StartNS is the observation time of its
// first event and EndNS is StartNS plus the window length; a window cut short
// by shutdown keeps its nominal EndNS. Windows are not contiguous: one starts
// at the first event after the previous one ended.
type WindowsResponse struct {
	Windows []WindowRecord `json:"windows"`
	// Dropped is true when a window that ended after since_ns was evicted from
	// the history (the 24-window or 20,000-edge cap), so Windows may be
	// missing part of the span asked for.
	Dropped bool `json:"dropped"`
	// DroppedTotal is the number of windows evicted since the daemon started.
	DroppedTotal uint64 `json:"dropped_total"`
}

// WindowRecord is one completed window. EdgeCardinalityOverflow counts the
// events in this window that were not recorded because the window already held
// the maximum number of edges.
type WindowRecord struct {
	StartNS                 uint64       `json:"start_ns"`
	EndNS                   uint64       `json:"end_ns"`
	EdgeCardinalityOverflow uint64       `json:"edge_cardinality_overflow"`
	Edges                   []WindowEdge `json:"edges"`
}

// WindowEdge is one edge of one window: aggregate.EdgeKey and aggregate.EdgeStats
// flattened to wire names. Durations are nanoseconds.
type WindowEdge struct {
	CgroupID        uint64 `json:"cgroup_id"`
	TGID            uint32 `json:"tgid"`
	Command         string `json:"command"`
	DestinationAddr string `json:"destination_addr"`
	DestinationPort uint16 `json:"destination_port"`
	AddressFamily   uint8  `json:"address_family"`
	Attempts        uint64 `json:"attempts"`
	Established     uint64 `json:"established"`
	Failed          uint64 `json:"failed"`
	Retransmits     uint64 `json:"retransmits"`
	DurationMinNS   int64  `json:"duration_min_ns"`
	DurationMaxNS   int64  `json:"duration_max_ns"`
	DurationSumNS   int64  `json:"duration_sum_ns"`
	DurationCount   uint64 `json:"duration_count"`
}
