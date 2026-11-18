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
)

// Request is the single request shape both "live" and "top" send. Fields
// only meaningful for one type are omitempty so the wire line stays small.
type Request struct {
	Type      string `json:"type"`
	MaxEvents uint64 `json:"max_events,omitempty"`
	WindowNS  uint64 `json:"window_ns,omitempty"`
	Limit     int    `json:"limit,omitempty"`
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
