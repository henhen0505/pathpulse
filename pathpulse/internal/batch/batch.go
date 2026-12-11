// Package batch defines the v1 wire types shared by the agent and the
// collector (ADR 0006) plus the conversion from an aggregate.Window.
package batch

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"pathpulse/internal/aggregate"
)

// SchemaVersion is the current batch wire schema version.
const SchemaVersion = 1

// Limits on one batch, so that a leaked token cannot make the collector
// store rows the dashboard then has to load. The agent stays well inside
// them: a command is the kernel's 16-byte comm (at most 48 bytes even if
// every byte were replaced as invalid UTF-8), a window holds at most
// aggregate.DefaultMaxEdges edges, and the agent reports under 100 counters
// with names under 50 bytes.
const (
	maxCommandBytes    = 64
	maxEdges           = aggregate.DefaultMaxEdges
	maxCounters        = 256
	maxCounterKeyBytes = 64
	maxWindow          = time.Hour
	// maxAhead is how far window_end may lie past the receive time, for
	// clock skew between the agent host and the collector.
	maxAhead = 10 * time.Minute
)

// AgentCounters carries the agent's cumulative counters (all go_* and bpf_*
// names from /metrics) since daemon start (per run_id), not deltas. It is a
// map because ADR 0006 says the set may grow and the JSON shown is only
// illustrative.
type AgentCounters map[string]uint64

// BatchEdge is one aggregated edge within a window.
type BatchEdge struct {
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

// Batch is one completed aggregation window on the wire.
type Batch struct {
	SchemaVersion    int           `json:"schema_version"`
	AgentID          string        `json:"agent_id"`
	RunID            string        `json:"run_id"`
	Sequence         int64         `json:"sequence"`
	WindowStartUTCNS int64         `json:"window_start_utc_ns"`
	WindowEndUTCNS   int64         `json:"window_end_utc_ns"`
	Edges            []BatchEdge   `json:"edges"`
	AgentCounters    AgentCounters `json:"agent_counters"`
}

// Clock supplies the two clock samples used to derive the monotonic-to-wall
// offset. Both fields must be set.
type Clock struct {
	MonotonicNowNS func() uint64 // CLOCK_MONOTONIC, same clock as the window bounds
	WallNowNS      func() int64  // Unix wall-clock ns
}

// SystemClock is the production Clock.
var SystemClock = Clock{
	MonotonicNowNS: monotonicNowNS,
	WallNowNS:      func() int64 { return time.Now().UnixNano() },
}

// WindowToBatch converts a completed window into a Batch. The monotonic and
// wall clocks are sampled together once; offset = wall - mono is applied to
// both window bounds (ADR 0006, timestamp conversion).
//
// Ownership: w.Edges is safe to read here because pipelineG replaces
// a.current after rotate/Flush, so the callback's Window owns the map
// exclusively (ADR 0006 constraint 15). Every edge is copied by value into
// the returned Batch, so nothing aliases the Aggregator's map; counters are
// copied too.
func WindowToBatch(w aggregate.Window, agentID, runID string, sequence int64, counters map[string]uint64, clk Clock) (Batch, error) {
	if clk.MonotonicNowNS == nil || clk.WallNowNS == nil {
		return Batch{}, errors.New("batch: clock sources must be set")
	}
	mono := clk.MonotonicNowNS()
	wall := clk.WallNowNS()
	const maxInt64 = uint64(1<<63 - 1)
	if mono > maxInt64 || w.StartNS > maxInt64 || w.EndNS > maxInt64 {
		return Batch{}, errors.New("batch: monotonic timestamp exceeds int64 range")
	}
	offset := wall - int64(mono)
	start := int64(w.StartNS) + offset
	end := int64(w.EndNS) + offset

	edges := make([]BatchEdge, 0, len(w.Edges))
	for k, s := range w.Edges {
		if s == nil {
			continue
		}
		edges = append(edges, BatchEdge{
			CgroupID:        k.CgroupID,
			TGID:            k.TGID,
			Command:         k.Command,
			DestinationAddr: k.DestinationAddr,
			DestinationPort: k.DestinationPort,
			AddressFamily:   k.AddressFamily,
			Attempts:        s.Attempts,
			Established:     s.Established,
			Failed:          s.Failed,
			Retransmits:     s.Retransmits,
			DurationMinNS:   int64(s.DurationMin),
			DurationMaxNS:   int64(s.DurationMax),
			DurationSumNS:   int64(s.DurationSum),
			DurationCount:   s.DurationCount,
		})
	}
	sortEdges(edges)

	cp := make(AgentCounters, len(counters))
	for name, v := range counters {
		cp[name] = v
	}

	return Batch{
		SchemaVersion:    SchemaVersion,
		AgentID:          agentID,
		RunID:            runID,
		Sequence:         sequence,
		WindowStartUTCNS: start,
		WindowEndUTCNS:   end,
		Edges:            edges,
		AgentCounters:    cp,
	}, nil
}

// sortEdges orders by command, destination_addr, destination_port, tgid,
// cgroup_id, address_family so serialization is stable.
func sortEdges(e []BatchEdge) {
	sort.Slice(e, func(i, j int) bool {
		a, b := e[i], e[j]
		if a.Command != b.Command {
			return a.Command < b.Command
		}
		if a.DestinationAddr != b.DestinationAddr {
			return a.DestinationAddr < b.DestinationAddr
		}
		if a.DestinationPort != b.DestinationPort {
			return a.DestinationPort < b.DestinationPort
		}
		if a.TGID != b.TGID {
			return a.TGID < b.TGID
		}
		if a.CgroupID != b.CgroupID {
			return a.CgroupID < b.CgroupID
		}
		return a.AddressFamily < b.AddressFamily
	})
}

// UnmarshalJSON decodes b as encoding/json would, except that it stops
// decoding edges once it has maxEdges+1 of them, which Validate then
// rejects. Without the stop, a 4 MB body of empty edges ("{}," each) decodes
// into 1.4 million edges and several hundred MB of heap before Validate can
// count them.
func (b *Batch) UnmarshalJSON(data []byte) error {
	type fields Batch // Batch's fields without this method
	aux := struct {
		*fields
		Edges json.RawMessage `json:"edges"`
	}{fields: (*fields)(b)}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	if aux.Edges == nil {
		return nil // no "edges" key: leave b.Edges as it was, as encoding/json does
	}
	edges, err := decodeEdges(aux.Edges)
	if err != nil {
		return err
	}
	b.Edges = edges
	return nil
}

// decodeEdges decodes the JSON value of "edges", keeping at most maxEdges+1
// elements. raw is one complete JSON value whose syntax json.Unmarshal has
// already checked, so stopping early skips only well-formed elements.
func decodeEdges(raw json.RawMessage) ([]BatchEdge, error) {
	if v := bytes.TrimLeft(raw, " \t\r\n"); len(v) == 0 || v[0] != '[' {
		// null, or a non-array that encoding/json reports as a type error.
		var edges []BatchEdge
		if err := json.Unmarshal(raw, &edges); err != nil {
			return nil, edgesFieldError(err, "edges")
		}
		return edges, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.Token(); err != nil { // the opening '['
		return nil, err
	}
	edges := []BatchEdge{}
	for len(edges) <= maxEdges && dec.More() {
		var e BatchEdge
		if err := dec.Decode(&e); err != nil {
			return nil, edgesFieldError(err, fmt.Sprintf("edges.%d", len(edges)))
		}
		edges = append(edges, e)
	}
	return edges, nil
}

// edgesFieldError puts prefix back in front of a type error's field path,
// which decoding the edges on their own drops, so the path matches what
// encoding/json reports for the whole batch.
func edgesFieldError(err error, prefix string) error {
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		if typeErr.Field == "" {
			typeErr.Field = prefix
		} else {
			typeErr.Field = prefix + "." + typeErr.Field
		}
	}
	return err
}

// Validate checks what ADR 0006 states (a known schema_version,
// UUID-formatted agent_id and run_id, sequence >= 1, window end not before
// window start) and the limits above, taking the current time as the
// receive time. Its messages are fixed text and limits, safe to return to
// the client.
func (b *Batch) Validate() error { return b.validateAt(time.Now()) }

func (b *Batch) validateAt(now time.Time) error {
	if b.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported schema_version %d (want %d)", b.SchemaVersion, SchemaVersion)
	}
	if !IsUUID(b.AgentID) {
		return errors.New("agent_id is not a UUID")
	}
	if !IsUUID(b.RunID) {
		return errors.New("run_id is not a UUID")
	}
	if b.Sequence < 1 {
		return fmt.Errorf("sequence %d < 1", b.Sequence)
	}
	if b.WindowEndUTCNS < b.WindowStartUTCNS {
		return errors.New("window_end_utc_ns before window_start_utc_ns")
	}
	// end >= start, so the unsigned difference is exact even where the
	// signed one would overflow.
	if uint64(b.WindowEndUTCNS)-uint64(b.WindowStartUTCNS) > uint64(maxWindow) {
		return errors.New("window longer than 1 hour")
	}
	if b.WindowEndUTCNS > now.Add(maxAhead).UnixNano() {
		return errors.New("window_end_utc_ns more than 10 minutes ahead of the collector's clock")
	}
	if len(b.Edges) > maxEdges {
		return fmt.Errorf("more than %d edges", maxEdges)
	}
	for i := range b.Edges {
		if len(b.Edges[i].Command) > maxCommandBytes {
			return fmt.Errorf("command longer than %d bytes", maxCommandBytes)
		}
	}
	if len(b.AgentCounters) > maxCounters {
		return fmt.Errorf("more than %d agent_counters", maxCounters)
	}
	for name := range b.AgentCounters {
		if len(name) > maxCounterKeyBytes {
			return fmt.Errorf("agent_counters name longer than %d bytes", maxCounterKeyBytes)
		}
	}
	return nil
}

// IsUUID reports whether s is a canonical 8-4-4-4-12 hex UUID (any case).
func IsUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
	}
	return true
}

// NewRunID returns a fresh random v4 UUID. Call once per daemon start; never
// derive it from /proc boot_id (ADR 0006 constraint 11).
func NewRunID() (string, error) {
	var u [16]byte
	if _, err := rand.Read(u[:]); err != nil {
		return "", fmt.Errorf("batch: generating run_id: %w", err)
	}
	u[6] = u[6]&0x0f | 0x40 // version 4
	u[8] = u[8]&0x3f | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16]), nil
}
