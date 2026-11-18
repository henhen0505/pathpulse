package aggregate

import (
	"sort"
	"time"
)

// Event is the aggregation engine's local view of a captured connection
// event. It deliberately mirrors bpf.Event's relevant fields rather than
// importing that package, since this package must stay Linux-independent.
type Event struct {
	Kind            string
	Outcome         string
	TGID            uint32
	Command         string
	DestinationAddr string
	DestinationPort uint16
	AddressFamily   uint8
	CgroupID        uint64
	ObservedAtNS    uint64
	ConnectStartNS  uint64
	RetransmitCount uint32
	// OldState is the TCP state the socket left when the outcome was
	// observed. An established outcome with OldState TCPSynSent was seen at
	// the handshake itself, so ObservedAtNS - ConnectStartNS is the
	// establishment time. Any other OldState means the SYN_SENT transition was
	// not observed and the outcome was inferred later; no duration is
	// recorded for it.
	OldState uint8
}

// TCPSynSent is the kernel's TCP_SYN_SENT state value.
const TCPSynSent uint8 = 2

// AddressFamilyIPv4 matches internal/bpf.AddressFamilyIPv4's value (AF_INET)
// without importing that package, which this package deliberately avoids.
const AddressFamilyIPv4 uint8 = 2

// DefaultMaxEdges is the per-window cardinality bound used by NewAggregator.
// See ADR 0005, "Scope boundary: TTL/LRU applies to user space, not the
// kernel map".
const DefaultMaxEdges = 10000

const (
	KindConnectStarted = "connect_started"
	KindConnectOutcome = "connect_outcome"
	KindRetransmit     = "retransmit"

	OutcomeEstablished     = "established"
	OutcomeSetupError      = "setup_error"
	OutcomeCloseError      = "close_error"
	OutcomeUnknownCanceled = "unknown_canceled"
)

type EdgeKey struct {
	CgroupID        uint64
	TGID            uint32
	Command         string
	DestinationAddr string
	DestinationPort uint16
	AddressFamily   uint8
}

type EdgeStats struct {
	Attempts      uint64
	Established   uint64
	Failed        uint64
	Retransmits   uint64
	DurationMin   time.Duration
	DurationMax   time.Duration
	DurationSum   time.Duration
	DurationCount uint64
}

type Window struct {
	StartNS uint64
	EndNS   uint64
	Edges   map[EdgeKey]*EdgeStats
}

type Aggregator struct {
	windowDurationNS        uint64
	current                 *Window
	clock                   func() uint64
	onComplete              func(Window)
	maxEdges                int
	edgeCardinalityOverflow uint64
}

func NewAggregator(windowDuration time.Duration, clock func() uint64, onComplete func(Window)) *Aggregator {
	return NewAggregatorWithLimit(windowDuration, clock, onComplete, DefaultMaxEdges)
}

func NewAggregatorWithLimit(windowDuration time.Duration, clock func() uint64, onComplete func(Window), maxEdges int) *Aggregator {
	if clock == nil {
		clock = func() uint64 {
			return uint64(time.Now().UnixNano())
		}
	}
	return &Aggregator{
		windowDurationNS: uint64(windowDuration.Nanoseconds()),
		clock:            clock,
		onComplete:       onComplete,
		maxEdges:         maxEdges,
	}
}

func (a *Aggregator) keyFor(e Event) EdgeKey {
	return EdgeKey{
		CgroupID:        e.CgroupID,
		TGID:            e.TGID,
		Command:         e.Command,
		DestinationAddr: e.DestinationAddr,
		DestinationPort: e.DestinationPort,
		AddressFamily:   e.AddressFamily,
	}
}

// A key already in the window always updates, even past the cap -- only
// new keys are rejected, per ADR 0005.
func (a *Aggregator) edgeFor(key EdgeKey) *EdgeStats {
	stats, ok := a.current.Edges[key]
	if ok {
		return stats
	}
	if len(a.current.Edges) >= a.maxEdges {
		a.edgeCardinalityOverflow++
		return nil
	}
	stats = &EdgeStats{}
	a.current.Edges[key] = stats
	return stats
}

func (a *Aggregator) EdgeCardinalityOverflow() uint64 {
	return a.edgeCardinalityOverflow
}

func (a *Aggregator) rotate(observedAtNS uint64) {
	if a.current == nil {
		a.current = &Window{
			StartNS: observedAtNS,
			EndNS:   observedAtNS + a.windowDurationNS,
			Edges:   make(map[EdgeKey]*EdgeStats),
		}
		return
	}
	if observedAtNS < a.current.EndNS {
		return
	}
	if a.onComplete != nil {
		a.onComplete(*a.current)
	}
	a.current = &Window{
		StartNS: observedAtNS,
		EndNS:   observedAtNS + a.windowDurationNS,
		Edges:   make(map[EdgeKey]*EdgeStats),
	}
}

func (a *Aggregator) Observe(event Event) {
	a.rotate(event.ObservedAtNS)

	key := a.keyFor(event)
	stats := a.edgeFor(key)
	if stats == nil {
		return
	}

	switch event.Kind {
	case KindConnectStarted:
		stats.Attempts++
	case KindConnectOutcome:
		switch event.Outcome {
		case OutcomeEstablished:
			stats.Established++
			if event.OldState == TCPSynSent && event.ConnectStartNS > 0 &&
				event.ObservedAtNS >= event.ConnectStartNS {
				duration := time.Duration(event.ObservedAtNS - event.ConnectStartNS)
				if stats.DurationCount == 0 || duration < stats.DurationMin {
					stats.DurationMin = duration
				}
				if duration > stats.DurationMax {
					stats.DurationMax = duration
				}
				stats.DurationSum += duration
				stats.DurationCount++
			}
		case OutcomeSetupError, OutcomeCloseError, OutcomeUnknownCanceled:
			stats.Failed++
		}
	case KindRetransmit:
		stats.Retransmits++
	}
}

// Current returns a deep copy of the in-progress window: a new Edges map
// holding new *EdgeStats values copied by dereference, not the live
// pointers a.current.Edges holds. Per ADR 0005, pipelineG is the sole
// owner/caller of Aggregator, but a Current() snapshot is handed off across
// a channel to a requester goroutine that reads it after pipelineG has
// resumed calling Observe(). Returning live *EdgeStats pointers would let
// that requester read fields pipelineG is concurrently mutating -- a real
// data race the moment the snapshot crosses the goroutine boundary, even
// though there's no race within Aggregator's own single-owner usage.
func (a *Aggregator) Current() Window {
	if a.current == nil {
		return Window{Edges: make(map[EdgeKey]*EdgeStats)}
	}
	edges := make(map[EdgeKey]*EdgeStats, len(a.current.Edges))
	for key, stats := range a.current.Edges {
		cp := *stats
		edges[key] = &cp
	}
	return Window{
		StartNS: a.current.StartNS,
		EndNS:   a.current.EndNS,
		Edges:   edges,
	}
}

func (a *Aggregator) Flush() {
	if a.current == nil || len(a.current.Edges) == 0 {
		a.current = nil
		return
	}
	if a.onComplete != nil {
		a.onComplete(*a.current)
	}
	a.current = nil
}

type RankedEdge struct {
	Key   EdgeKey
	Stats EdgeStats
	Score float64
}

func Rank(window Window, limit int) []RankedEdge {
	ranked := make([]RankedEdge, 0, len(window.Edges))
	for key, stats := range window.Edges {
		ranked = append(ranked, RankedEdge{
			Key:   key,
			Stats: *stats,
			Score: float64(stats.Failed) + float64(stats.Retransmits),
		})
	}

	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].Score != ranked[j].Score {
			return ranked[i].Score > ranked[j].Score
		}
		return ranked[i].Stats.Attempts > ranked[j].Stats.Attempts
	})

	if limit > 0 && len(ranked) > limit {
		ranked = ranked[:limit]
	}
	return ranked
}
