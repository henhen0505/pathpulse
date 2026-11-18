package aggregate

import (
	"reflect"
	"testing"
	"time"
)

func fakeClock(start uint64) (func() uint64, *uint64) {
	current := start
	return func() uint64 { return current }, &current
}

func testKey() EdgeKey {
	return EdgeKey{
		CgroupID:        1,
		TGID:            100,
		Command:         "curl",
		DestinationAddr: "10.20.30.40",
		DestinationPort: 443,
	}
}

func testEvent(kind, outcome string, observedAtNS, connectStartNS uint64) Event {
	return Event{
		Kind:            kind,
		Outcome:         outcome,
		TGID:            100,
		Command:         "curl",
		DestinationAddr: "10.20.30.40",
		DestinationPort: 443,
		CgroupID:        1,
		ObservedAtNS:    observedAtNS,
		ConnectStartNS:  connectStartNS,
		OldState:        TCPSynSent,
	}
}

func TestObserveConnectStarted(t *testing.T) {
	clock, _ := fakeClock(0)
	a := NewAggregator(5*time.Second, clock, nil)
	a.Observe(testEvent(KindConnectStarted, "", 1000, 0))

	stats := a.current.Edges[testKey()]
	if stats == nil {
		t.Fatal("expected edge stats to exist")
	}
	if stats.Attempts != 1 {
		t.Errorf("Attempts = %d, want 1", stats.Attempts)
	}
}

func TestObserveConnectOutcome(t *testing.T) {
	tests := []struct {
		name    string
		outcome string
	}{
		{"established", OutcomeEstablished},
		{"setup_error", OutcomeSetupError},
		{"close_error", OutcomeCloseError},
		{"unknown_canceled", OutcomeUnknownCanceled},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clock, _ := fakeClock(0)
			a := NewAggregator(5*time.Second, clock, nil)
			a.Observe(testEvent(KindConnectOutcome, tt.outcome, 1000, 0))

			stats := a.current.Edges[testKey()]
			if stats == nil {
				t.Fatal("expected edge stats to exist")
			}
			if tt.outcome == OutcomeEstablished {
				if stats.Established != 1 {
					t.Errorf("Established = %d, want 1", stats.Established)
				}
				if stats.Failed != 0 {
					t.Errorf("Failed = %d, want 0", stats.Failed)
				}
			} else {
				if stats.Failed != 1 {
					t.Errorf("Failed = %d, want 1", stats.Failed)
				}
				if stats.Established != 0 {
					t.Errorf("Established = %d, want 0", stats.Established)
				}
			}
		})
	}
}

func TestObserveDuration(t *testing.T) {
	clock, _ := fakeClock(0)
	a := NewAggregator(5*time.Second, clock, nil)

	a.Observe(testEvent(KindConnectOutcome, OutcomeEstablished, 1_000_000, 500_000))
	a.Observe(testEvent(KindConnectOutcome, OutcomeEstablished, 2_000_000, 500_000))

	stats := a.current.Edges[testKey()]
	if stats == nil {
		t.Fatal("expected edge stats to exist")
	}
	if stats.DurationCount != 2 {
		t.Fatalf("DurationCount = %d, want 2", stats.DurationCount)
	}
	wantMin := time.Duration(500_000)
	wantMax := time.Duration(1_500_000)
	wantSum := wantMin + wantMax
	if stats.DurationMin != wantMin {
		t.Errorf("DurationMin = %v, want %v", stats.DurationMin, wantMin)
	}
	if stats.DurationMax != wantMax {
		t.Errorf("DurationMax = %v, want %v", stats.DurationMax, wantMax)
	}
	if stats.DurationSum != wantSum {
		t.Errorf("DurationSum = %v, want %v", stats.DurationSum, wantSum)
	}
}

// An established outcome inferred from a later transition (the SYN_SENT one
// was skipped) is counted but carries no duration: its observation time is
// not the handshake time.
func TestObserveDurationSkippedWhenInferred(t *testing.T) {
	clock, _ := fakeClock(0)
	a := NewAggregator(5*time.Second, clock, nil)
	for _, old := range []uint8{0, 1, 4, 5, 8} {
		e := testEvent(KindConnectOutcome, OutcomeEstablished, 9_000_000, 500_000)
		e.OldState = old
		a.Observe(e)
	}
	stats := a.current.Edges[testKey()]
	if stats.Established != 5 {
		t.Errorf("Established = %d, want 5", stats.Established)
	}
	if stats.DurationCount != 0 || stats.DurationSum != 0 {
		t.Errorf("duration recorded for inferred outcomes: count %d sum %v", stats.DurationCount, stats.DurationSum)
	}
}

func TestObserveDurationSkippedWhenNoStart(t *testing.T) {
	clock, _ := fakeClock(0)
	a := NewAggregator(5*time.Second, clock, nil)
	a.Observe(testEvent(KindConnectOutcome, OutcomeEstablished, 1_000_000, 0))

	stats := a.current.Edges[testKey()]
	if stats == nil {
		t.Fatal("expected edge stats to exist")
	}
	if stats.DurationCount != 0 {
		t.Errorf("DurationCount = %d, want 0", stats.DurationCount)
	}
	if stats.Established != 1 {
		t.Errorf("Established = %d, want 1", stats.Established)
	}
}

func TestObserveRetransmit(t *testing.T) {
	clock, _ := fakeClock(0)
	a := NewAggregator(5*time.Second, clock, nil)
	a.Observe(testEvent(KindRetransmit, "", 1000, 0))

	stats := a.current.Edges[testKey()]
	if stats == nil {
		t.Fatal("expected edge stats to exist")
	}
	if stats.Retransmits != 1 {
		t.Errorf("Retransmits = %d, want 1", stats.Retransmits)
	}
}

func TestWindowRotation(t *testing.T) {
	windowNS := uint64(5 * time.Second)
	firstEventNS := uint64(1000)
	secondEventNS := firstEventNS + windowNS // exactly at the first window's EndNS
	clock, _ := fakeClock(0)
	var completed []Window
	a := NewAggregator(5*time.Second, clock, func(w Window) {
		completed = append(completed, w)
	})

	a.Observe(testEvent(KindConnectStarted, "", firstEventNS, 0))
	a.Observe(testEvent(KindConnectStarted, "", secondEventNS, 0))

	if len(completed) != 1 {
		t.Fatalf("expected 1 completed window, got %d", len(completed))
	}
	if completed[0].StartNS != firstEventNS {
		t.Errorf("first window StartNS = %d, want %d", completed[0].StartNS, firstEventNS)
	}
	if completed[0].Edges[testKey()].Attempts != 1 {
		t.Errorf("first window Attempts = %d, want 1", completed[0].Edges[testKey()].Attempts)
	}
	if a.current.StartNS != secondEventNS {
		t.Errorf("current window StartNS = %d, want %d", a.current.StartNS, secondEventNS)
	}
	if a.current.Edges[testKey()].Attempts != 1 {
		t.Errorf("second window Attempts = %d, want 1", a.current.Edges[testKey()].Attempts)
	}
}

func TestWindowRotationMultipleSkips(t *testing.T) {
	clock, _ := fakeClock(0)
	var completed []Window
	a := NewAggregator(5*time.Second, clock, func(w Window) {
		completed = append(completed, w)
	})

	a.Observe(testEvent(KindConnectStarted, "", 1000, 0))
	farFuture := uint64(100 * time.Second)
	a.Observe(testEvent(KindConnectStarted, "", farFuture, 0))

	if len(completed) != 1 {
		t.Fatalf("expected 1 completed window, got %d", len(completed))
	}
	if a.current.StartNS != farFuture {
		t.Errorf("current window StartNS = %d, want %d", a.current.StartNS, farFuture)
	}
	if a.current.EndNS != farFuture+uint64(5*time.Second) {
		t.Errorf("current window EndNS = %d, want %d", a.current.EndNS, farFuture+uint64(5*time.Second))
	}
}

func TestFlush(t *testing.T) {
	clock, _ := fakeClock(0)
	var completed []Window
	a := NewAggregator(5*time.Second, clock, func(w Window) {
		completed = append(completed, w)
	})

	a.Observe(testEvent(KindConnectStarted, "", 1000, 0))
	a.Flush()

	if len(completed) != 1 {
		t.Fatalf("expected 1 completed window, got %d", len(completed))
	}
	if a.current != nil {
		t.Error("expected current window to be nil after Flush")
	}
}

func TestFlushEmpty(t *testing.T) {
	clock, _ := fakeClock(0)
	called := false
	a := NewAggregator(5*time.Second, clock, func(w Window) {
		called = true
	})

	a.Flush()

	if called {
		t.Error("expected onComplete not to be called on empty aggregator flush")
	}
	if a.current != nil {
		t.Error("expected current window to remain nil")
	}
}

func TestRankOrdering(t *testing.T) {
	window := Window{
		Edges: map[EdgeKey]*EdgeStats{
			{DestinationAddr: "a"}: {Failed: 5, Retransmits: 0, Attempts: 10},
			{DestinationAddr: "b"}: {Failed: 1, Retransmits: 1, Attempts: 100},
			{DestinationAddr: "c"}: {Failed: 0, Retransmits: 0, Attempts: 1000},
		},
	}

	ranked := Rank(window, 0)
	if len(ranked) != 3 {
		t.Fatalf("expected 3 ranked edges, got %d", len(ranked))
	}
	if ranked[0].Key.DestinationAddr != "a" {
		t.Errorf("rank 0 = %s, want a", ranked[0].Key.DestinationAddr)
	}
	if ranked[1].Key.DestinationAddr != "b" {
		t.Errorf("rank 1 = %s, want b", ranked[1].Key.DestinationAddr)
	}
	if ranked[2].Key.DestinationAddr != "c" {
		t.Errorf("rank 2 = %s, want c", ranked[2].Key.DestinationAddr)
	}
}

func TestRankOrderingTiebreak(t *testing.T) {
	window := Window{
		Edges: map[EdgeKey]*EdgeStats{
			{DestinationAddr: "low-attempts"}:  {Failed: 2, Attempts: 5},
			{DestinationAddr: "high-attempts"}: {Failed: 2, Attempts: 50},
		},
	}

	ranked := Rank(window, 0)
	if ranked[0].Key.DestinationAddr != "high-attempts" {
		t.Errorf("rank 0 = %s, want high-attempts", ranked[0].Key.DestinationAddr)
	}
}

func TestRankLimit(t *testing.T) {
	window := Window{
		Edges: map[EdgeKey]*EdgeStats{
			{DestinationAddr: "a"}: {Failed: 3},
			{DestinationAddr: "b"}: {Failed: 2},
			{DestinationAddr: "c"}: {Failed: 1},
		},
	}

	ranked := Rank(window, 2)
	if len(ranked) != 2 {
		t.Fatalf("expected 2 ranked edges, got %d", len(ranked))
	}
	if ranked[0].Key.DestinationAddr != "a" || ranked[1].Key.DestinationAddr != "b" {
		t.Errorf("unexpected ranked order: %v", ranked)
	}
}

func TestRankEmpty(t *testing.T) {
	window := Window{Edges: map[EdgeKey]*EdgeStats{}}
	ranked := Rank(window, 5)
	if len(ranked) != 0 {
		t.Errorf("expected 0 ranked edges, got %d", len(ranked))
	}
}

func TestMultipleEdges(t *testing.T) {
	clock, _ := fakeClock(0)
	a := NewAggregator(5*time.Second, clock, nil)

	eventA := testEvent(KindConnectStarted, "", 1000, 0)
	eventB := testEvent(KindConnectStarted, "", 1000, 0)
	eventB.DestinationAddr = "50.60.70.80"

	a.Observe(eventA)
	a.Observe(eventA)
	a.Observe(eventB)

	if len(a.current.Edges) != 2 {
		t.Fatalf("expected 2 distinct edges, got %d", len(a.current.Edges))
	}

	keyA := testKey()
	keyB := testKey()
	keyB.DestinationAddr = "50.60.70.80"

	if a.current.Edges[keyA].Attempts != 2 {
		t.Errorf("edge A Attempts = %d, want 2", a.current.Edges[keyA].Attempts)
	}
	if a.current.Edges[keyB].Attempts != 1 {
		t.Errorf("edge B Attempts = %d, want 1", a.current.Edges[keyB].Attempts)
	}
}

func TestClockInjection(t *testing.T) {
	clock, set := fakeClock(0)
	var completed []Window
	a := NewAggregator(5*time.Second, clock, func(w Window) {
		completed = append(completed, w)
	})

	*set = 1000
	a.Observe(testEvent(KindConnectStarted, "", *set, 0))
	if a.current.StartNS != 1000 {
		t.Fatalf("StartNS = %d, want 1000", a.current.StartNS)
	}
	if a.current.EndNS != 1000+uint64(5*time.Second) {
		t.Fatalf("EndNS = %d, want %d", a.current.EndNS, 1000+uint64(5*time.Second))
	}

	*set = 1000 + uint64(5*time.Second) - 1
	a.Observe(testEvent(KindConnectStarted, "", *set, 0))
	if len(completed) != 0 {
		t.Fatalf("expected no rotation yet, got %d completed windows", len(completed))
	}

	*set = 1000 + uint64(5*time.Second)
	a.Observe(testEvent(KindConnectStarted, "", *set, 0))
	if len(completed) != 1 {
		t.Fatalf("expected 1 completed window, got %d", len(completed))
	}
}

func TestEdgeKeyIsComparable(t *testing.T) {
	key1 := testKey()
	key2 := testKey()
	if !reflect.DeepEqual(key1, key2) {
		t.Error("expected identical EdgeKey values to be equal")
	}
}

func TestEdgeCardinalityCap(t *testing.T) {
	clock, _ := fakeClock(0)
	const maxEdges = 10
	a := NewAggregatorWithLimit(5*time.Second, clock, nil, maxEdges)

	for i := 0; i < maxEdges+5; i++ {
		event := testEvent(KindConnectStarted, "", 1000, 0)
		event.DestinationPort = uint16(i)
		a.Observe(event)
	}

	if len(a.current.Edges) != maxEdges {
		t.Fatalf("len(Edges) = %d, want %d", len(a.current.Edges), maxEdges)
	}
	if got := a.EdgeCardinalityOverflow(); got != 5 {
		t.Fatalf("EdgeCardinalityOverflow() = %d, want 5", got)
	}

	admitted := testEvent(KindConnectStarted, "", 1000, 0)
	admitted.DestinationPort = 0
	a.Observe(admitted)

	key := testKey()
	key.DestinationPort = 0
	if got := a.current.Edges[key].Attempts; got != 2 {
		t.Errorf("Attempts for already-admitted edge = %d, want 2", got)
	}
	if len(a.current.Edges) != maxEdges {
		t.Fatalf("len(Edges) after re-observing admitted edge = %d, want %d", len(a.current.Edges), maxEdges)
	}
}

func TestCurrentIsDeepCopy(t *testing.T) {
	clock, _ := fakeClock(0)
	a := NewAggregator(5*time.Second, clock, nil)
	a.Observe(testEvent(KindConnectStarted, "", 1000, 0))

	snapshot := a.Current()
	key := testKey()
	if snapshot.Edges[key].Attempts != 1 {
		t.Fatalf("snapshot Attempts = %d, want 1", snapshot.Edges[key].Attempts)
	}

	a.Observe(testEvent(KindConnectStarted, "", 1000, 0))
	a.Observe(testEvent(KindConnectStarted, "", 1000, 0))

	if snapshot.Edges[key].Attempts != 1 {
		t.Errorf("snapshot Attempts changed after further Observe calls: got %d, want 1", snapshot.Edges[key].Attempts)
	}
	if a.current.Edges[key].Attempts != 3 {
		t.Errorf("live Attempts = %d, want 3", a.current.Edges[key].Attempts)
	}
}

func TestCurrentOnFreshAggregator(t *testing.T) {
	clock, _ := fakeClock(0)
	a := NewAggregator(5*time.Second, clock, nil)

	snapshot := a.Current()
	if snapshot.Edges == nil {
		t.Fatal("expected non-nil Edges map on fresh aggregator")
	}
	if len(snapshot.Edges) != 0 {
		t.Errorf("expected empty Edges map, got %d entries", len(snapshot.Edges))
	}
}

func TestAddressFamilyDistinguishesEdges(t *testing.T) {
	clock, _ := fakeClock(0)
	a := NewAggregator(5*time.Second, clock, nil)

	eventV4 := testEvent(KindConnectStarted, "", 1000, 0)
	eventV4.AddressFamily = AddressFamilyIPv4

	eventOther := testEvent(KindConnectStarted, "", 1000, 0)
	eventOther.AddressFamily = 0

	a.Observe(eventV4)
	a.Observe(eventOther)

	if len(a.current.Edges) != 2 {
		t.Fatalf("expected 2 distinct edges for different AddressFamily values, got %d", len(a.current.Edges))
	}

	keyV4 := testKey()
	keyV4.AddressFamily = AddressFamilyIPv4
	keyOther := testKey()
	keyOther.AddressFamily = 0

	if a.current.Edges[keyV4].Attempts != 1 {
		t.Errorf("ipv4 edge Attempts = %d, want 1", a.current.Edges[keyV4].Attempts)
	}
	if a.current.Edges[keyOther].Attempts != 1 {
		t.Errorf("other edge Attempts = %d, want 1", a.current.Edges[keyOther].Attempts)
	}
}
