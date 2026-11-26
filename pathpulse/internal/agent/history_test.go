package agent

import (
	"encoding/json"
	"sync"
	"testing"

	"pathpulse/internal/aggregate"
)

// histWin builds a completed window of n distinct edges that ends at end.
func histWin(start, end uint64, n int) aggregate.Window {
	edges := make(map[aggregate.EdgeKey]*aggregate.EdgeStats, n)
	for i := 0; i < n; i++ {
		edges[aggregate.EdgeKey{TGID: uint32(i + 1), Command: "c", DestinationAddr: "127.0.0.1", DestinationPort: 80, AddressFamily: 2}] =
			&aggregate.EdgeStats{Attempts: 2, Established: 1, Failed: 1}
	}
	return aggregate.Window{StartNS: start, EndNS: end, Edges: edges}
}

func TestHistoryWindowCountCap(t *testing.T) {
	h := newWindowHistory(HistoryMaxWindows, HistoryMaxEdges)
	for i := uint64(0); i < 30; i++ {
		h.add(histWin(i*10+1, i*10+10, 1), 0)
	}
	got := h.since(0)
	if len(got.Windows) != 24 {
		t.Fatalf("retained %d windows, want 24", len(got.Windows))
	}
	if got.Windows[0].StartNS != 6*10+1 || got.Windows[23].StartNS != 29*10+1 {
		t.Fatalf("not the newest 24 in order: first %d last %d", got.Windows[0].StartNS, got.Windows[23].StartNS)
	}
	if h.droppedCount() != 6 || got.DroppedTotal != 6 || !got.Dropped {
		t.Fatalf("dropped %d total %d flag %v, want 6 6 true", h.droppedCount(), got.DroppedTotal, got.Dropped)
	}
	if h.edgeCount() != 24 {
		t.Fatalf("edge gauge %d, want 24", h.edgeCount())
	}
}

func TestHistoryEdgeCapEvictsOldestFirst(t *testing.T) {
	h := newWindowHistory(HistoryMaxWindows, HistoryMaxEdges)
	h.add(histWin(1, 10, 10000), 0)
	h.add(histWin(11, 20, 10000), 0)
	if h.droppedCount() != 0 || h.edgeCount() != 20000 {
		t.Fatalf("at the cap: dropped %d edges %d", h.droppedCount(), h.edgeCount())
	}
	h.add(histWin(21, 30, 5000), 0)
	got := h.since(0)
	if len(got.Windows) != 2 || got.Windows[0].StartNS != 11 || got.Windows[1].StartNS != 21 {
		t.Fatalf("want windows starting 11 and 21, got %+v", starts(got))
	}
	if h.droppedCount() != 1 || h.edgeCount() != 15000 {
		t.Fatalf("dropped %d edges %d, want 1 and 15000", h.droppedCount(), h.edgeCount())
	}
	// A big window evicts as many old ones as it needs.
	h.add(histWin(31, 40, 10000), 0)
	if h.edgeCount() != 15000 || h.droppedCount() != 2 {
		t.Fatalf("edges %d dropped %d, want 15000 and 2", h.edgeCount(), h.droppedCount())
	}
}

func TestHistoryOversizeWindowIsDropped(t *testing.T) {
	h := newWindowHistory(HistoryMaxWindows, HistoryMaxEdges)
	h.add(histWin(1, 10, 5), 0)
	h.add(histWin(11, 20, HistoryMaxEdges+1), 0)
	got := h.since(0)
	if len(got.Windows) != 1 || got.Windows[0].StartNS != 1 {
		t.Fatalf("the oversize window must not be kept and must not evict older ones, got %v", starts(got))
	}
	if h.droppedCount() != 1 || !got.Dropped || h.edgeCount() != 5 {
		t.Fatalf("dropped %d flag %v edges %d, want 1 true 5", h.droppedCount(), got.Dropped, h.edgeCount())
	}
	// The dropped one covers its own span.
	if r := h.since(19); !r.Dropped {
		t.Fatal("span before the oversize window's end must report dropped")
	}
	if r := h.since(20); r.Dropped {
		t.Fatal("since_ns at the dropped window's end excludes it")
	}
}

func TestHistorySinceFilterAndDroppedInSpan(t *testing.T) {
	h := newWindowHistory(3, HistoryMaxEdges)
	for i := uint64(0); i < 5; i++ {
		h.add(histWin(i*100+1, i*100+100, 1), 0)
	}
	// Windows 0 and 1 were dropped (ends 100 and 200); 2, 3, 4 remain.
	cases := []struct {
		since     uint64
		wantStart []uint64
		dropped   bool
	}{
		{0, []uint64{201, 301, 401}, true},
		{199, []uint64{201, 301, 401}, true},
		{200, []uint64{201, 301, 401}, false}, // end > since is strict: the dropped window ended at 200
		{300, []uint64{301, 401}, false},
		{499, []uint64{401}, false},
		{500, nil, false},
	}
	for _, c := range cases {
		got := h.since(c.since)
		var s []uint64
		for _, w := range got.Windows {
			s = append(s, w.StartNS)
		}
		if len(s) != len(c.wantStart) {
			t.Fatalf("since %d: windows %v, want %v", c.since, s, c.wantStart)
		}
		for i := range s {
			if s[i] != c.wantStart[i] {
				t.Fatalf("since %d: windows %v, want %v", c.since, s, c.wantStart)
			}
		}
		if got.Dropped != c.dropped {
			t.Fatalf("since %d: dropped %v, want %v", c.since, got.Dropped, c.dropped)
		}
	}
}

func TestHistoryEmptyResponseMarshalsArrays(t *testing.T) {
	h := newWindowHistory(HistoryMaxWindows, HistoryMaxEdges)
	b, err := json.Marshal(h.since(0))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"windows":[],"dropped":false,"dropped_total":0}` {
		t.Fatalf("empty response: %s", b)
	}
}

func TestHistoryResponseShape(t *testing.T) {
	h := newWindowHistory(HistoryMaxWindows, HistoryMaxEdges)
	w := aggregate.Window{StartNS: 1000, EndNS: 6000, Edges: map[aggregate.EdgeKey]*aggregate.EdgeStats{
		{CgroupID: 7, TGID: 42, Command: "gen", DestinationAddr: "127.0.0.1", DestinationPort: 9000, AddressFamily: 2}: {
			Attempts: 5, Established: 4, Failed: 1, Retransmits: 3, DurationMin: 10, DurationMax: 30, DurationSum: 60, DurationCount: 3,
		},
		{TGID: 41, Command: "a", DestinationAddr: "10.0.0.1", DestinationPort: 80, AddressFamily: 2}: {Attempts: 1},
	}}
	h.add(w, 3) // 3 overflowed so far: this window's own overflow is 3
	h.add(histWin(7000, 12000, 1), 5)
	got := h.since(0)
	if len(got.Windows) != 2 {
		t.Fatalf("windows %d", len(got.Windows))
	}
	rec := got.Windows[0]
	if rec.StartNS != 1000 || rec.EndNS != 6000 || rec.EdgeCardinalityOverflow != 3 || len(rec.Edges) != 2 {
		t.Fatalf("window record %+v", rec)
	}
	if got.Windows[1].EdgeCardinalityOverflow != 2 {
		t.Fatalf("overflow is per window (delta of the cumulative count): %d", got.Windows[1].EdgeCardinalityOverflow)
	}
	// Edges are ordered by command, then destination, then tgid.
	if rec.Edges[0].Command != "a" || rec.Edges[1].Command != "gen" {
		t.Fatalf("edge order: %+v", rec.Edges)
	}
	want := WindowEdge{
		CgroupID: 7, TGID: 42, Command: "gen", DestinationAddr: "127.0.0.1", DestinationPort: 9000, AddressFamily: 2,
		Attempts: 5, Established: 4, Failed: 1, Retransmits: 3,
		DurationMinNS: 10, DurationMaxNS: 30, DurationSumNS: 60, DurationCount: 3,
	}
	if rec.Edges[1] != want {
		t.Fatalf("edge %+v, want %+v", rec.Edges[1], want)
	}
	b, err := json.Marshal(rec.Edges[1])
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]any
	if err := json.Unmarshal(b, &keys); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"cgroup_id", "tgid", "command", "destination_addr", "destination_port", "address_family",
		"attempts", "established", "failed", "retransmits", "duration_min_ns", "duration_max_ns", "duration_sum_ns", "duration_count"} {
		if _, ok := keys[k]; !ok {
			t.Errorf("edge JSON lacks %q: %s", k, b)
		}
	}
}

func TestHistoryConcurrentAddAndRead(t *testing.T) {
	h := newWindowHistory(HistoryMaxWindows, HistoryMaxEdges)
	const writes = 500
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				got := h.since(0)
				if len(got.Windows) > HistoryMaxWindows {
					t.Errorf("read %d windows, over the cap", len(got.Windows))
					return
				}
				var edges int
				for _, w := range got.Windows {
					edges += len(w.Edges)
				}
				if edges > HistoryMaxEdges {
					t.Errorf("read %d edges, over the cap", edges)
					return
				}
				_ = h.edgeCount()
				_ = h.droppedCount()
			}
		}()
	}
	for i := uint64(0); i < writes; i++ {
		h.add(histWin(i*10+1, i*10+10, 1+int(i%7)*1500), i)
	}
	close(stop)
	wg.Wait()
	if h.edgeCount() > HistoryMaxEdges {
		t.Fatalf("edge gauge %d over the cap", h.edgeCount())
	}
	got := h.since(0)
	if got.Windows[len(got.Windows)-1].StartNS != (writes-1)*10+1 {
		t.Fatalf("the newest window must be kept")
	}
}

func starts(r WindowsResponse) []uint64 {
	var s []uint64
	for _, w := range r.Windows {
		s = append(s, w.StartNS)
	}
	return s
}
