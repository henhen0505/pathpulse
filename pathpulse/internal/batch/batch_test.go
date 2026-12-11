package batch

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"pathpulse/internal/aggregate"
)

const (
	testAgent = "123e4567-e89b-42d3-a456-426614174000"
	testRun   = "223e4567-e89b-42d3-a456-426614174001"
)

func sampleBatch() Batch {
	return Batch{
		SchemaVersion:    1,
		AgentID:          testAgent,
		RunID:            testRun,
		Sequence:         42,
		WindowStartUTCNS: 1726700000000000000,
		WindowEndUTCNS:   1726700005000000000,
		Edges: []BatchEdge{{
			CgroupID: 12345, TGID: 1001, Command: "curl",
			DestinationAddr: "10.0.0.5", DestinationPort: 443, AddressFamily: 2,
			Attempts: 10, Established: 9, Failed: 1, Retransmits: 3,
			DurationMinNS: 500000, DurationMaxNS: 12000000, DurationSumNS: 45000000, DurationCount: 9,
		}},
		AgentCounters: AgentCounters{
			"go_queue_overflow":       0,
			"go_events_processed":     150,
			"bpf_ring_reserve_failed": 0,
		},
	}
}

func TestJSONRoundTrip(t *testing.T) {
	orig := sampleBatch()
	data, err := json.Marshal(orig)
	if err != nil {
		t.Fatal(err)
	}
	var got Batch
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(orig, got) {
		t.Fatalf("round trip mismatch:\norig=%+v\ngot =%+v", orig, got)
	}
}

func TestJSONKeyNamesMatchADR(t *testing.T) {
	data, err := json.Marshal(sampleBatch())
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		t.Fatal(err)
	}
	assertKeys(t, "batch", top, []string{
		"schema_version", "agent_id", "run_id", "sequence",
		"window_start_utc_ns", "window_end_utc_ns", "edges", "agent_counters",
	})

	var edges []map[string]json.RawMessage
	if err := json.Unmarshal(top["edges"], &edges); err != nil || len(edges) != 1 {
		t.Fatalf("edges decode: %v len=%d", err, len(edges))
	}
	assertKeys(t, "edge", edges[0], []string{
		"cgroup_id", "tgid", "command", "destination_addr", "destination_port",
		"address_family", "attempts", "established", "failed", "retransmits",
		"duration_min_ns", "duration_max_ns", "duration_sum_ns", "duration_count",
	})

	var counters map[string]uint64
	if err := json.Unmarshal(top["agent_counters"], &counters); err != nil {
		t.Fatal(err)
	}
	if counters["go_events_processed"] != 150 {
		t.Fatalf("counters = %v", counters)
	}
}

func assertKeys(t *testing.T, what string, m map[string]json.RawMessage, want []string) {
	t.Helper()
	if len(m) != len(want) {
		t.Errorf("%s: got %d keys, want %d", what, len(m), len(want))
	}
	for _, k := range want {
		if _, ok := m[k]; !ok {
			t.Errorf("%s: missing key %q", what, k)
		}
	}
}

func testWindow() aggregate.Window {
	return aggregate.Window{
		StartNS: 1_000_000_000,
		EndNS:   6_000_000_000,
		Edges: map[aggregate.EdgeKey]*aggregate.EdgeStats{
			{CgroupID: 7, TGID: 20, Command: "wget", DestinationAddr: "10.0.0.9", DestinationPort: 80, AddressFamily: 2}: {
				Attempts: 4, Established: 3, Failed: 1, Retransmits: 2,
				DurationMin: time.Millisecond, DurationMax: 3 * time.Millisecond,
				DurationSum: 6 * time.Millisecond, DurationCount: 3,
			},
			{CgroupID: 7, TGID: 10, Command: "curl", DestinationAddr: "10.0.0.5", DestinationPort: 443, AddressFamily: 2}: {
				Attempts: 1, Established: 1,
			},
		},
	}
}

func fixedClock(mono uint64, wall int64) Clock {
	return Clock{
		MonotonicNowNS: func() uint64 { return mono },
		WallNowNS:      func() int64 { return wall },
	}
}

func TestWindowToBatchConversion(t *testing.T) {
	// mono now = 10s, wall now = 1726700010s => offset = wall - mono.
	const mono = uint64(10_000_000_000)
	const wall = int64(1726700010_000_000_000)
	offset := wall - int64(mono)

	b, err := WindowToBatch(testWindow(), testAgent, testRun, 5,
		map[string]uint64{"go_events_processed": 9}, fixedClock(mono, wall))
	if err != nil {
		t.Fatal(err)
	}
	if b.WindowStartUTCNS != 1_000_000_000+offset || b.WindowStartUTCNS != 1726700001_000_000_000 {
		t.Fatalf("start = %d", b.WindowStartUTCNS)
	}
	if b.WindowEndUTCNS != 1726700006_000_000_000 {
		t.Fatalf("end = %d", b.WindowEndUTCNS)
	}
	if b.WindowEndUTCNS-b.WindowStartUTCNS != 5_000_000_000 {
		t.Fatalf("window width changed: %d", b.WindowEndUTCNS-b.WindowStartUTCNS)
	}
	if b.SchemaVersion != SchemaVersion || b.AgentID != testAgent || b.RunID != testRun || b.Sequence != 5 {
		t.Fatalf("metadata wrong: %+v", b)
	}
	if b.AgentCounters["go_events_processed"] != 9 {
		t.Fatalf("counters = %v", b.AgentCounters)
	}
	if err := b.Validate(); err != nil {
		t.Fatalf("converted batch should validate: %v", err)
	}
	wget := b.Edges[1]
	if wget.Command != "wget" || wget.DurationMinNS != 1_000_000 || wget.DurationSumNS != 6_000_000 ||
		wget.DurationCount != 3 || wget.Attempts != 4 || wget.Failed != 1 || wget.Retransmits != 2 {
		t.Fatalf("edge fields wrong: %+v", wget)
	}
}

func TestWindowToBatchClockSampledOncePerCall(t *testing.T) {
	var monoCalls, wallCalls int
	clk := Clock{
		MonotonicNowNS: func() uint64 { monoCalls++; return 10 },
		WallNowNS:      func() int64 { wallCalls++; return 20 },
	}
	if _, err := WindowToBatch(testWindow(), testAgent, testRun, 1, nil, clk); err != nil {
		t.Fatal(err)
	}
	if monoCalls != 1 || wallCalls != 1 {
		t.Fatalf("clock sampled mono=%d wall=%d times, want 1 each", monoCalls, wallCalls)
	}
}

func TestWindowToBatchErrors(t *testing.T) {
	if _, err := WindowToBatch(testWindow(), testAgent, testRun, 1, nil, Clock{}); err == nil {
		t.Error("nil clock sources should error")
	}
	w := testWindow()
	w.EndNS = 1 << 63
	if _, err := WindowToBatch(w, testAgent, testRun, 1, nil, fixedClock(1, 1)); err == nil {
		t.Error("out-of-range monotonic value should error")
	}
}

func TestWindowToBatchNilCountersEncodesObject(t *testing.T) {
	b, err := WindowToBatch(testWindow(), testAgent, testRun, 1, nil, fixedClock(1, 1))
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(b)
	if !strings.Contains(string(data), `"agent_counters":{}`) {
		t.Fatalf("want empty object for agent_counters, got %s", data)
	}
}

func TestEdgeOrderDeterministic(t *testing.T) {
	w := aggregate.Window{StartNS: 1, EndNS: 2, Edges: map[aggregate.EdgeKey]*aggregate.EdgeStats{}}
	keys := []aggregate.EdgeKey{
		{Command: "b", DestinationAddr: "10.0.0.1", DestinationPort: 80, TGID: 1, CgroupID: 1},
		{Command: "a", DestinationAddr: "10.0.0.2", DestinationPort: 80, TGID: 1, CgroupID: 1},
		{Command: "a", DestinationAddr: "10.0.0.1", DestinationPort: 443, TGID: 1, CgroupID: 1},
		{Command: "a", DestinationAddr: "10.0.0.1", DestinationPort: 80, TGID: 2, CgroupID: 1},
		{Command: "a", DestinationAddr: "10.0.0.1", DestinationPort: 80, TGID: 1, CgroupID: 2},
		{Command: "a", DestinationAddr: "10.0.0.1", DestinationPort: 80, TGID: 1, CgroupID: 1},
	}
	for _, k := range keys {
		w.Edges[k] = &aggregate.EdgeStats{Attempts: 1}
	}
	want := []aggregate.EdgeKey{keys[5], keys[4], keys[3], keys[2], keys[1], keys[0]}

	var first []byte
	for i := 0; i < 20; i++ { // Go randomizes map iteration; repeat.
		b, err := WindowToBatch(w, testAgent, testRun, 1, nil, fixedClock(1, 1))
		if err != nil {
			t.Fatal(err)
		}
		for j, e := range b.Edges {
			k := want[j]
			if e.Command != k.Command || e.DestinationAddr != k.DestinationAddr ||
				e.DestinationPort != k.DestinationPort || e.TGID != k.TGID || e.CgroupID != k.CgroupID {
				t.Fatalf("iter %d pos %d: got %+v want key %+v", i, j, e, k)
			}
		}
		data, _ := json.Marshal(b)
		if first == nil {
			first = data
		} else if string(first) != string(data) {
			t.Fatalf("serialization not stable")
		}
	}
}

func TestNoAliasing(t *testing.T) {
	w := testWindow()
	b, err := WindowToBatch(w, testAgent, testRun, 1, map[string]uint64{"x": 1}, fixedClock(1, 1))
	if err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(b)

	for _, s := range w.Edges {
		s.Attempts += 100
		s.Failed += 100
		s.DurationSum += time.Second
	}
	w.Edges[aggregate.EdgeKey{Command: "new"}] = &aggregate.EdgeStats{Attempts: 1}
	delete(w.Edges, aggregate.EdgeKey{CgroupID: 7, TGID: 10, Command: "curl", DestinationAddr: "10.0.0.5", DestinationPort: 443, AddressFamily: 2})

	after, _ := json.Marshal(b)
	if string(before) != string(after) {
		t.Fatalf("batch changed after source mutation:\nbefore=%s\nafter =%s", before, after)
	}
}

func TestNoAliasingCounters(t *testing.T) {
	counters := map[string]uint64{"x": 1}
	b, err := WindowToBatch(testWindow(), testAgent, testRun, 1, counters, fixedClock(1, 1))
	if err != nil {
		t.Fatal(err)
	}
	counters["x"] = 99
	counters["y"] = 1
	if b.AgentCounters["x"] != 1 || len(b.AgentCounters) != 1 {
		t.Fatalf("counters aliased: %v", b.AgentCounters)
	}
}

func TestValidate(t *testing.T) {
	if err := func() error { b := sampleBatch(); return b.Validate() }(); err != nil {
		t.Fatalf("valid batch rejected: %v", err)
	}
	cases := []struct {
		name string
		mut  func(*Batch)
	}{
		{"schema 0", func(b *Batch) { b.SchemaVersion = 0 }},
		{"schema 2", func(b *Batch) { b.SchemaVersion = 2 }},
		{"agent empty", func(b *Batch) { b.AgentID = "" }},
		{"agent not uuid", func(b *Batch) { b.AgentID = "not-a-uuid" }},
		{"agent non-hex", func(b *Batch) { b.AgentID = "g23e4567-e89b-42d3-a456-426614174000" }},
		{"agent no hyphens", func(b *Batch) { b.AgentID = "123e4567e89b42d3a456426614174000" }},
		{"run not uuid", func(b *Batch) { b.RunID = "12345" }},
		{"sequence 0", func(b *Batch) { b.Sequence = 0 }},
		{"sequence negative", func(b *Batch) { b.Sequence = -3 }},
		{"end before start", func(b *Batch) { b.WindowEndUTCNS = b.WindowStartUTCNS - 1 }},
		{"end an hour from now", func(b *Batch) {
			b.WindowEndUTCNS = time.Now().Add(time.Hour).UnixNano()
			b.WindowStartUTCNS = b.WindowEndUTCNS - 5e9
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := sampleBatch()
			tc.mut(&b)
			if err := b.Validate(); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}

	// ADR states no relation among attempts/established/failed; these must pass.
	b := sampleBatch()
	b.Edges[0].Established, b.Edges[0].Failed, b.Edges[0].Attempts = 5, 5, 1
	b.WindowEndUTCNS = b.WindowStartUTCNS
	if err := b.Validate(); err != nil {
		t.Fatalf("equal start/end and skewed counts must be accepted: %v", err)
	}
}

func TestValidateLimits(t *testing.T) {
	end := sampleBatch().WindowEndUTCNS
	now := time.Unix(0, end) // received the moment the window closed

	edges := func(n int) []BatchEdge {
		e := make([]BatchEdge, n)
		for i := range e {
			e[i] = sampleBatch().Edges[0]
		}
		return e
	}
	counters := func(n, nameLen int) AgentCounters {
		c := make(AgentCounters, n)
		for i := 0; i < n; i++ {
			name := fmt.Sprintf("c%d_", i)
			c[name+strings.Repeat("x", nameLen-len(name))] = 1
		}
		return c
	}
	cases := []struct {
		name string
		mut  func(*Batch)
		ok   bool
	}{
		{"command at limit", func(b *Batch) { b.Edges[0].Command = strings.Repeat("c", maxCommandBytes) }, true},
		{"command over limit", func(b *Batch) { b.Edges[0].Command = strings.Repeat("c", maxCommandBytes+1) }, false},
		{"command limit counts bytes", func(b *Batch) { b.Edges[0].Command = strings.Repeat("�", maxCommandBytes/3+1) }, false},
		{"edges at limit", func(b *Batch) { b.Edges = edges(maxEdges) }, true},
		{"edges over limit", func(b *Batch) { b.Edges = edges(maxEdges + 1) }, false},
		{"counters at limit", func(b *Batch) { b.AgentCounters = counters(maxCounters, 10) }, true},
		{"counters over limit", func(b *Batch) { b.AgentCounters = counters(maxCounters+1, 10) }, false},
		{"counter name at limit", func(b *Batch) { b.AgentCounters = counters(1, maxCounterKeyBytes) }, true},
		{"counter name over limit", func(b *Batch) { b.AgentCounters = counters(1, maxCounterKeyBytes+1) }, false},
		{"window at limit", func(b *Batch) { b.WindowStartUTCNS = end - int64(maxWindow) }, true},
		{"window over limit", func(b *Batch) { b.WindowStartUTCNS = end - int64(maxWindow) - 1 }, false},
		{"window spans the int64 range", func(b *Batch) {
			b.WindowStartUTCNS, b.WindowEndUTCNS = math.MinInt64, math.MaxInt64
		}, false},
		{"end at the skew limit", func(b *Batch) {
			b.WindowEndUTCNS = end + int64(maxAhead)
			b.WindowStartUTCNS = b.WindowEndUTCNS - 5e9
		}, true},
		{"end past the skew limit", func(b *Batch) {
			b.WindowEndUTCNS = end + int64(maxAhead) + 1
			b.WindowStartUTCNS = b.WindowEndUTCNS - 5e9
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := sampleBatch()
			tc.mut(&b)
			err := b.validateAt(now)
			if tc.ok && err != nil {
				t.Fatalf("rejected: %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
}

// Apart from the edge limit, Batch.UnmarshalJSON decodes exactly as
// encoding/json does on the same fields, and an input with one type error
// fails with the same error type and field path. (With several, the one
// reported can differ; the handler answers 422 either way.)
func TestUnmarshalMatchesEncodingJSON(t *testing.T) {
	type plain Batch
	good, err := json.Marshal(sampleBatch())
	if err != nil {
		t.Fatal(err)
	}
	inputs := map[string]string{
		"sample":              string(good),
		"edges null":          `{"sequence":1,"edges":null}`,
		"edges empty":         `{"sequence":1,"edges":[]}`,
		"no edges key":        `{"sequence":1}`,
		"edges with spaces":   `{"edges" : [ {"command":"a"} , {} ] }`,
		"edges a number":      `{"edges":5}`,
		"edges an object":     `{"edges":{"command":"a"}}`,
		"edge a number":       `{"edges":[1]}`,
		"second edge bad":     `{"edges":[{},{"tgid":"x"}]}`,
		"port overflows":      strings.Replace(string(good), `"destination_port":443`, `"destination_port":70000`, 1),
		"sequence a string":   `{"sequence":"x","edges":[]}`,
		"unknown fields":      `{"sequence":1,"extra":true,"edges":[{"command":"a","extra":1}]}`,
		"key case":            `{"Sequence":2,"EDGES":[{"Command":"a"}]}`,
		"duplicate edges key": `{"edges":[{"command":"a"}],"edges":[{"command":"b"},{"command":"c"}]}`,
		"not an object":       `[]`,
	}
	for name, in := range inputs {
		t.Run(name, func(t *testing.T) {
			var want plain
			wantErr := json.Unmarshal([]byte(in), &want)
			var got Batch
			gotErr := json.Unmarshal([]byte(in), &got)
			if (gotErr == nil) != (wantErr == nil) {
				t.Fatalf("err = %v, want %v", gotErr, wantErr)
			}
			if wantErr != nil {
				var we, ge *json.UnmarshalTypeError
				if errors.As(wantErr, &we) != errors.As(gotErr, &ge) {
					t.Fatalf("err = %#v, want %#v", gotErr, wantErr)
				}
				if we != nil && ge.Field != we.Field {
					t.Fatalf("type error field = %q, want %q", ge.Field, we.Field)
				}
				return
			}
			if !reflect.DeepEqual(got, Batch(want)) {
				t.Fatalf("got %+v\nwant %+v", got, Batch(want))
			}
		})
	}
}

// A body of empty edges must not grow into one struct per "{}" before
// Validate can count them.
func TestUnmarshalStopsAtEdgeLimit(t *testing.T) {
	for _, n := range []int{maxEdges, maxEdges + 1, 1_000_000} {
		b := sampleBatch()
		b.Edges = nil
		head, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		body := strings.Replace(string(head), `"edges":null`,
			`"edges":[`+strings.TrimSuffix(strings.Repeat("{},", n), ",")+`]`, 1)

		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		var got Batch
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatalf("n=%d: %v", n, err)
		}
		runtime.ReadMemStats(&after)

		want := min(n, maxEdges+1)
		if len(got.Edges) != want {
			t.Fatalf("n=%d: decoded %d edges, want %d", n, len(got.Edges), want)
		}
		err = got.validateAt(time.Unix(0, got.WindowEndUTCNS))
		if n <= maxEdges && err != nil {
			t.Fatalf("n=%d: rejected: %v", n, err)
		}
		if n > maxEdges && (err == nil || !strings.Contains(err.Error(), "edges")) {
			t.Fatalf("n=%d: err = %v, want the edge limit", n, err)
		}
		// Without the stop, n=1e6 allocates several hundred MB.
		if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 64<<20 {
			t.Fatalf("n=%d: decoding allocated %d MB", n, alloc>>20)
		}
	}
}

var v4Re = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestNewRunID(t *testing.T) {
	seen := make(map[string]bool)
	for i := 0; i < 1000; i++ {
		id, err := NewRunID()
		if err != nil {
			t.Fatal(err)
		}
		if !v4Re.MatchString(id) {
			t.Fatalf("not a v4 UUID (version/variant bits): %q", id)
		}
		if !IsUUID(id) {
			t.Fatalf("IsUUID rejects generated id %q", id)
		}
		if seen[id] {
			t.Fatalf("duplicate run_id %q", id)
		}
		seen[id] = true
	}
}

func TestSystemClockOffsetIsWallMinusMono(t *testing.T) {
	m := SystemClock.MonotonicNowNS()
	w := SystemClock.WallNowNS()
	if m == 0 || w <= 0 {
		t.Fatalf("mono=%d wall=%d", m, w)
	}
	b, err := WindowToBatch(aggregate.Window{StartNS: m, EndNS: m + 5_000_000_000,
		Edges: map[aggregate.EdgeKey]*aggregate.EdgeStats{}}, testAgent, testRun, 1, nil, SystemClock)
	if err != nil {
		t.Fatal(err)
	}
	// A window that started "now" in monotonic time must map to about wall now.
	if d := b.WindowStartUTCNS - w; d < -int64(time.Second) || d > int64(time.Second) {
		t.Fatalf("start %d not within 1s of wall %d", b.WindowStartUTCNS, w)
	}
}
