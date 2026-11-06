//go:build linux

package agent

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"pathpulse/internal/aggregate"
	"pathpulse/internal/batch"
	"pathpulse/internal/bpf"
	"pathpulse/internal/enrich"
	"pathpulse/internal/sender"
)

// mockSource implements EventSource. Scripted events are returned in order;
// once exhausted, behavior depends on blockUntilStop: if true, Read blocks
// until Stop() is called (mirroring *bpf.Source's real Stop-then-drain
// contract) before returning ErrDrained; if false, Read returns ErrDrained
// immediately, letting the engine's pipeline drain and Run return on its
// own without needing ctx cancellation.
//
// startGate, if non-nil, must be closed before Read will return anything --
// this lets a test register a subscriber (or otherwise synchronize) before
// any scripted event reaches the pipeline.
type mockSource struct {
	mu             sync.Mutex
	events         []bpf.Event
	idx            int
	blockUntilStop bool
	stopCh         chan struct{}
	stopOnce       sync.Once
	startGate      chan struct{}

	statsMu  sync.Mutex
	stats    map[string]uint64
	statsErr error
}

func newMockSource(events []bpf.Event, blockUntilStop bool) *mockSource {
	return &mockSource{
		events:         events,
		blockUntilStop: blockUntilStop,
		stopCh:         make(chan struct{}),
		stats:          map[string]uint64{},
	}
}

func (m *mockSource) Read() (bpf.Event, error) {
	if m.startGate != nil {
		<-m.startGate
	}

	m.mu.Lock()
	if m.idx < len(m.events) {
		event := m.events[m.idx]
		m.idx++
		m.mu.Unlock()
		return event, nil
	}
	block := m.blockUntilStop
	m.mu.Unlock()

	if block {
		<-m.stopCh
	}
	return bpf.Event{}, bpf.ErrDrained
}

func (m *mockSource) Stop() error {
	m.stopOnce.Do(func() { close(m.stopCh) })
	return nil
}

func (m *mockSource) ReadStats() (map[string]uint64, error) {
	m.statsMu.Lock()
	defer m.statsMu.Unlock()
	if m.statsErr != nil {
		return nil, m.statsErr
	}
	out := make(map[string]uint64, len(m.stats))
	for k, v := range m.stats {
		out[k] = v
	}
	return out, nil
}

var _ EventSource = (*mockSource)(nil)

// mockEnricher is a trivial enrich.Enricher that never resolves anything.
// delay, if set, is slept on every Resolve call so a test can make
// pipelineG's per-event cost outweigh a mock source's near-instant Read,
// forcing eventChan to back up deterministically.
type mockEnricher struct {
	delay time.Duration
}

func (m *mockEnricher) Resolve(uint64, uint32) (enrich.EnrichedInfo, bool) {
	if m.delay > 0 {
		time.Sleep(m.delay)
	}
	return enrich.EnrichedInfo{}, false
}

var _ enrich.Enricher = (*mockEnricher)(nil)

// connectOutcomeEvent builds a minimal connect_outcome event with the given
// destination and outcome, useful wherever a test needs several distinct
// aggregation edges.
func connectOutcomeEvent(destAddr string, destPort uint16, outcome string, observedAtNS uint64) bpf.Event {
	return bpf.Event{
		SchemaVersion: bpf.SchemaVersionV2,
		Kind:          aggregate.KindConnectOutcome,
		Outcome:       outcome,
		TGID:          4242,
		Command:       "testproc",
		Destination:   netip.AddrPortFrom(netip.MustParseAddr(destAddr), destPort),
		CgroupID:      1,
		ObservedAtNS:  observedAtNS,
	}
}

// waitFor polls cond every 2ms until it returns true or timeout elapses,
// failing t.Fatal on timeout. It exists so tests can synchronize on
// already-exposed engine state (e.g. LiveSubscribers, EventsProcessed)
// instead of sleeping a guessed-at duration.
func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("condition not met within %s", timeout)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestEngineShutdownOrdering(t *testing.T) {
	t.Parallel()

	source := newMockSource(nil, true)
	engine := NewEngine(source, &mockEnricher{}, time.Hour, aggregate.DefaultMaxEdges)

	ctx, cancel := context.WithCancel(context.Background())

	runErr := make(chan error, 1)
	go func() {
		runErr <- engine.Run(ctx)
	}()

	// Give Run a moment to actually start (Ready becomes true) before
	// canceling, so this exercises the full ctx-cancel -> source.Stop() ->
	// ErrDrained -> close(eventChan) -> flush -> close(subscribers) chain
	// rather than racing engine construction.
	waitFor(t, time.Second, engine.Ready)

	cancel()

	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run() returned %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run() did not return after ctx cancellation")
	}
}

func TestEventChanOverflow(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping overflow stress test in short mode")
	}
	t.Parallel()

	const n = 20000
	events := make([]bpf.Event, n)
	for i := range events {
		events[i] = connectOutcomeEvent("10.0.0.1", 443, aggregate.OutcomeEstablished, uint64(i+1))
	}
	source := newMockSource(events, false)

	// A small per-event delay makes pipelineG's throughput far lower than
	// mockSource's near-instant Read, so readerG reliably fills eventChan
	// (cap eventChanCap) and starts dropping well before pipelineG can
	// drain it -- without this, both sides are cheap enough that overflow
	// isn't guaranteed by scheduling alone.
	engine := NewEngine(source, &mockEnricher{delay: 50 * time.Microsecond}, time.Hour, aggregate.DefaultMaxEdges)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := engine.Run(ctx); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}

	if got := engine.HealthSnapshot().QueueOverflow; got == 0 {
		t.Errorf("QueueOverflow = 0, want > 0 (expected eventChan, cap %d, to overflow with %d events queued)", eventChanCap, n)
	}
}

func TestSubscribeAndReceive(t *testing.T) {
	t.Parallel()

	events := []bpf.Event{
		connectOutcomeEvent("10.0.0.1", 443, aggregate.OutcomeEstablished, 1),
		connectOutcomeEvent("10.0.0.2", 8080, aggregate.OutcomeSetupError, 2),
		connectOutcomeEvent("10.0.0.3", 22, aggregate.OutcomeEstablished, 3),
	}
	source := newMockSource(events, false)
	source.startGate = make(chan struct{})

	engine := NewEngine(source, &mockEnricher{}, time.Hour, aggregate.DefaultMaxEdges)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runErr := make(chan error, 1)
	go func() { runErr <- engine.Run(ctx) }()
	waitFor(t, time.Second, engine.Ready)

	ch, unsubscribe, err := engine.Subscribe(ctx)
	if err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	defer unsubscribe()

	// Wait for pipelineG to have actually applied the subscriber-add op
	// (LiveSubscribers is only mutated there) before letting any scripted
	// event reach the pipeline, so "subscribe before events flow" is a
	// guarantee rather than a race.
	waitFor(t, time.Second, func() bool {
		return engine.HealthSnapshot().LiveSubscribers == 1
	})
	close(source.startGate)

	received := make([]bpf.Event, 0, len(events))
	for i := 0; i < len(events); i++ {
		select {
		case event, ok := <-ch:
			if !ok {
				t.Fatalf("subscriber channel closed early after %d events", len(received))
			}
			received = append(received, event)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for event %d", i)
		}
	}

	if len(received) != len(events) {
		t.Fatalf("received %d events, want %d", len(received), len(events))
	}
	for i, want := range events {
		if got := received[i].Destination; got != want.Destination {
			t.Errorf("event %d Destination = %v, want %v", i, got, want.Destination)
		}
	}

	// Once the source drains (no Stop needed, blockUntilStop is false),
	// Run should return on its own and close every subscriber channel.
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run() = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run() did not return after source drained")
	}

	select {
	case _, ok := <-ch:
		if ok {
			t.Fatal("subscriber channel produced an unexpected event after shutdown")
		}
	default:
		t.Fatal("subscriber channel should be closed (readable without blocking) after shutdown")
	}
}

func TestSubscriberDrops(t *testing.T) {
	t.Parallel()

	const n = subscriberBufCap * 4
	events := make([]bpf.Event, n)
	for i := range events {
		events[i] = connectOutcomeEvent("10.0.0.1", 443, aggregate.OutcomeEstablished, uint64(i+1))
	}
	source := newMockSource(events, false)
	source.startGate = make(chan struct{})

	engine := NewEngine(source, &mockEnricher{}, time.Hour, aggregate.DefaultMaxEdges)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runErr := make(chan error, 1)
	go func() { runErr <- engine.Run(ctx) }()
	waitFor(t, time.Second, engine.Ready)

	// Subscribe but never read from ch -- pipelineG's fan-out is
	// non-blocking per-subscriber, so a stuck reader must not stall the
	// pipeline, only accrue drops on this subscriber's own buffer.
	_, unsubscribe, err := engine.Subscribe(ctx)
	if err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	defer unsubscribe()

	waitFor(t, time.Second, func() bool {
		return engine.HealthSnapshot().LiveSubscribers == 1
	})
	close(source.startGate)

	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run() = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run() did not return after source drained")
	}

	if got := engine.HealthSnapshot().LiveSubscriberDrops; got == 0 {
		t.Errorf("LiveSubscriberDrops = 0, want > 0 (subscriber buffer cap %d, %d events sent)", subscriberBufCap, n)
	}
}

func TestQueryTopResponse(t *testing.T) {
	t.Parallel()

	events := []bpf.Event{
		// dest1: two failures, no successes -> higher score.
		connectOutcomeEvent("10.0.0.1", 443, aggregate.OutcomeSetupError, 1),
		connectOutcomeEvent("10.0.0.1", 443, aggregate.OutcomeSetupError, 2),
		// dest2: one success, no failures -> lower score.
		connectOutcomeEvent("10.0.0.2", 8080, aggregate.OutcomeEstablished, 3),
	}
	source := newMockSource(events, true)

	engine := NewEngine(source, &mockEnricher{}, time.Hour, aggregate.DefaultMaxEdges)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runErr := make(chan error, 1)
	go func() { runErr <- engine.Run(ctx) }()
	waitFor(t, time.Second, engine.Ready)

	waitFor(t, time.Second, func() bool {
		return engine.HealthSnapshot().EventsProcessed == uint64(len(events))
	})

	resp, err := engine.Query(ctx, 0, 10)
	if err != nil {
		t.Fatalf("Query() error = %v", err)
	}

	if len(resp.Ranked) != 2 {
		t.Fatalf("len(Ranked) = %d, want 2", len(resp.Ranked))
	}

	top := resp.Ranked[0]
	if top.Key.DestinationAddr != "10.0.0.1" || top.Key.DestinationPort != 443 {
		t.Errorf("top ranked edge = %+v, want destination 10.0.0.1:443 (2 failures should outrank 1 success)", top.Key)
	}
	if top.Stats.Failed != 2 {
		t.Errorf("top ranked edge Failed = %d, want 2", top.Stats.Failed)
	}

	cancel()
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run() = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run() did not return after ctx cancellation")
	}
}

func TestHealthSnapshotJSON(t *testing.T) {
	t.Parallel()

	snap := HealthSnapshot{
		Ready:                      true,
		UptimeSeconds:              42,
		LiveSubscribers:            3,
		QueueOverflow:              1,
		LiveSubscriberDrops:        2,
		EnrichmentMisses:           3,
		EdgeCardinalityOverflow:    4,
		AggregatorWindowsCompleted: 5,
		EventsProcessed:            6,
		BPFStats: map[string]uint64{
			"ring_reserve_failed": 7,
			"outcome_dropped":     8,
		},
	}

	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}

	var got map[string]uint64
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}

	want := map[string]uint64{
		"bpf_ring_reserve_failed":         7,
		"bpf_outcome_dropped":             8,
		"go_queue_overflow":               1,
		"go_live_subscriber_drops":        2,
		"go_enrichment_misses":            3,
		"go_edge_cardinality_overflow":    4,
		"go_aggregator_windows_completed": 5,
		"go_events_processed":             6,
		"go_batches_dropped":              0,
		"go_batches_sent":                 0,
		"go_batches_failed":               0,
		"go_sender_retries":               0,
		"go_batches_drain_abandoned":      0,
		"go_batches_convert_errors":       0,
		"go_recursion_read_errors":        0,
		"uptime_seconds":                  42,
		"live_subscribers":                3,
	}

	if len(got) != len(want) {
		t.Fatalf("marshaled JSON has %d keys, want %d (got: %v)", len(got), len(want), got)
	}
	for key, wantValue := range want {
		gotValue, ok := got[key]
		if !ok {
			t.Errorf("missing key %q in marshaled JSON", key)
			continue
		}
		if gotValue != wantValue {
			t.Errorf("key %q = %d, want %d", key, gotValue, wantValue)
		}
	}

	if _, ok := got["ready"]; ok {
		t.Error(`marshaled JSON must not contain "ready" -- it belongs to /readyz, not /metrics (ADR 0005)`)
	}
	if _, ok := got["Ready"]; ok {
		t.Error(`marshaled JSON must not contain "Ready"`)
	}
}

func TestSubscribeAfterShutdown(t *testing.T) {
	t.Parallel()

	source := newMockSource(nil, true)
	engine := NewEngine(source, &mockEnricher{}, time.Hour, aggregate.DefaultMaxEdges)

	ctx, cancel := context.WithCancel(context.Background())

	runErr := make(chan error, 1)
	go func() { runErr <- engine.Run(ctx) }()
	waitFor(t, time.Second, engine.Ready)

	cancel()
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run() = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run() did not return after ctx cancellation")
	}

	_, _, err := engine.Subscribe(context.Background())
	if !errors.Is(err, ErrEngineStopped) {
		t.Fatalf("Subscribe() after shutdown error = %v, want ErrEngineStopped", err)
	}
}

func TestQueryAfterShutdown(t *testing.T) {
	t.Parallel()

	source := newMockSource(nil, true)
	engine := NewEngine(source, &mockEnricher{}, time.Hour, aggregate.DefaultMaxEdges)

	ctx, cancel := context.WithCancel(context.Background())

	runErr := make(chan error, 1)
	go func() { runErr <- engine.Run(ctx) }()
	waitFor(t, time.Second, engine.Ready)

	cancel()
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run() = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run() did not return after ctx cancellation")
	}

	_, err := engine.Query(context.Background(), 0, 10)
	if !errors.Is(err, ErrEngineStopped) {
		t.Fatalf("Query() after shutdown error = %v, want ErrEngineStopped", err)
	}
}

// tinyWindowEvents builds n connect_outcome events, all to the same
// destination, with ObservedAtNS spaced 2ns apart -- more than enough to
// cross a 1ns aggregator window on every event after the first, so event i
// (i>=2, 1-indexed) completes window i-2 (sequence i-1) via onComplete.
func tinyWindowEvents(n int) []bpf.Event {
	events := make([]bpf.Event, n)
	for i := range events {
		events[i] = connectOutcomeEvent("10.0.0.1", 443, aggregate.OutcomeEstablished, uint64(i)*2+1)
	}
	return events
}

func TestBatchOutputContiguousSequence(t *testing.T) {
	t.Parallel()

	const n = 6 // 5 onComplete batches (seq 1..5) + 1 final Flush batch (seq 6).
	source := newMockSource(tinyWindowEvents(n), false)
	engine := NewEngine(source, &mockEnricher{}, time.Nanosecond, aggregate.DefaultMaxEdges,
		WithBatchOutput("agent-1", "run-1", nil))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runErr := make(chan error, 1)
	go func() { runErr <- engine.Run(ctx) }()

	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run() = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run() did not return after source drained")
	}

	var got []batch.Batch
	for b := range engine.Batches() {
		got = append(got, b)
	}

	if len(got) != n {
		t.Fatalf("received %d batches, want %d", len(got), n)
	}
	for i, b := range got {
		wantSeq := int64(i + 1)
		if b.Sequence != wantSeq {
			t.Errorf("batch %d Sequence = %d, want %d", i, b.Sequence, wantSeq)
		}
		if b.AgentID != "agent-1" || b.RunID != "run-1" {
			t.Errorf("batch %d AgentID/RunID = %q/%q, want agent-1/run-1", i, b.AgentID, b.RunID)
		}
	}
	if got := engine.HealthSnapshot().BatchesDropped; got != 0 {
		t.Errorf("BatchesDropped = %d, want 0", got)
	}
}

func TestBatchOutputStalledConsumerGap(t *testing.T) {
	t.Parallel()

	const n = 40
	source := newMockSource(tinyWindowEvents(n), false)
	// A per-event delay gives the test goroutine below room to observe
	// intermediate counter state and intervene mid-stream, without which
	// all 40 events would be processed near-instantly.
	engine := NewEngine(source, &mockEnricher{delay: 8 * time.Millisecond}, time.Nanosecond, aggregate.DefaultMaxEdges,
		WithBatchOutput("agent-2", "run-2", nil))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runErr := make(chan error, 1)
	go func() { runErr <- engine.Run(ctx) }()
	waitFor(t, time.Second, engine.Ready)

	// Wait until the batch channel (cap batchChanCap) has filled and several
	// further completions have already been dropped, then drain exactly two
	// entries -- freeing two slots mid-stream so later sequences squeeze
	// through while the ones dropped while the buffer was full do not,
	// producing a real gap in the delivered sequence.
	waitFor(t, 5*time.Second, func() bool {
		return engine.HealthSnapshot().BatchesDropped >= 5
	})

	var early []batch.Batch
	for i := 0; i < 2; i++ {
		select {
		case b := <-engine.Batches():
			early = append(early, b)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out reading early batch")
		}
	}

	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run() = %v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run() did not return after source drained")
	}

	if got := engine.HealthSnapshot().EventsProcessed; got != uint64(n) {
		t.Errorf("EventsProcessed = %d, want %d (pipelineG must never block on batch backpressure)", got, n)
	}
	if got := engine.HealthSnapshot().BatchesDropped; got == 0 {
		t.Fatal("BatchesDropped = 0, want > 0")
	}

	var late []batch.Batch
	for b := range engine.Batches() {
		late = append(late, b)
	}

	all := append(early, late...)
	seqs := make([]int64, len(all))
	for i, b := range all {
		seqs[i] = b.Sequence
	}
	hasGap := false
	for i := 0; i+1 < len(seqs); i++ {
		if seqs[i+1]-seqs[i] > 1 {
			hasGap = true
		}
		if seqs[i+1] <= seqs[i] {
			t.Fatalf("sequences not strictly increasing: %v", seqs)
		}
	}
	if !hasGap {
		t.Fatalf("expected a gap in delivered sequences (sequence assigned before drop), got contiguous: %v", seqs)
	}
}

func TestBatchOutputFinalFlushDelivered(t *testing.T) {
	t.Parallel()

	events := []bpf.Event{
		connectOutcomeEvent("10.0.0.1", 443, aggregate.OutcomeEstablished, 1),
		connectOutcomeEvent("10.0.0.1", 443, aggregate.OutcomeEstablished, 2),
		connectOutcomeEvent("10.0.0.1", 443, aggregate.OutcomeSetupError, 3),
	}
	source := newMockSource(events, true)
	engine := NewEngine(source, &mockEnricher{}, time.Hour, aggregate.DefaultMaxEdges,
		WithBatchOutput("agent-3", "run-3", nil))

	ctx, cancel := context.WithCancel(context.Background())

	runErr := make(chan error, 1)
	go func() { runErr <- engine.Run(ctx) }()
	waitFor(t, time.Second, engine.Ready)

	waitFor(t, time.Second, func() bool {
		return engine.HealthSnapshot().EventsProcessed == uint64(len(events))
	})

	cancel()
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run() = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run() did not return after ctx cancellation")
	}

	var got []batch.Batch
	for b := range engine.Batches() {
		got = append(got, b)
	}
	if len(got) != 1 {
		t.Fatalf("received %d batches, want 1 (the final partial-window flush)", len(got))
	}
	if got[0].Sequence != 1 {
		t.Errorf("Sequence = %d, want 1", got[0].Sequence)
	}
	if len(got[0].Edges) != 1 {
		t.Fatalf("Edges = %d, want 1", len(got[0].Edges))
	}
	if got[0].Edges[0].Attempts != 0 || got[0].Edges[0].Established != 2 || got[0].Edges[0].Failed != 1 {
		t.Errorf("Edges[0] = %+v, want Established=2 Failed=1", got[0].Edges[0])
	}
}

func TestBatchOutputDisabled(t *testing.T) {
	t.Parallel()

	source := newMockSource(nil, true)
	engine := NewEngine(source, &mockEnricher{}, time.Hour, aggregate.DefaultMaxEdges)

	if ch := engine.Batches(); ch != nil {
		t.Fatalf("Batches() = %v, want nil when batch output is disabled", ch)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runErr := make(chan error, 1)
	go func() { runErr <- engine.Run(ctx) }()
	waitFor(t, time.Second, engine.Ready)

	cancel()
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run() = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run() did not return after ctx cancellation")
	}

	snap := engine.HealthSnapshot()
	if snap.BatchesDropped != 0 || snap.BatchesSent != 0 || snap.BatchesFailed != 0 ||
		snap.SenderRetries != 0 || snap.BatchesDrainAbandoned != 0 || snap.BatchConvertErrors != 0 {
		t.Errorf("batch counters non-zero with batch output disabled: %+v", snap)
	}
}

func TestBatchOutputBoundedMemory(t *testing.T) {
	t.Parallel()

	const n = 40 // well more than batchChanCap onComplete-driven batches.
	source := newMockSource(tinyWindowEvents(n), false)
	engine := NewEngine(source, &mockEnricher{}, time.Nanosecond, aggregate.DefaultMaxEdges,
		WithBatchOutput("agent-4", "run-4", nil))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runErr := make(chan error, 1)
	go func() { runErr <- engine.Run(ctx) }()

	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run() = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run() did not return after source drained")
	}

	if got := cap(engine.Batches()); got != batchChanCap {
		t.Fatalf("cap(Batches()) = %d, want %d", got, batchChanCap)
	}
	if got := len(engine.Batches()); got != batchChanCap {
		t.Fatalf("len(Batches()) = %d, want %d (buffer should be full, never exceeding capacity)", got, batchChanCap)
	}
	if got := engine.HealthSnapshot().BatchesDropped; got == 0 {
		t.Error("BatchesDropped = 0, want > 0 (more windows completed than the channel can hold)")
	}
}

func TestBatchOutputSenderDrainDeadline(t *testing.T) {
	t.Parallel()

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())

	const drainDeadline = 300 * time.Millisecond
	sdr, err := sender.New(sender.Config{
		URL:           server.URL + "/api/v1/ingest",
		Token:         "test-token-abcdef123456",
		RootCAs:       pool,
		DrainDeadline: drainDeadline,
	})
	if err != nil {
		t.Fatalf("sender.New() error = %v", err)
	}

	events := []bpf.Event{
		connectOutcomeEvent("10.0.0.1", 443, aggregate.OutcomeEstablished, 1),
	}
	source := newMockSource(events, true)
	engine := NewEngine(source, &mockEnricher{}, time.Hour, aggregate.DefaultMaxEdges,
		WithBatchOutput("agent-5", "run-5", sdr))

	ctx, cancel := context.WithCancel(context.Background())

	// Mirrors cmd/pathpulse/run_linux.go's ordering: the sender's Run starts
	// before engine.Run.
	senderDone := make(chan error, 1)
	go func() { senderDone <- sdr.Run(engine.Batches()) }()

	runErr := make(chan error, 1)
	go func() { runErr <- engine.Run(ctx) }()
	waitFor(t, time.Second, engine.Ready)

	waitFor(t, time.Second, func() bool {
		return engine.HealthSnapshot().EventsProcessed == uint64(len(events))
	})

	cancel()
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run() = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run() did not return after ctx cancellation")
	}

	const epsilon = 500 * time.Millisecond
	start := time.Now()
	sdr.BeginDrain()
	select {
	case err := <-senderDone:
		if err != nil {
			t.Fatalf("sender.Run() = %v, want nil", err)
		}
	case <-time.After(drainDeadline + epsilon):
		t.Fatal("sender.Run() did not return within the drain deadline plus epsilon")
	}
	if elapsed := time.Since(start); elapsed > drainDeadline+epsilon {
		t.Errorf("drain took %v, want <= %v", elapsed, drainDeadline+epsilon)
	}

	counters := sdr.Counters()
	if counters.BatchesDrainAbandoned == 0 {
		t.Error("BatchesDrainAbandoned = 0, want > 0 (collector always returns 503)")
	}
}

// recursionSource adds the optional recursion-miss reader to mockSource.
type recursionSource struct {
	*mockSource
	misses map[string]uint64
	err    error
}

func (r *recursionSource) ReadRecursionMisses() (map[string]uint64, error) {
	if r.err != nil {
		return nil, r.err
	}
	return r.misses, nil
}

func TestHealthSnapshotRecursionMisses(t *testing.T) {
	t.Parallel()

	base := newMockSource(nil, false)
	base.stats = map[string]uint64{"ring_reserve_failed": 3}
	source := &recursionSource{
		mockSource: base,
		misses:     map[string]uint64{"recursion_misses_connect_exit": 7, "recursion_misses_connect_entry": 0},
	}
	engine := NewEngine(source, &mockEnricher{}, time.Hour, aggregate.DefaultMaxEdges)

	got := engine.HealthSnapshot().CounterMap()
	if got["bpf_recursion_misses_connect_exit"] != 7 {
		t.Errorf("bpf_recursion_misses_connect_exit = %d, want 7", got["bpf_recursion_misses_connect_exit"])
	}
	// A real zero must be reported as 0, not left out.
	if v, ok := got["bpf_recursion_misses_connect_entry"]; !ok || v != 0 {
		t.Errorf("bpf_recursion_misses_connect_entry = %d (present=%v), want 0 present", v, ok)
	}
	if got["bpf_ring_reserve_failed"] != 3 {
		t.Errorf("bpf_ring_reserve_failed = %d, want 3", got["bpf_ring_reserve_failed"])
	}

	// A failed read leaves the keys absent instead of reporting 0.
	source.err = errors.New("read failed")
	got = engine.HealthSnapshot().CounterMap()
	for name := range got {
		if strings.HasPrefix(name, "bpf_recursion_misses_") {
			t.Errorf("%s present after a failed read, want it absent", name)
		}
	}
	if got["go_recursion_read_errors"] != 1 {
		t.Errorf("go_recursion_read_errors = %d, want 1 after one failed read", got["go_recursion_read_errors"])
	}

	// A source without the optional reader reports none.
	plain := NewEngine(newMockSource(nil, false), &mockEnricher{}, time.Hour, aggregate.DefaultMaxEdges)
	for name := range plain.HealthSnapshot().CounterMap() {
		if strings.HasPrefix(name, "bpf_recursion_misses_") {
			t.Errorf("%s present for a source without recursion reporting", name)
		}
	}
}
