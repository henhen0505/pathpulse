//go:build linux

package agent

import (
	"errors"
	"sync"
	"sync/atomic"

	"pathpulse/internal/bpf"
)

type mockRec struct {
	ev  bpf.Event
	bad bool // an undecodable record: skipped and counted, never returned
}

// mockSource implements EventSource and models *bpf.Source over cilium's
// ringbuf reader:
//
//   - ReadBatch never blocks. ErrDrained (the cilium ErrFlushed) is produced
//     only once the flush has been requested AND the ring is empty, and only
//     together with an empty batch; a batch that reaches the end of a flushed
//     ring is returned with a nil error and latches the drain so the next call
//     reports ErrDrained.
//   - After ErrDrained is latched, any WaitReady or Wake call is recorded as a
//     violation (the real eventfd may already be closed).
//   - WaitReady blocks until a record is visible or a wake is pending, and
//     never consumes records.
//
// blockUntilStop=false starts the source already flushed, so the scripted
// events are followed by ErrDrained without a Stop.
type mockSource struct {
	mu   sync.Mutex
	cond *sync.Cond

	recs        []mockRec
	flushed     bool
	drained     bool
	gated       bool
	wakePending bool
	maxRecords  int

	// batchLimit, if set, caps each ReadBatch below cap(dst).
	batchLimit func() int
	// injectErr is returned once, after errAfter records were consumed in a
	// single ReadBatch call (with those records as the partial batch).
	injectErr error
	errAfter  int
	// repeatLeft more ReadBatch calls fail with repeatErr right after the
	// injected error, modeling an error that outlasts one call.
	repeatLeft int
	repeatErr  error
	// readErr and waitErr, if set, make every ReadBatch / WaitReady fail.
	readErr error
	waitErr error

	decodeErrors atomic.Uint64
	wakeCalls    atomic.Int64
	waitCalls    atomic.Int64
	readCalls    atomic.Int64
	violations   atomic.Int64

	statsMu  sync.Mutex
	stats    map[string]uint64
	statsErr error
}

func newMockSource(events []bpf.Event, blockUntilStop bool) *mockSource {
	m := &mockSource{
		flushed:    !blockUntilStop,
		maxRecords: 14563,
		stats:      map[string]uint64{},
	}
	m.cond = sync.NewCond(&m.mu)
	for _, ev := range events {
		m.recs = append(m.recs, mockRec{ev: ev})
	}
	return m
}

// hold makes the ring appear empty until openGate.
func (m *mockSource) hold() {
	m.mu.Lock()
	m.gated = true
	m.mu.Unlock()
}

func (m *mockSource) openGate() {
	m.mu.Lock()
	m.gated = false
	m.mu.Unlock()
	m.cond.Broadcast()
}

// push makes records readable now.
func (m *mockSource) push(events ...bpf.Event) {
	m.mu.Lock()
	for _, ev := range events {
		m.recs = append(m.recs, mockRec{ev: ev})
	}
	m.mu.Unlock()
	m.cond.Broadcast()
}

func (m *mockSource) pushBad(n int) {
	m.mu.Lock()
	for i := 0; i < n; i++ {
		m.recs = append(m.recs, mockRec{bad: true})
	}
	m.mu.Unlock()
	m.cond.Broadcast()
}

func (m *mockSource) setReadErr(err error) {
	m.mu.Lock()
	m.readErr = err
	m.mu.Unlock()
	m.cond.Broadcast()
}

func (m *mockSource) setWaitErr(err error) {
	m.mu.Lock()
	m.waitErr = err
	m.mu.Unlock()
	m.cond.Broadcast()
}

func (m *mockSource) injectErrAfter(k int, err error, repeat int) {
	m.mu.Lock()
	m.errAfter = k
	m.injectErr = err
	m.repeatLeft = repeat
	m.repeatErr = err
	m.mu.Unlock()
}

func (m *mockSource) ReadBatch(dst []bpf.Event) ([]bpf.Event, error) {
	m.readCalls.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.readErr != nil {
		return nil, m.readErr
	}
	if cap(dst) == 0 {
		return nil, errors.New("mock: dst has zero capacity")
	}
	if m.repeatLeft > 0 && m.injectErr == nil {
		m.repeatLeft--
		return nil, m.repeatErr
	}
	if m.drained {
		return nil, bpf.ErrDrained
	}
	batch := dst[:0]
	if m.gated {
		return batch, nil
	}
	limit := cap(dst)
	if m.batchLimit != nil {
		limit = max(1, min(limit, m.batchLimit()))
	}
	consumed := 0
	for len(batch) < limit && len(m.recs) > 0 {
		if m.injectErr != nil && consumed == m.errAfter {
			err := m.injectErr
			m.injectErr = nil
			if len(batch) == 0 {
				return nil, err
			}
			return batch, err
		}
		rec := m.recs[0]
		m.recs = m.recs[1:]
		consumed++
		if rec.bad {
			m.decodeErrors.Add(1)
			continue
		}
		batch = append(batch, rec.ev)
	}
	if len(m.recs) == 0 && m.flushed {
		m.drained = true
		if len(batch) == 0 {
			return nil, bpf.ErrDrained
		}
	}
	return batch, nil
}

func (m *mockSource) WaitReady() error {
	m.waitCalls.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.drained {
		m.violations.Add(1)
		return nil
	}
	for {
		if m.waitErr != nil {
			return m.waitErr
		}
		if m.wakePending {
			m.wakePending = false
			return nil
		}
		if !m.gated && len(m.recs) > 0 {
			return nil
		}
		m.cond.Wait()
	}
}

func (m *mockSource) Wake() error {
	m.wakeCalls.Add(1)
	m.mu.Lock()
	if m.drained {
		m.violations.Add(1)
	}
	m.wakePending = true
	m.mu.Unlock()
	m.cond.Broadcast()
	return nil
}

func (m *mockSource) MaxRecords() int { return m.maxRecords }

func (m *mockSource) DecodeErrors() uint64 { return m.decodeErrors.Load() }

// Stop requests the flush and wakes WaitReady, like *bpf.Source.Stop.
func (m *mockSource) Stop() error {
	m.mu.Lock()
	m.flushed = true
	m.wakePending = true
	m.mu.Unlock()
	m.cond.Broadcast()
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
