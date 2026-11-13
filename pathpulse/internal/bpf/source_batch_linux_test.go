//go:build linux

package bpf

import (
	"encoding/binary"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"
)

type fakeStep struct {
	raw []byte
	err error
}

type fakeReader struct {
	steps     []fakeStep
	calls     int
	deadlines []time.Time
}

func (f *fakeReader) ReadInto(rec *ringbuf.Record) error {
	f.calls++
	if len(f.steps) == 0 {
		return os.ErrDeadlineExceeded
	}
	step := f.steps[0]
	f.steps = f.steps[1:]
	if step.err != nil {
		return step.err
	}
	rec.RawSample = append(rec.RawSample[:0], step.raw...)
	return nil
}
func (f *fakeReader) SetDeadline(t time.Time) { f.deadlines = append(f.deadlines, t) }
func (f *fakeReader) Flush() error            { return nil }
func (f *fakeReader) Close() error            { return nil }

func rawV1(observed uint64) []byte {
	raw := make([]byte, EventV1Size)
	binary.NativeEndian.PutUint16(raw[0:2], SchemaVersionV1)
	raw[2] = EventKindConnectStarted
	raw[3] = AddressFamilyIPv4
	binary.NativeEndian.PutUint64(raw[8:16], observed)
	return raw
}

func newFakeSource(steps ...fakeStep) (*Source, *fakeReader) {
	f := &fakeReader{steps: steps}
	return &Source{reader: f, wakeFD: -1}, f
}

func TestMaxRecords(t *testing.T) {
	if got := maxRecords(1 << 20); got != 14563 {
		t.Fatalf("maxRecords = %d, want 14563", got)
	}
	if got := (&Source{}).MaxRecords(); got != 14563 {
		t.Fatalf("MaxRecords = %d, want 14563", got)
	}
}

func TestReadBatchEmptyRing(t *testing.T) {
	s, f := newFakeSource()
	batch, err := s.ReadBatch(make([]Event, 0, 4))
	if err != nil || len(batch) != 0 || batch == nil {
		t.Fatalf("batch=%v err=%v, want empty non-nil, nil", batch, err)
	}
	if len(f.deadlines) != 1 || !f.deadlines[0].Before(time.Now()) {
		t.Fatalf("deadline not in the past: %v", f.deadlines)
	}
}

func TestReadBatchDrainedOnlyWithEmptyBatch(t *testing.T) {
	s, f := newFakeSource(
		fakeStep{raw: rawV1(1)}, fakeStep{raw: rawV1(2)}, fakeStep{err: ringbuf.ErrFlushed},
	)
	batch, err := s.ReadBatch(make([]Event, 0, 8))
	if err != nil || len(batch) != 2 {
		t.Fatalf("first call: len=%d err=%v, want 2, nil", len(batch), err)
	}
	callsAfterFirst := f.calls
	batch, err = s.ReadBatch(make([]Event, 0, 8))
	if !errors.Is(err, ErrDrained) || len(batch) != 0 {
		t.Fatalf("second call: len=%d err=%v, want empty, ErrDrained", len(batch), err)
	}
	if f.calls != callsAfterFirst {
		t.Fatalf("drained call touched the reader")
	}
}

func TestReadBatchFlushedWhenEmpty(t *testing.T) {
	s, _ := newFakeSource(fakeStep{err: ringbuf.ErrFlushed})
	batch, err := s.ReadBatch(make([]Event, 0, 8))
	if !errors.Is(err, ErrDrained) || len(batch) != 0 {
		t.Fatalf("len=%d err=%v, want empty, ErrDrained", len(batch), err)
	}
}

func TestReadBatchFillsToCapacity(t *testing.T) {
	s, f := newFakeSource(fakeStep{raw: rawV1(1)}, fakeStep{raw: rawV1(2)}, fakeStep{raw: rawV1(3)})
	batch, err := s.ReadBatch(make([]Event, 0, 2))
	if err != nil || len(batch) != 2 || f.calls != 2 {
		t.Fatalf("len=%d err=%v calls=%d, want 2, nil, 2", len(batch), err, f.calls)
	}
}

func TestReadBatchPartialWithError(t *testing.T) {
	boom := errors.New("boom")
	s, _ := newFakeSource(fakeStep{raw: rawV1(7)}, fakeStep{err: boom})
	batch, err := s.ReadBatch(make([]Event, 0, 8))
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want boom", err)
	}
	if len(batch) != 1 || batch[0].ObservedAtNS != 7 {
		t.Fatalf("partial batch lost: %+v", batch)
	}

	s, _ = newFakeSource(fakeStep{err: boom})
	batch, err = s.ReadBatch(make([]Event, 0, 8))
	if !errors.Is(err, boom) || len(batch) != 0 {
		t.Fatalf("len=%d err=%v, want empty, boom", len(batch), err)
	}
}

func TestReadBatchSkipsAndCountsDecodeErrors(t *testing.T) {
	s, _ := newFakeSource(
		fakeStep{raw: rawV1(1)}, fakeStep{raw: []byte{1, 2, 3}}, fakeStep{raw: rawV1(3)},
	)
	batch, err := s.ReadBatch(make([]Event, 0, 8))
	if err != nil || len(batch) != 2 {
		t.Fatalf("len=%d err=%v, want 2, nil", len(batch), err)
	}
	if s.DecodeErrors() != 1 {
		t.Fatalf("DecodeErrors = %d, want 1", s.DecodeErrors())
	}
}

func TestReadBatchZeroCapacity(t *testing.T) {
	s, _ := newFakeSource()
	if _, err := s.ReadBatch(nil); err == nil {
		t.Fatal("want error for zero-capacity dst")
	}
}

func TestReadRetriesLatchedDeadline(t *testing.T) {
	s, f := newFakeSource(
		fakeStep{raw: rawV1(1)}, fakeStep{err: os.ErrDeadlineExceeded}, fakeStep{raw: rawV1(2)},
	)
	if ev, err := s.Read(); err != nil || ev.ObservedAtNS != 1 {
		t.Fatalf("ev=%+v err=%v", ev, err)
	}
	// Spurious latch (caller deadline is zero): Read must retry, not fail.
	if ev, err := s.Read(); err != nil || ev.ObservedAtNS != 2 {
		t.Fatalf("ev=%+v err=%v", ev, err)
	}
	_ = f
}

func TestReadHonorsRealDeadline(t *testing.T) {
	s, f := newFakeSource(fakeStep{err: os.ErrDeadlineExceeded})
	s.SetDeadline(time.Now().Add(-time.Second))
	if _, err := s.Read(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if last := f.deadlines[len(f.deadlines)-1]; last.After(time.Now()) {
		t.Fatalf("caller deadline not re-applied")
	}
}
