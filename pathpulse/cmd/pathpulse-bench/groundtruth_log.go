package main

// The generator's dial records, kept cheap: one preallocated slice of 24-byte
// records per run, claimed with a single atomic add, with a cap and a count of
// what did not fit. Nothing is allocated or locked while dialing, and the
// pages are touched before the load starts so no fault lands in a measured
// phase.

import (
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// gtFailedDialCap is how many failed dials a log keeps. Failures are rare (a
// 2 s timeout under overload), so the cap is far above what a run produces.
const gtFailedDialCap = 1024

// failedDial is a dial Go reported as failed, with the window its last
// connect(2) ran in: from the Control hook's clock reading to the dial's
// return.
type failedDial struct {
	StartNS uint64
	EndNS   uint64
	Dest    uint16 // index into the target list
}

// dialLog holds the successful dials of one run and, in a small capped list,
// the failed ones.
type dialLog struct {
	recs []dialRecord
	next atomic.Uint64 // slots claimed, which can pass len(recs)

	// connectCalls counts the dialer's Control calls: one per connect(2) the
	// kernel is about to see from this run's dials, whether or not it succeeds.
	connectCalls atomic.Uint64
	successes    atomic.Uint64 // every successful dial
	errs         atomic.Uint64 // every failed dial
	// unrecorded counts successes with no record: past the cap, or without a
	// usable local IPv4 address or clock reading.
	unrecorded atomic.Uint64

	failMu          sync.Mutex
	failed          []failedDial
	failedTruncated bool
}

// newDialLog returns a log with room for capacity records. The slice is written
// once per page so the OS has mapped it before any dial.
func newDialLog(capacity int) *dialLog {
	if capacity < 1 {
		capacity = 1
	}
	l := &dialLog{recs: make([]dialRecord, capacity)}
	const stride = 4096 / gtRecordBytes
	for i := 0; i < len(l.recs); i += stride {
		l.recs[i].Port = 0
	}
	return l
}

// noteError counts a failed dial and keeps its window: start is the Control
// hook's reading before the last connect(2), end the reading after the dial
// returned and dest the target's index. A dial whose Control hook never ran
// (start 0) cannot have reached the kernel and keeps no window. Safe on a nil
// log.
func (l *dialLog) noteError(start, end uint64, dest uint16) {
	if l == nil {
		return
	}
	l.errs.Add(1)
	if start == 0 || end < start {
		return
	}
	l.failMu.Lock()
	defer l.failMu.Unlock()
	if len(l.failed) >= gtFailedDialCap {
		l.failedTruncated = true
		return
	}
	l.failed = append(l.failed, failedDial{StartNS: start, EndNS: end, Dest: dest})
}

// addSuccess records a successful dial: conn's local address and port, and the
// raw monotonic readings around the connect. dest is the target's index.
func (l *dialLog) addSuccess(conn net.Conn, start, end uint64, dest uint16) {
	l.successes.Add(1)
	ta, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok || start == 0 || end < start {
		l.unrecorded.Add(1)
		return
	}
	ip := ta.IP.To4()
	if ip == nil {
		l.unrecorded.Add(1)
		return
	}
	i := l.next.Add(1) - 1
	if i >= uint64(len(l.recs)) {
		l.unrecorded.Add(1)
		return
	}
	r := &l.recs[i]
	r.StartNS, r.EndNS, r.Port, r.Dest = start, end, uint16(ta.Port), dest
	copy(r.Addr[:], ip)
}

// gtDials is a log's contents after the dials have drained.
type gtDials struct {
	Recs []dialRecord
	Cap  int
	// ConnectCalls is C, the connect(2) calls the dials made.
	ConnectCalls uint64
	Successes    uint64
	Errors       uint64
	Unrecorded   uint64
	// Failed holds the failed dials' windows; FailedTruncated is true when
	// more dials failed than gtFailedDialCap.
	Failed          []failedDial
	FailedTruncated bool
}

// snapshot returns the log's records. Call it only after every dial goroutine
// has returned (the generator's Wait reported drained): the slots are written
// without a lock and the WaitGroup is what orders those writes before this
// read.
func (l *dialLog) snapshot() gtDials {
	n := min(l.next.Load(), uint64(len(l.recs)))
	l.failMu.Lock()
	defer l.failMu.Unlock()
	return gtDials{
		Recs: l.recs[:n], Cap: len(l.recs), ConnectCalls: l.connectCalls.Load(),
		Successes: l.successes.Load(), Errors: l.errs.Load(), Unrecorded: l.unrecorded.Load(),
		Failed: slices.Clone(l.failed), FailedTruncated: l.failedTruncated,
	}
}

// dialCounted dials addr over tcp4 and adds one to calls for every connect(2)
// the dial makes. The count is taken in the dialer's Control hook, which Go
// runs once per kernel connect attempt (a redial included), after socket(2) and
// before connect(2), so it matches what the agent's connect hook sees.
func dialCounted(addr string, timeout time.Duration, calls *atomic.Uint64) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout, Control: func(string, string, syscall.RawConn) error {
		calls.Add(1)
		return nil
	}}
	return d.Dial("tcp4", addr)
}

// dialStamped is dialCounted that also returns the raw CLOCK_MONOTONIC reading
// taken in the Control hook. The reading is therefore before the agent's
// connect hook and as close to it as the dial path allows. It counts in calls
// and in log. The returned reading is that of the last connect attempt.
func dialStamped(addr string, timeout time.Duration, calls *atomic.Uint64, log *dialLog) (net.Conn, uint64, error) {
	var start uint64
	d := net.Dialer{Timeout: timeout, Control: func(string, string, syscall.RawConn) error {
		calls.Add(1)
		if log != nil {
			log.connectCalls.Add(1)
		}
		start = monoNowNS()
		return nil
	}}
	conn, err := d.Dial("tcp4", addr)
	return conn, start, err
}

// measureRecordCost returns the mean nanoseconds of one record's bookkeeping:
// two raw clock reads and the slot write, over n repetitions on a scratch log.
func measureRecordCost(n int) float64 {
	if n < 1 {
		return 0
	}
	l := newDialLog(n)
	conn := scratchConn{}
	t0 := time.Now()
	for i := 0; i < n; i++ {
		s := monoNowNS()
		e := monoNowNS()
		l.addSuccess(conn, s, e, 0)
	}
	return float64(time.Since(t0).Nanoseconds()) / float64(n)
}

// scratchConn is a net.Conn that only has a local address, for calibration.
type scratchConn struct{ net.Conn }

func (scratchConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
}

// recordingInfo describes the cost of recording a run's dials.
func recordingInfo(d gtDials, nsPerRecord float64, runSeconds float64) gtRecording {
	rec := gtRecording{RecordBytes: gtRecordBytes, Records: len(d.Recs), Capacity: d.Cap, NsPerRecord: nsPerRecord}
	if runSeconds > 0 {
		rec.EstimatedCPUPct = nsPerRecord * float64(d.Successes) / (runSeconds * 1e9) * 100
	}
	return rec
}
