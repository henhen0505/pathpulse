package classify

import (
	"fmt"
	"reflect"
	"sort"
	"testing"
)

// shape is the sequence of hook invocations one connection makes.
type shape int

const (
	shapeSuccess         shape = iota // fentry, fexit(0), SYN_SENT->ESTABLISHED, ESTABLISHED->FIN_WAIT1, LAST_ACK->CLOSE
	shapeEarlyError                   // fentry, fexit(-EINVAL): no state events
	shapeInFunctionClose              // fentry, SYN_SENT->CLOSE with sk_err, fexit(-ECONNREFUSED)
)

func (s shape) String() string {
	return [...]string{"success", "early_error", "in_function_close"}[s]
}

// truth is the outcome the connection really had.
func (s shape) truth() Outcome {
	if s == shapeSuccess {
		return Established
	}
	return SetupError
}

// step is one hook invocation made by up to two identical programs.
type step struct {
	kind     string // "fentry", "fexit" or "state"
	old, new uint8
	skErr    int
	ret      int
	progs    int // 1, or 2 for the dual state-change programs
}

func (s shape) steps() []step {
	switch s {
	case shapeSuccess:
		return []step{
			{kind: "fentry", progs: 1},
			{kind: "fexit", ret: 0, progs: 1},
			{kind: "state", old: TCPSynSent, new: TCPEstablished, progs: 2},
			{kind: "state", old: TCPEstablished, new: TCPFinWait1, progs: 2},
			{kind: "state", old: TCPLastAck, new: TCPClose, progs: 2},
		}
	case shapeEarlyError:
		return []step{
			{kind: "fentry", progs: 1},
			{kind: "fexit", ret: -22, progs: 1},
		}
	default:
		return []step{
			{kind: "fentry", progs: 1},
			{kind: "state", old: TCPSynSent, new: TCPClose, skErr: 111, progs: 2},
			{kind: "fexit", ret: -111, progs: 1},
		}
	}
}

func (s shape) bits() int {
	n := 0
	for _, st := range s.steps() {
		n += st.progs
	}
	return n
}

// env says how the second connection relates to the first.
type env struct {
	sameSock, sameTID, sameDest bool
}

func (e env) String() string {
	return fmt.Sprintf("sock=%v tid=%v dest=%v", e.sameSock, e.sameTID, e.sameDest)
}

// play runs one connection's steps against m. mask bit i set skips program
// instance i (in step order). once collapses the dual programs: a transition
// is delivered once if any instance runs.
func play(m *Map, sk *Sock, id int, s shape, mask uint32, tid, dest uint32, once bool) {
	bit := 0
	for _, st := range s.steps() {
		ran := 0
		for p := 0; p < st.progs; p++ {
			if mask&(1<<bit) == 0 {
				ran++
			}
			bit++
		}
		if once && ran > 1 {
			ran = 1
		}
		for ; ran > 0; ran-- {
			switch st.kind {
			case "fentry":
				m.Fentry(sk, id, tid, dest)
			case "fexit":
				m.Fexit(sk, id, tid, dest, st.ret)
			default:
				m.StateChange(sk, id, st.old, st.new, st.skErr)
			}
		}
	}
}

// skipped reports whether the named step's first or only program was skipped,
// for classifying patterns: the step kind and which instance bits it owns.
func stepSkipped(s shape, mask uint32, kind string) bool {
	bit := 0
	for _, st := range s.steps() {
		all := true
		for p := 0; p < st.progs; p++ {
			if mask&(1<<bit) == 0 {
				all = false
			}
			bit++
		}
		if st.kind == kind && all {
			return true
		}
	}
	return false
}

func simulate(s1 shape, m1 uint32, s2 shape, m2 uint32, e env, once bool) *Map {
	m := NewMap()
	sk1 := &Sock{Key: 0x1000}
	play(m, sk1, 1, s1, m1, 100, 10, once)
	sk2 := &Sock{Key: 0x1000}
	if e.sameSock {
		sk2 = sk1
	}
	tid2 := uint32(200)
	if e.sameTID {
		tid2 = 100
	}
	dest2 := uint32(20)
	if e.sameDest {
		dest2 = 10
	}
	play(m, sk2, 2, s2, m2, tid2, dest2, once)
	return m
}

// attribution classifies the events of one simulation.
type attribution struct {
	foreign     bool // an event carries another connection's identity
	misclassify bool // an event with the right identity reports the wrong outcome
}

func attribute(m *Map, s1, s2 shape) attribution {
	var a attribution
	truth := map[int]Outcome{1: s1.truth(), 2: s2.truth()}
	for _, ev := range m.Events {
		if ev.Owner != ev.Trigger {
			a.foreign = true
		}
		if ev.Owner == ev.Trigger && ev.Outcome != truth[ev.Owner] {
			a.misclassify = true
		}
	}
	return a
}

func allEnvs() []env {
	var out []env
	for _, ss := range []bool{true, false} {
		for _, st := range []bool{true, false} {
			for _, sd := range []bool{true, false} {
				out = append(out, env{ss, st, sd})
			}
		}
	}
	return out
}

// TestModelCheckSkipPatterns enumerates every skip pattern of fentry, fexit,
// both state-change programs at establishment, ESTABLISHED to x and close, for
// two connections on one map key, on the same socket and on different sockets,
// with the connections on one thread or two and to one destination or two.
func TestModelCheckSkipPatterns(t *testing.T) {
	shapes := []shape{shapeSuccess, shapeEarlyError, shapeInFunctionClose}

	var patterns int
	type tally struct{ n int }
	foreignByEnv := map[string]*tally{}
	var residualOutsidePin, missBeyondPin []string
	var nPinned, nBothMissed int

	for _, s1 := range shapes {
		for _, s2 := range shapes {
			for m1 := uint32(0); m1 < 1<<s1.bits(); m1++ {
				for m2 := uint32(0); m2 < 1<<s2.bits(); m2++ {
					for _, e := range allEnvs() {
						patterns++
						m := simulate(s1, m1, s2, m2, e, false)
						name := fmt.Sprintf("%v/%b then %v/%b %v", s1, m1, s2, m2, e)

						if r := m.Residual(); r != 0 {
							t.Fatalf("R = %d for %s (counters %+v)", r, name, m.C)
						}
						if m.C.DeleteContended != 0 {
							t.Fatalf("delete_contended = %d for %s", m.C.DeleteContended, name)
						}

						// Each counter and event moves once however many of the
						// two programs run.
						once := simulate(s1, m1, s2, m2, e, true)
						if m.C != once.C || !reflect.DeepEqual(m.Events, once.Events) ||
							!reflect.DeepEqual(m.Entry, once.Entry) {
							t.Fatalf("duplicate processing changed the outcome for %s:\n all programs: %+v %+v\n once:         %+v %+v",
								name, m.C, m.Events, once.C, once.Events)
						}

						a := attribute(m, s1, s2)
						if !a.foreign {
							continue
						}
						key := fmt.Sprintf("sock=%v tid=%v dest=%v", e.sameSock, e.sameTID, e.sameDest)
						if foreignByEnv[key] == nil {
							foreignByEnv[key] = &tally{}
						}
						foreignByEnv[key].n++

						// A foreign identity needs the same socket (a different
						// socket's cookie never matches) and the second
						// connection's fentry skipped.
						if !e.sameSock || !stepSkipped(s2, m2, "fentry") {
							residualOutsidePin = append(residualOutsidePin, name)
							continue
						}
						// The pinned residual: first connection's fexit skipped,
						// second's fentry skipped, one thread, one socket and (the
						// destination check) one destination.
						pinned := stepSkipped(s1, m1, "fexit") && e.sameTID && e.sameDest
						// Found by this check, not by the design: when the first
						// connection's fexit ran, its entry is FEXIT_READY and
						// unclaimed, and any of the second connection's state
						// changes (its fentry skipped) completes it under the first
						// connection's identity, with or without the second
						// fexit. Nothing compares thread or destination there.
						// Every such pattern needs a skipped connect_entry, which
						// is a zero-gated recursion miss.
						bothMissed := !stepSkipped(s1, m1, "fexit")
						switch {
						case pinned:
							nPinned++
						case bothMissed:
							nBothMissed++
						default:
							missBeyondPin = append(missBeyondPin, name)
						}
					}
				}
			}
		}
	}

	var keys []string
	for k := range foreignByEnv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t.Logf("foreign-identity patterns with %s: %d", k, foreignByEnv[k].n)
	}
	t.Logf("%d skip patterns checked; R = 0 and duplicate-safe in all", patterns)
	t.Logf("foreign identity without second fentry skipped on the same socket: %d", len(residualOutsidePin))
	t.Logf("foreign identity, pinned residual (fexit then fentry miss, one thread, one destination): %d", nPinned)
	t.Logf("foreign identity, first connection's fexit ran, entry FEXIT_READY: %d", nBothMissed)
	t.Logf("foreign identity in any other pattern: %d", len(missBeyondPin))
	if len(residualOutsidePin) > 0 {
		t.Errorf("foreign identity possible with the second fentry running or on a different socket, e.g. %s", residualOutsidePin[0])
	}
	if len(missBeyondPin) > 0 {
		t.Errorf("foreign identity outside the known residual classes, e.g. %s", missBeyondPin[0])
	}
	if nPinned == 0 || nBothMissed == 0 {
		t.Errorf("a pinned residual class is no longer reachable (pinned %d, both missed %d); the model changed", nPinned, nBothMissed)
	}
}
