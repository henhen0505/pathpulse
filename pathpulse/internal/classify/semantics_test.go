package classify

import "testing"

func TestEstablishedOrLaterIsASet(t *testing.T) {
	in := map[uint8]bool{
		TCPEstablished: true, TCPFinWait1: true, TCPFinWait2: true, TCPClosing: true,
		TCPTimeWait: true, TCPCloseWait: true, TCPLastAck: true,
	}
	for s := uint8(0); s < 40; s++ {
		if got := EstablishedOrLater(s); got != in[s] {
			t.Errorf("EstablishedOrLater(%d) = %v, want %v", s, got, in[s])
		}
	}
}

func TestOldStateBucket(t *testing.T) {
	cases := map[uint8]string{
		0: "none", TCPSynSent: "syn_sent", TCPEstablished: "inferred", TCPLastAck: "inferred",
		TCPSynRecv: "other", TCPClose: "other", TCPListen: "other", 99: "other",
	}
	for old, want := range cases {
		if got := OldStateBucket(old); got != want {
			t.Errorf("OldStateBucket(%d) = %q, want %q", old, got, want)
		}
	}
}

func TestConsistentOutcome(t *testing.T) {
	cases := []struct {
		outcome string
		old     uint8
		want    bool
	}{
		{"established", TCPSynSent, true},
		{"established", TCPFinWait1, true},
		{"established", 0, false},
		{"established", TCPClose, false},
		{"setup_error", 0, true},
		{"close_error", TCPSynSent, true},
		{"unknown_canceled", TCPLastAck, true},
		{"close_error", 0, false},
		{"internal_inconsistency", 0, false},
		{"", 0, false},
	}
	for _, c := range cases {
		if got := ConsistentOutcome(c.outcome, c.old); got != c.want {
			t.Errorf("ConsistentOutcome(%q, %d) = %v, want %v", c.outcome, c.old, got, c.want)
		}
	}
}

func TestModelCleanLifecycle(t *testing.T) {
	m := NewMap()
	sk := &Sock{Key: 1}
	play(m, sk, 1, shapeSuccess, 0, 100, 10, false)
	if m.Entry != nil {
		t.Fatal("entry left after a full lifecycle")
	}
	if len(m.Events) != 1 || m.Events[0].Outcome != Established || m.Events[0].OldState != TCPSynSent {
		t.Fatalf("events %+v, want one established from SYN_SENT", m.Events)
	}
	if m.C.EstablishedInferred != 0 || m.C.StaleOutcomeLost != 0 || m.Residual() != 0 {
		t.Errorf("counters %+v residual %d", m.C, m.Residual())
	}
}

// Skipping the SYN_SENT transition leaves the outcome to be inferred from the
// next one, with an old_state that is not SYN_SENT.
func TestModelInfersEstablished(t *testing.T) {
	m := NewMap()
	sk := &Sock{Key: 1}
	// Skip both programs at establishment (bits 2 and 3).
	play(m, sk, 1, shapeSuccess, 1<<2|1<<3, 100, 10, false)
	if len(m.Events) != 1 {
		t.Fatalf("events %+v, want one", m.Events)
	}
	ev := m.Events[0]
	if ev.Outcome != Established || ev.OldState != TCPEstablished {
		t.Errorf("event %+v, want established inferred from ESTABLISHED", ev)
	}
	if m.C.EstablishedInferred != 1 {
		t.Errorf("established_inferred = %d, want 1", m.C.EstablishedInferred)
	}
}

func TestModelListenDiscardsEntry(t *testing.T) {
	m := NewMap()
	sk := &Sock{Key: 1}
	m.Fentry(sk, 1, 100, 10)
	m.Fexit(sk, 1, 100, 10, 0)
	m.StateChange(sk, 1, TCPClose, TCPListen, 0)
	if m.Entry != nil || m.C.ListenDiscard != 1 || m.C.DeleteOK != 1 {
		t.Fatalf("entry %v counters %+v, want the entry discarded once", m.Entry, m.C)
	}
	if m.C.StaleOutcomeLost != 1 || m.Residual() != 0 {
		t.Errorf("stale_outcome_lost %d residual %d, want 1 and 0", m.C.StaleOutcomeLost, m.Residual())
	}
}

func TestModelDifferentSocketNeverInherits(t *testing.T) {
	m := NewMap()
	m.Fentry(&Sock{Key: 1}, 1, 100, 10) // entry left behind
	other := &Sock{Key: 1}              // new socket, same pointer, no cookie yet
	m.Fexit(other, 2, 100, 10, 0)
	if m.Entry != nil || m.C.StaleMismatchFexit != 1 {
		t.Fatalf("entry %v counters %+v, want the entry discarded on cookie mismatch", m.Entry, m.C)
	}
	if len(m.Events) != 0 {
		t.Errorf("events %+v, want none", m.Events)
	}
}
