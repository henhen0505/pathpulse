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

// The entry vanishing between the EEXIST update and the lookup moves
// insert_lookup_vanished, and the retry then lands exactly one insert result.
func TestModelInsertLookupVanished(t *testing.T) {
	m := NewMap()
	m.Fentry(&Sock{Key: 1}, 1, 100, 10) // entry left behind
	m.VanishBeforeLookup = true
	m.Fentry(&Sock{Key: 1}, 2, 101, 10)
	if m.C.InsertLookupVanished != 1 {
		t.Errorf("insert_lookup_vanished = %d, want 1", m.C.InsertLookupVanished)
	}
	if m.C.InsertOK != 2 || m.C.InsertFailOther != 0 {
		t.Errorf("insert_ok %d insert_fail_other %d, want 2 and 0", m.C.InsertOK, m.C.InsertFailOther)
	}
	if m.C.StaleReplaced != 0 || m.C.DeleteOK != 0 {
		t.Errorf("counters %+v: the vanished entry is not an eviction of this call", m.C)
	}
	if m.Entry == nil || m.Entry.Owner != 2 {
		t.Errorf("entry %+v, want the new connect's", m.Entry)
	}
	if m.VanishBeforeLookup {
		t.Error("the hook stays armed after it fired")
	}
}

// A repair connect is not tracked: it moves only connect_repair_skipped on a
// clean key, and its fexit miss counts nothing.
func TestModelRepairConnectIsUntracked(t *testing.T) {
	m := NewMap()
	sk := &Sock{Key: 1, Repair: true}
	m.Fentry(sk, 1, 100, 10)
	m.Fexit(sk, 1, 100, 10, 0)
	m.StateChange(sk, 1, TCPSynSent, TCPEstablished, 0)
	m.StateChange(sk, 1, TCPEstablished, TCPClose, 0)
	want := Counters{ConnectRepairSkipped: 1}
	if m.C != want || m.Entry != nil || len(m.Events) != 0 {
		t.Fatalf("counters %+v entry %v events %v, want only connect_repair_skipped", m.C, m.Entry, m.Events)
	}
}

// A repair connect still clears an entry left at its key, and counts the
// eviction by who owned it.
func TestModelRepairConnectEvictsStaleEntry(t *testing.T) {
	m := NewMap()
	m.Fentry(&Sock{Key: 1}, 1, 100, 10) // foreign entry
	m.Fentry(&Sock{Key: 1, Repair: true}, 2, 101, 10)
	if m.Entry != nil || m.C.StaleReplaced != 1 || m.C.StaleReplacedSameSocket != 0 || m.C.StaleOutcomeLost != 1 {
		t.Fatalf("entry %v counters %+v, want one foreign eviction", m.Entry, m.C)
	}
	if m.C.FentryEntered != 1 || m.C.InsertOK != 1 {
		t.Errorf("counters %+v, the repair connect must not enter fentry or insert", m.C)
	}

	m = NewMap()
	sk := &Sock{Key: 1}
	m.Fentry(sk, 1, 100, 10)
	sk.Repair = true
	m.Fentry(sk, 2, 101, 10)
	if m.Entry != nil || m.C.StaleReplaced != 1 || m.C.StaleReplacedSameSocket != 1 {
		t.Errorf("entry %v counters %+v, want one same-socket eviction", m.Entry, m.C)
	}
	if m.Residual() != 0 {
		t.Errorf("residual %d, want 0", m.Residual())
	}
}

// Evictions count only when the call won the delete claim. A stuck claim
// leaves the entry, counts delete_contended, and fails the new insert.
func TestModelEvictionIsWinOnly(t *testing.T) {
	stuck := func() *Map {
		m := NewMap()
		m.Fentry(&Sock{Key: 1}, 1, 100, 10)
		m.Entry.State |= DeleteClaimed
		return m
	}

	m := stuck()
	m.Fentry(&Sock{Key: 1}, 2, 101, 10)
	if m.C.StaleReplaced != 0 || m.C.StaleReplacedSameSocket != 0 || m.C.DeleteContended != 1 || m.C.DeleteOK != 0 {
		t.Errorf("normal connect: counters %+v, want only delete_contended", m.C)
	}
	if m.C.InsertFailOther != 1 || m.C.InsertOK != 1 || m.Entry == nil || m.Entry.Owner != 1 {
		t.Errorf("normal connect: counters %+v entry %+v, want the insert refused", m.C, m.Entry)
	}

	m = stuck()
	m.Fentry(&Sock{Key: 1, Repair: true}, 2, 101, 10)
	if m.C.StaleReplaced != 0 || m.C.DeleteContended != 1 || m.Entry == nil {
		t.Errorf("repair connect: counters %+v entry %v, want only delete_contended", m.C, m.Entry)
	}

	// Same-socket fexit stale: the stuck entry is not counted again.
	m = NewMap()
	sk := &Sock{Key: 1}
	m.Fentry(sk, 1, 100, 10)
	m.Entry.State |= DeleteClaimed
	m.Fexit(sk, 1, 999, 10, 0) // different tid: stale
	if m.C.FexitStaleSameSocket != 0 || m.C.DeleteContended != 1 {
		t.Errorf("fexit stale: counters %+v, want only delete_contended", m.C)
	}
}
