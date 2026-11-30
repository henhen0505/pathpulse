package classify

// This file is the pure-Go model of the BPF programs' per-socket state
// machine: the metadata map keyed by socket pointer, cookie ownership, the one
// discard path, eviction of a stale entry, establishment inference, the
// winner-only close handling, the same-socket fexit checks, the LISTEN
// discard and the repair-mode filter. The hooks mirror connect.bpf.c statement for statement, so a model
// check over skip patterns says something about the C. It proves the design,
// not the compiled program: model/implementation parity rests on the
// privileged tests.

// TCP states, as the kernel numbers them. They are not ordered: SYN_SENT is 2
// and ESTABLISHED is 1, so "ESTABLISHED or later" is a set, never a comparison.
const (
	TCPEstablished uint8 = 1
	TCPSynSent     uint8 = 2
	TCPSynRecv     uint8 = 3
	TCPFinWait1    uint8 = 4
	TCPFinWait2    uint8 = 5
	TCPTimeWait    uint8 = 6
	TCPClose       uint8 = 7
	TCPCloseWait   uint8 = 8
	TCPLastAck     uint8 = 9
	TCPListen      uint8 = 10
	TCPClosing     uint8 = 11
)

const establishedOrLaterMask = 1<<TCPEstablished | 1<<TCPFinWait1 | 1<<TCPFinWait2 |
	1<<TCPClosing | 1<<TCPTimeWait | 1<<TCPCloseWait | 1<<TCPLastAck

// EstablishedOrLater reports whether a socket leaving state s must have been
// established, so an unobserved SYN_SENT to ESTABLISHED transition can be
// inferred.
func EstablishedOrLater(s uint8) bool {
	return s < 32 && establishedOrLaterMask&(1<<s) != 0
}

// OldStateBucket names the class of an outcome's old_state for the agent's
// per-class counters: "none" (0, observed at connect exit), "syn_sent" (seen
// at the handshake), "inferred" (an ESTABLISHED-or-later state, so the
// handshake transition was skipped) or "other".
func OldStateBucket(old uint8) string {
	switch {
	case old == 0:
		return "none"
	case old == TCPSynSent:
		return "syn_sent"
	case EstablishedOrLater(old):
		return "inferred"
	default:
		return "other"
	}
}

// ConsistentOutcome reports whether a connection outcome event can have been
// produced by the hooks, given its outcome name and old_state. A false result
// means the kernel side and this model disagree about what is possible, and is
// counted rather than hidden.
//
// Established comes only from a state change out of SYN_SENT or an
// ESTABLISHED-or-later state (inferred): connect exit rejects a same-socket
// entry that is already established, so it never emits one. Close errors and
// canceled connects come only from a state change, so never carry old_state 0.
func ConsistentOutcome(outcome string, oldState uint8) bool {
	switch outcome {
	case "established":
		return oldState == TCPSynSent || EstablishedOrLater(oldState)
	case "close_error", "unknown_canceled":
		return oldState != 0
	case "setup_error":
		return true
	default:
		// internal_inconsistency, or a name this model does not know.
		return false
	}
}

// Sock is a model socket. Key is the socket pointer the map is keyed by;
// Cookie is 0 until the fentry hook generates one. Repair is the socket's
// TCP_REPAIR bit: a repair connect sends no SYN and is left untracked.
type Sock struct {
	Key    uint64
	Cookie uint64
	Repair bool
}

// Entry is one metadata map value. Owner is test bookkeeping, not part of the
// kernel struct: the connection whose fentry created the entry.
type Entry struct {
	State    StateWord
	Cookie   uint64
	Owner    int
	TID      uint32
	Dest     uint32
	FexitRet int
}

// Counters mirrors the kernel stats the conservation check uses.
type Counters struct {
	FentryEntered           uint64
	StartedEmitted          uint64
	InsertOK                uint64
	StaleReplaced           uint64
	StaleReplacedSameSocket uint64
	StaleMismatchFexit      uint64
	StaleMismatchStateChg   uint64
	StaleOutcomeLost        uint64
	FexitStaleSameSocket    uint64
	FexitSkipEvidence       uint64
	EstablishedInferred     uint64
	MetadataMissFexit       uint64
	OutcomeEmitted          uint64
	DeleteOK                uint64
	DeleteContended         uint64
	ListenDiscard           uint64
	ConnectRepairSkipped    uint64
	InsertLookupVanished    uint64
	InsertFailOther         uint64
}

// Emitted is one connection outcome event. Owner is the entry's creator, the
// identity the event carries; Trigger is the connection whose hook produced it.
type Emitted struct {
	Owner    int
	Trigger  int
	Outcome  Outcome
	OldState uint8
	NewState uint8
}

// Map is the model of the connections map, the stats and the ring for one key.
type Map struct {
	Entry  *Entry
	C      Counters
	Events []Emitted

	// VanishBeforeLookup is a test hook: the next insert that meets an
	// existing entry finds it gone at the lookup, as if another CPU had
	// deleted it between the EEXIST update and the lookup.
	VanishBeforeLookup bool

	nextCookie uint64
}

// NewMap returns an empty model.
func NewMap() *Map { return &Map{nextCookie: 1} }

// owns mirrors owns() in connect.bpf.c: a socket that never generated a cookie
// reads 0 and never matches.
func owns(sk *Sock, e *Entry) bool {
	return sk.Cookie != 0 && sk.Cookie == e.Cookie
}

// Discard mirrors discard(): the only delete path. It is winner-only; a second
// call for an entry already being deleted counts delete_contended and returns
// false. It returns true when this call won the delete claim.
func (m *Map) Discard(e *Entry) bool {
	prev := e.State
	e.State |= DeleteClaimed
	if prev.Has(DeleteClaimed) {
		m.C.DeleteContended++
		return false
	}
	if !prev.Has(OutcomeClaimed) {
		m.C.StaleOutcomeLost++
	}
	if !prev.Has(FexitReady) {
		m.C.FexitSkipEvidence++
	}
	if m.Entry == e {
		m.Entry = nil
	}
	m.C.DeleteOK++
	return true
}

// evictStale mirrors evict_stale(). sameSocket is decided by the caller from
// the old entry before the call. It counts only when Discard won the claim.
func (m *Map) evictStale(old *Entry, sameSocket bool) bool {
	if !m.Discard(old) {
		return false
	}
	m.C.StaleReplaced++
	if sameSocket {
		m.C.StaleReplacedSameSocket++
	}
	return true
}

// insert mirrors insert_entry(): a NOEXIST update, and on EEXIST an eviction
// of the old entry and one retry. A claim that is stuck leaves the old entry
// in place, so the retry fails.
func (m *Map) insert(fresh *Entry) {
	if m.Entry == nil {
		m.Entry = fresh
		m.C.InsertOK++
		return
	}
	if m.VanishBeforeLookup {
		m.VanishBeforeLookup = false
		m.Entry = nil
	}
	old := m.Entry
	if old == nil {
		m.C.InsertLookupVanished++
		m.Entry = fresh
		m.C.InsertOK++
		return
	}
	m.evictStale(old, old.Cookie == fresh.Cookie)
	if m.Entry != nil {
		m.C.InsertFailOther++
		return
	}
	m.Entry = fresh
	m.C.InsertOK++
}

// tryEmit mirrors try_emit_outcome(), without the recycle path (the model has
// no concurrency). It never deletes.
func (m *Map) tryEmit(e *Entry, trigger int, oldState, newState uint8) {
	outcome := Classify(e.State, errnoOf(e))
	if outcome == None {
		return
	}
	if !e.State.TryClaim() {
		return
	}
	m.Events = append(m.Events, Emitted{
		Owner: e.Owner, Trigger: trigger, Outcome: outcome,
		OldState: oldState, NewState: newState,
	})
	m.C.OutcomeEmitted++
	e.State.MarkDone()
}

func errnoOf(e *Entry) uint32 {
	if e.FexitRet < 0 {
		return uint32(-e.FexitRet)
	}
	return 0
}

// Fentry mirrors pathpulse_connect_entry for an AF_INET TCP socket. owner,
// tid and dest identify the connect call. A repair connect evicts whatever
// entry is at its key and returns before FentryEntered: it is not tracked.
func (m *Map) Fentry(sk *Sock, owner int, tid, dest uint32) {
	if sk.Repair {
		m.C.ConnectRepairSkipped++
		if old := m.Entry; old != nil {
			m.evictStale(old, owns(sk, old))
		}
		return
	}
	m.C.FentryEntered++
	if sk.Cookie == 0 {
		sk.Cookie = m.nextCookie // the helper generates one
		m.nextCookie++
	}
	fresh := &Entry{Cookie: sk.Cookie, Owner: owner, TID: tid, Dest: dest}

	m.insert(fresh)
	m.C.StartedEmitted++
}

// Fexit mirrors pathpulse_connect_exit.
func (m *Map) Fexit(sk *Sock, trigger int, tid, dest uint32, ret int) {
	e := m.Entry
	if e == nil {
		if !sk.Repair {
			m.C.MetadataMissFexit++
		}
		return
	}
	if !owns(sk, e) {
		m.C.StaleMismatchFexit++
		m.Discard(e)
		return
	}
	st := e.State
	if tid != e.TID || st.Has(FexitReady) || st.Has(EstablishedReady) ||
		(st.Has(CloseReady) && ret >= 0) || dest != e.Dest {
		if m.Discard(e) {
			m.C.FexitStaleSameSocket++
		}
		return
	}
	e.FexitRet = ret
	switch {
	case ret < 0:
		e.State |= FexitReady | FexitNegative
	case ret > 0:
		e.State |= FexitReady | FexitPositive
	default:
		e.State |= FexitReady
	}
	m.tryEmit(e, trigger, 0, 0)
	if ret != 0 && m.Entry == e {
		m.Discard(e)
	}
}

// StateChange mirrors the body shared by the two state-change programs. It is
// idempotent per transition: a second call for the same transition finds the
// entry gone or its flags set and moves nothing, which is what lets both
// programs run without double counting.
func (m *Map) StateChange(sk *Sock, trigger int, oldState, newState uint8, skErr int) {
	if newState != TCPClose && newState != TCPListen &&
		!(oldState == TCPSynSent && newState == TCPEstablished) &&
		oldState != TCPEstablished {
		return
	}
	e := m.Entry
	if e == nil {
		return
	}
	if newState == TCPListen {
		m.C.ListenDiscard++
		m.Discard(e)
		return
	}
	if !owns(sk, e) {
		m.C.StaleMismatchStateChg++
		m.Discard(e)
		return
	}

	if oldState == TCPSynSent && newState == TCPEstablished {
		e.State |= EstablishedReady
	} else if EstablishedOrLater(oldState) {
		prev := e.State
		e.State |= EstablishedReady
		if !prev.Has(EstablishedReady) {
			m.C.EstablishedInferred++
		}
	}

	if newState == TCPClose {
		if skErr > 0 && e.FexitRet >= 0 {
			e.FexitRet = -skErr
		}
		e.State |= CloseReady
	}

	m.tryEmit(e, trigger, oldState, newState)

	if newState == TCPClose && (e.State.Has(FexitReady) || e.State.Has(EstablishedReady)) {
		m.Discard(e)
	}
}

// Unclaimed returns U: live entries whose outcome was never claimed.
func (m *Map) Unclaimed() uint64 {
	if m.Entry != nil && !m.Entry.State.Has(OutcomeClaimed) {
		return 1
	}
	return 0
}

// Residual returns R = fentry runs - outcomes emitted - outcomes lost to a
// discard - U. It is 0 when every fentry run's outcome is accounted for.
// Capacity failures and ring drops do not occur in the model.
func (m *Map) Residual() int64 {
	return int64(m.C.FentryEntered) - int64(m.C.OutcomeEmitted) -
		int64(m.C.StaleOutcomeLost) - int64(m.Unclaimed())
}
