package main

// Generator ground truth: the bench checks the agent's attribution against
// the generator's own records of what it dialed.
//
// Each successful dial leaves a dialRecord: the local source address and port,
// and raw CLOCK_MONOTONIC readings taken just before connect(2) and just after
// it returns. C is the number of connect(2) calls the dialer made, counted in
// its Control hook, and S the dials that succeeded. The agent's live stream
// carries, for every event, the kernel time the connect started
// (observed_at_ns for a started event, connect_start_ns for an outcome or
// retransmit).
//
// A started event is emitted before the socket has a source address, so it has
// none (0.0.0.0:0) and is never joined by source. It is linked to its outcome
// and retransmits by (tid, connect start): the started event's observed_at_ns
// is the connect_start_ns every later event of that connect carries. Outcomes
// and retransmits carry the real source, so an established outcome is joined
// to the dial with the same source address and port whose [start, end] window
// contains its connect start and whose destination it carries. Source ports are
// reused, so the time window is part of the key.
//
// Every connect call ends in one of four ways: a started event and an outcome
// (P), a started event alone (W), an outcome alone (V), or neither (Z), so
// C = P + W + V + Z. Whether W, V and Z are covered by counted losses is
// decided by the agent-gate mapper (gtCompleteness), not here.
//
// Checks, all recorded and none gated here:
//
//	misattribution   an event under another comm, tgid or destination than the
//	                 generator's that joins a generator dial, a generator event
//	                 to an unexpected destination, a started event and its
//	                 outcome that disagree, or an established outcome that joins
//	                 no dial
//	one-to-one       at most one outcome per started event and per dial, one
//	                 started event per (tid, start), and exactly one dial per
//	                 event
//	misclassified    a close_error or unknown_canceled outcome that joins a
//	                 successful dial, or an outcome the generator cannot cause
//	overcounts       more connects accounted for than the generator made
//
// The tgid comparison is only valid when this process's pid is the kernel's
// tgid, which holds only in the initial PID namespace (a single-level NSpid is
// not enough: WSL shows one level and still differs from the kernel). Outside
// it the tgid check is skipped, the result is inputs missing (pid_namespace),
// and an event-against-event cross-check is recorded as a diagnostic.

import (
	"cmp"
	"net/netip"
	"os"
	"slices"
)

// initPIDNamespace is the /proc/self/ns/pid link of the kernel's init_pid_ns.
const initPIDNamespace = "pid:[4026531836]"

// readPIDNamespaceLink reads the pid namespace link; tests replace it.
var readPIDNamespaceLink = func() (string, error) { return os.Readlink("/proc/self/ns/pid") }

// Ground-truth statuses. inputs_missing means a precondition for a clean
// reading failed; fail means a check failed.
const (
	gtPass          = "pass"
	gtFail          = "fail"
	gtInputsMissing = "inputs_missing"
)

// Reasons a ground-truth result has missing inputs.
const (
	gtMissPIDNamespace    = "pid_namespace"
	gtMissNoSocket        = "no_daemon_socket"
	gtMissStream          = "stream_error"
	gtMissNotQuiet        = "stream_not_quiet"
	gtMissDecode          = "stream_decode_errors"
	gtMissDrops           = "subscriber_drops_nonzero"
	gtMissDropsRead       = "subscriber_drops_unreadable"
	gtMissDialTruncated   = "dial_records_truncated"
	gtMissFailedTrunc     = "failed_dial_records_truncated"
	gtMissCountsInconsist = "generator_counts_inconsistent"
	gtMissEventTrunc      = "events_truncated"
	gtMissNotDrained      = "generator_not_drained"
	gtMissLossesUnread    = "counted_losses_unavailable"
	gtMissNoLoad          = "no_load"
	gtMissUnknownKind     = "unknown_event_kind"
	gtMissForeignTraffic  = "foreign_traffic_to_target"
)

// Check names in groundTruthResult.Failures.
const (
	gtFailMisattribution            = "misattribution"
	gtFailMisclass                  = "misclassification"
	gtFailOneToOne                  = "one_to_one"
	gtFailAttemptOvercount          = "attempt_overcount"
	gtFailFailedAttemptOvercount    = "failed_attempt_overcount"
	gtFailEstablishedAfterDialError = "established_after_dial_error"
)

const (
	gtExampleCap  = 10
	gtRecordBytes = 24 // sizeof(dialRecord)
)

const (
	gtKindStarted uint8 = iota + 1
	gtKindOutcome
	gtKindRetransmit
)

// Outcomes the generator can cause. Any other outcome string is not one.
const (
	gtOutcomeEstablished     = "established"
	gtOutcomeSetupError      = "setup_error"
	gtOutcomeCloseError      = "close_error"
	gtOutcomeUnknownCanceled = "unknown_canceled"
	tcpSynSentState          = 2
)

// pid namespace statuses.
const (
	pidNSInit       = "init"
	pidNSNotInit    = "not_init"
	pidNSUnreadable = "unreadable"
)

// pidNSCheck is whether this process's pid is the kernel's tgid.
type pidNSCheck struct {
	Status    string `json:"status"`
	Namespace string `json:"namespace,omitempty"`
	Error     string `json:"error,omitempty"`
}

// tgidUsable is true when os.Getpid() equals the tgid the kernel reports.
func (p pidNSCheck) tgidUsable() bool { return p.Status == pidNSInit }

// checkPIDNamespace compares /proc/self/ns/pid with init_pid_ns.
func checkPIDNamespace(readlink func() (string, error)) pidNSCheck {
	ns, err := readlink()
	switch {
	case err != nil:
		return pidNSCheck{Status: pidNSUnreadable, Error: err.Error()}
	case ns == initPIDNamespace:
		return pidNSCheck{Status: pidNSInit, Namespace: ns}
	default:
		return pidNSCheck{Status: pidNSNotInit, Namespace: ns}
	}
}

// gtEndpoint is an IPv4 address and port.
type gtEndpoint struct {
	Addr [4]byte
	Port uint16
}

func (e gtEndpoint) String() string {
	return netip.AddrPortFrom(netip.AddrFrom4(e.Addr), e.Port).String()
}

func endpointOf(ap netip.AddrPort) gtEndpoint {
	if !ap.Addr().Is4() {
		return gtEndpoint{Port: ap.Port()}
	}
	return gtEndpoint{Addr: ap.Addr().As4(), Port: ap.Port()}
}

// dialRecord is one successful generator dial. Failed dials have no local
// port; their windows are kept separately (failedDial).
type dialRecord struct {
	StartNS uint64 // CLOCK_MONOTONIC just before connect(2)
	EndNS   uint64 // CLOCK_MONOTONIC after the dial returned
	Addr    [4]byte
	Port    uint16
	Dest    uint16 // index into the target list
}

// gtEvent is one live-stream event, reduced to what the join needs.
type gtEvent struct {
	StartNS  uint64 // observed_at_ns for started, connect_start_ns otherwise
	TGID     uint32
	TID      uint32
	Src, Dst gtEndpoint
	Comm     uint16 // index into the string table
	Outcome  uint16 // index into the string table; 0 is ""
	Kind     uint8
	OldState uint8
}

// gtStrings interns the comm and outcome strings of a stream.
type gtStrings struct {
	idx  map[string]uint16
	list []string
}

func newGTStrings() *gtStrings {
	return &gtStrings{idx: map[string]uint16{"": 0}, list: []string{""}}
}

func (s *gtStrings) id(v string) uint16 {
	if i, ok := s.idx[v]; ok {
		return i
	}
	if len(s.list) >= 1<<16-1 {
		return uint16(1<<16 - 1) // overflow bucket, never named
	}
	i := uint16(len(s.list))
	s.idx[v] = i
	s.list = append(s.list, v)
	return i
}

func (s *gtStrings) name(i uint16) string {
	if int(i) < len(s.list) {
		return s.list[i]
	}
	return "?"
}

// gtExample is one flagged event, for the report's capped example lists.
type gtExample struct {
	Reason      string `json:"reason"`
	Kind        string `json:"kind"`
	Command     string `json:"command"`
	Outcome     string `json:"outcome,omitempty"`
	TGID        uint32 `json:"tgid"`
	TID         uint32 `json:"tid"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	StartNS     uint64 `json:"start_ns"`
}

var gtKindNames = map[uint8]string{gtKindStarted: "connect_started", gtKindOutcome: "connect_outcome", gtKindRetransmit: "retransmit"}

// gtCrossCheck is the event-against-event diagnostic: among the generator's
// events (its comm, to a target), how many carry a tgid other than the most
// common one. It needs no pid-namespace assumption.
type gtCrossCheck struct {
	Events      uint64 `json:"events"`
	ModalTGID   uint32 `json:"modal_tgid"`
	Disagreeing uint64 `json:"disagreeing"`
}

// gtJoin is the outcome of joining a stream to the dial records.
type gtJoin struct {
	Events            uint64 `json:"events_evaluated"`
	EventsIgnored     uint64 `json:"events_ignored_other_traffic"`
	EventsUnknownKind uint64 `json:"events_unknown_kind"`

	// StartedEvents is N_started, the generator's started events to a target.
	// StartedLinked is P, those with at least one outcome; StartedUnlinked is W,
	// the rest. OutcomesUnlinked is V, generator outcomes with no started event.
	// NeitherEvent is Z = C - N_started - V, the connects with no event at all;
	// it is negative when more events were seen than connects made.
	StartedEvents    uint64 `json:"started_events"`
	StartedLinked    uint64 `json:"started_with_outcome"`
	StartedUnlinked  uint64 `json:"started_without_outcome"`
	OutcomesUnlinked uint64 `json:"outcomes_without_started"`
	NeitherEvent     int64  `json:"connects_with_neither_event"`
	// EstablishedMatchedDial is M_E, the dials with an established outcome.
	EstablishedMatchedDial uint64 `json:"dials_with_established_outcome"`
	// SetupErrors is N_SE, setup_error outcomes. PostConnectFailures is N_PF,
	// close_error and unknown_canceled outcomes that join no successful dial:
	// dials that failed after connect(2) returned and so have no record.
	SetupErrors         uint64 `json:"setup_error_outcomes"`
	PostConnectFailures uint64 `json:"post_connect_failure_outcomes"`
	// UnmatchedEstablished counts established outcomes that join no dial while
	// dial records were dropped, no more than the dials unrecorded.
	// EstablishedAfterDialError counts those that join no dial while Go reported
	// a dial error: linked to a started event no other outcome shares, started
	// inside the window of a failed dial to the same destination (one failed
	// dial each), and few enough that the failed connects can account for them.
	// The kernel established a dial Go reported as failed.
	// EstablishedUnchecked is the candidates for that label left unjudged
	// because the failed dials' windows were not all kept.
	UnmatchedEstablished      uint64 `json:"unmatched_established"`
	EstablishedAfterDialError uint64 `json:"established_after_dial_error"`
	EstablishedUnchecked      uint64 `json:"established_after_dial_error_unchecked"`
	// ForeignTraffic counts events of another identity to a target that join no
	// dial.
	ForeignTraffic uint64 `json:"foreign_traffic_to_target"`
	// Events of the generator's identity to the daemon's own HTTP endpoint are
	// the bench's polling, not dials, and are left out of every count above.
	ExcludedStarted     uint64 `json:"excluded_started"`
	ExcludedOutcomes    uint64 `json:"excluded_outcomes"`
	ExcludedRetransmits uint64 `json:"excluded_retransmits"`
	RetransmitsLinked   uint64 `json:"retransmits_linked"`
	RetransmitsUnlinked uint64 `json:"retransmits_unlinked"`

	Misattributed          uint64            `json:"misattributed"`
	MisattributedByReason  map[string]uint64 `json:"misattributed_by_reason"`
	MisattributedExamples  []gtExample       `json:"misattributed_examples"`
	Misclassified          uint64            `json:"misclassified"`
	MisclassifiedByOutcome map[string]uint64 `json:"misclassified_by_outcome"`
	MisclassifiedExamples  []gtExample       `json:"misclassified_examples"`
	OneToOneViolations     uint64            `json:"one_to_one_violations"`
	OneToOneByReason       map[string]uint64 `json:"one_to_one_by_reason"`
	OneToOneExamples       []gtExample       `json:"one_to_one_examples"`

	// EstablishedNotFromSynSent is a diagnostic: matched established outcomes
	// whose old_state is not SYN_SENT (established_inferred).
	EstablishedNotFromSynSent uint64       `json:"established_not_from_syn_sent"`
	CrossCheck                gtCrossCheck `json:"cross_check"`
}

type gtJoinInput struct {
	Dials []dialRecord
	// Failed is the windows of the failed dials, and FailedTruncated whether
	// more failed than were kept.
	Failed          []failedDial
	FailedTruncated bool
	Events          []gtEvent
	Strings         *gtStrings
	Targets         []gtEndpoint
	GenComm         string
	GenTGID         uint32
	// TGIDCheckable is true when GenTGID is the kernel's tgid.
	TGIDCheckable bool
	// Daemon is the daemon's HTTP endpoint, which the bench polls from this
	// process; nil when it is not known.
	Daemon *gtEndpoint
	// ConnectCalls is C, Successes is S and BenchConnects is K, the connects the
	// bench's own HTTP client made. DialErrors is the generator's failed dials
	// and Unrecorded its successes with no usable record.
	ConnectCalls  uint64
	Successes     uint64
	BenchConnects uint64
	DialErrors    uint64
	Unrecorded    uint64
}

func dialKey(a [4]byte, p uint16) uint64 {
	return uint64(a[0])<<40 | uint64(a[1])<<32 | uint64(a[2])<<24 | uint64(a[3])<<16 | uint64(p)
}

// gtLink is one entry of the started-event index: the key (tid, connect start)
// every later event of the connect carries, and where the started event is.
type gtLink struct {
	TS  uint64
	TID uint32
	Idx int32
}

func cmpLink(a, b gtLink) int {
	return cmp.Or(cmp.Compare(a.TID, b.TID), cmp.Compare(a.TS, b.TS), cmp.Compare(a.Idx, b.Idx))
}

// Event classes, set once per event in the first pass.
const (
	evOther         uint8 = iota // ignored: unrelated traffic, the daemon endpoint, or an unknown kind
	evGenTarget                  // the generator's identity, to a target
	evGenElsewhere               // the generator's identity, to a destination that is not a target
	evForeignTarget              // another identity, to a target
)

// joinGroundTruth joins the stream to the dials and counts what the checks and
// the completeness check need. It is pure. See the comment at the top of the
// file for the model.
func joinGroundTruth(in gtJoinInput) gtJoin {
	j := gtJoin{
		MisattributedByReason:  map[string]uint64{},
		MisattributedExamples:  []gtExample{},
		MisclassifiedByOutcome: map[string]uint64{},
		MisclassifiedExamples:  []gtExample{},
		OneToOneByReason:       map[string]uint64{},
		OneToOneExamples:       []gtExample{},
	}
	byKey := make(map[uint64][]int32, len(in.Dials)/4+1)
	for i := range in.Dials {
		k := dialKey(in.Dials[i].Addr, in.Dials[i].Port)
		byKey[k] = append(byKey[k], int32(i))
	}
	for _, s := range byKey {
		slices.SortFunc(s, func(a, b int32) int { return cmp.Compare(in.Dials[a].StartNS, in.Dials[b].StartNS) })
	}
	targetSet := make(map[gtEndpoint]struct{}, len(in.Targets))
	for _, t := range in.Targets {
		targetSet[t] = struct{}{}
	}
	// A comm that never appears on the stream has no id, so nothing is the
	// generator's by comm.
	genComm, haveGenComm := in.Strings.idx[in.GenComm]

	bump := func(c *uint8) {
		if *c < 255 {
			*c++
		}
	}
	example := func(list *[]gtExample, reason string, ev *gtEvent) {
		if len(*list) >= gtExampleCap {
			return
		}
		*list = append(*list, gtExample{
			Reason: reason, Kind: gtKindNames[ev.Kind], Command: in.Strings.name(ev.Comm),
			Outcome: in.Strings.name(ev.Outcome), TGID: ev.TGID, TID: ev.TID,
			Source: ev.Src.String(), Destination: ev.Dst.String(), StartNS: ev.StartNS,
		})
	}
	oneToOne := func(reason string, ev *gtEvent) {
		j.OneToOneViolations++
		j.OneToOneByReason[reason]++
		example(&j.OneToOneExamples, reason, ev)
	}
	// misattribute flags event ei. The event is counted once in Misattributed
	// however many reasons it collects; each reason is counted in the map.
	counted := make([]bool, len(in.Events))
	misattribute := func(ei int, reasons ...string) {
		if !counted[ei] {
			counted[ei] = true
			j.Misattributed++
		}
		for _, r := range reasons {
			j.MisattributedByReason[r]++
			example(&j.MisattributedExamples, r, &in.Events[ei])
		}
	}
	misclassify := func(reason, outcome string, ev *gtEvent) {
		j.Misclassified++
		j.MisclassifiedByOutcome[outcome]++
		example(&j.MisclassifiedExamples, reason, ev)
	}
	// candidates is the dials an outcome or retransmit can belong to: the same
	// source, a window holding its connect start, and its destination.
	candidates := func(ev *gtEvent) (dial int32, n int) {
		for _, di := range byKey[dialKey(ev.Src.Addr, ev.Src.Port)] {
			d := &in.Dials[di]
			if d.StartNS > ev.StartNS {
				break
			}
			if ev.StartNS <= d.EndNS && int(d.Dest) < len(in.Targets) && in.Targets[d.Dest] == ev.Dst {
				dial = di
				n++
			}
		}
		return dial, n
	}
	// foreignReasons says how a foreign event differs from the generator.
	foreignReasons := func(ev *gtEvent) []string {
		var r []string
		if !haveGenComm || ev.Comm != genComm {
			r = append(r, "comm")
		}
		if in.TGIDCheckable && ev.TGID != in.GenTGID {
			r = append(r, "tgid")
		}
		return r
	}

	// Pass 0: classify every event.
	class := make([]uint8, len(in.Events))
	modal := map[uint32]uint64{}
	var crossEvents uint64
	for ei := range in.Events {
		ev := &in.Events[ei]
		if ev.Kind < gtKindStarted || ev.Kind > gtKindRetransmit {
			j.EventsUnknownKind++
			continue
		}
		j.Events++
		_, toTarget := targetSet[ev.Dst]
		sameComm := haveGenComm && ev.Comm == genComm
		gen := sameComm && (!in.TGIDCheckable || ev.TGID == in.GenTGID)
		if sameComm && toTarget {
			modal[ev.TGID]++
			crossEvents++
		}
		switch {
		case gen && in.Daemon != nil && ev.Dst == *in.Daemon:
			switch ev.Kind {
			case gtKindStarted:
				j.ExcludedStarted++
			case gtKindOutcome:
				j.ExcludedOutcomes++
			default:
				j.ExcludedRetransmits++
			}
		case gen && toTarget:
			class[ei] = evGenTarget
		case gen:
			class[ei] = evGenElsewhere
		case toTarget:
			class[ei] = evForeignTarget
		default:
			j.EventsIgnored++
		}
	}

	// Pass 1: index the generator's started events by (tid, connect start).
	var index []gtLink
	for ei := range in.Events {
		ev := &in.Events[ei]
		if ev.Kind != gtKindStarted {
			continue
		}
		switch class[ei] {
		case evGenTarget:
			index = append(index, gtLink{TS: ev.StartNS, TID: ev.TID, Idx: int32(ei)})
		case evGenElsewhere:
			misattribute(ei, "started_unexpected_destination")
		case evForeignTarget:
			j.ForeignTraffic++
		}
	}
	slices.SortFunc(index, cmpLink)
	j.StartedEvents = uint64(len(index))
	for i := 1; i < len(index); i++ {
		if index[i].TID == index[i-1].TID && index[i].TS == index[i-1].TS {
			oneToOne("started_key_duplicate", &in.Events[index[i].Idx])
		}
	}
	// find is the slot of the started event ev's connect belongs to, or -1.
	find := func(ev *gtEvent) int {
		i, ok := slices.BinarySearchFunc(index, gtLink{TS: ev.StartNS, TID: ev.TID}, func(e, t gtLink) int {
			return cmp.Or(cmp.Compare(e.TID, t.TID), cmp.Compare(e.TS, t.TS))
		})
		if !ok {
			return -1
		}
		return i
	}
	// disagrees is whether the started event in slot s differs from ev in comm,
	// tgid or destination.
	disagrees := func(s int, ev *gtEvent) bool {
		st := &in.Events[index[s].Idx]
		return st.Comm != ev.Comm || st.TGID != ev.TGID || st.Dst != ev.Dst
	}

	// Pass 2: outcomes and retransmits.
	links := make([]uint8, len(index))         // outcomes per started event
	estPerDial := make([]uint8, len(in.Dials)) // established outcomes per dial
	type unmatched struct {
		ev   int
		slot int
	}
	var noDial []unmatched
	var noRecord []int // established outcomes on no dial while dial records were dropped
	for ei := range in.Events {
		ev := &in.Events[ei]
		switch ev.Kind {
		case gtKindOutcome:
			switch class[ei] {
			case evGenTarget:
				s := find(ev)
				if s >= 0 {
					bump(&links[s])
					if links[s] == 2 {
						oneToOne("started_has_several_outcomes", ev)
					}
					if disagrees(s, ev) {
						misattribute(ei, "started_outcome_disagree")
					}
				} else {
					j.OutcomesUnlinked++
				}
				cand, n := candidates(ev)
				switch name := in.Strings.name(ev.Outcome); name {
				case gtOutcomeEstablished:
					switch {
					case n == 1:
						bump(&estPerDial[cand])
						if estPerDial[cand] == 2 {
							oneToOne("dial_has_several_outcomes", ev)
						}
						if ev.OldState != tcpSynSentState {
							j.EstablishedNotFromSynSent++
						}
					case n > 1:
						oneToOne("event_matches_several_dials", ev)
					case in.Unrecorded > 0:
						noRecord = append(noRecord, ei)
					default:
						noDial = append(noDial, unmatched{ev: ei, slot: s})
					}
				case gtOutcomeSetupError:
					j.SetupErrors++
				case gtOutcomeCloseError, gtOutcomeUnknownCanceled:
					if n > 0 {
						misclassify("outcome_"+name+"_on_successful_dial", name, ev)
					} else {
						j.PostConnectFailures++
					}
				default:
					misclassify("outcome_"+name, name, ev)
				}
			case evGenElsewhere:
				misattribute(ei, "outcome_unexpected_destination")
			case evForeignTarget:
				if _, n := candidates(ev); n > 0 {
					misattribute(ei, foreignReasons(ev)...)
				} else {
					j.ForeignTraffic++
				}
			}
		case gtKindRetransmit:
			switch class[ei] {
			case evGenTarget:
				switch s := find(ev); {
				case s < 0:
					j.RetransmitsUnlinked++
				case disagrees(s, ev):
					misattribute(ei, "retransmit_disagrees_with_started")
				default:
					j.RetransmitsLinked++
				}
			case evForeignTarget:
				if _, n := candidates(ev); n > 0 {
					misattribute(ei, foreignReasons(ev)...)
				} else {
					j.ForeignTraffic++
				}
			}
		}
	}

	// Wrap-up. An established outcome with no dial may be the kernel
	// establishing a dial Go reported as failed. It is a candidate only when it
	// is its started event's one outcome and Go did report an error. Those
	// outcomes are labelled all together or not at all, so the result does not
	// depend on event order: all of them when each can be given a failed dial of
	// its own and the failed connects can account for them, otherwise none, and
	// each is on no dial of the generator's.
	var lateOutcomes []int
	for _, u := range noDial {
		if in.DialErrors > 0 && u.slot >= 0 && links[u.slot] == 1 {
			lateOutcomes = append(lateOutcomes, u.ev)
		} else {
			misattribute(u.ev, "no_containing_dial")
		}
	}
	explained := int64(j.SetupErrors)+int64(j.PostConnectFailures)+int64(len(lateOutcomes)) <= int64(in.ConnectCalls)-int64(in.Successes)
	switch {
	case len(lateOutcomes) == 0:
	case explained && in.FailedTruncated:
		j.EstablishedUnchecked = uint64(len(lateOutcomes))
	case explained && failedDialsCover(in.Events, lateOutcomes, in.Failed, in.Targets):
		j.EstablishedAfterDialError = uint64(len(lateOutcomes))
	default:
		for _, ei := range lateOutcomes {
			misattribute(ei, "no_containing_dial")
		}
	}
	// With dial records dropped, an established outcome on no dial may belong to
	// a dropped one, but only as many as were dropped can.
	if uint64(len(noRecord)) <= in.Unrecorded {
		j.UnmatchedEstablished = uint64(len(noRecord))
	} else {
		for _, ei := range noRecord {
			misattribute(ei, "no_containing_dial")
		}
	}
	for _, n := range links {
		if n > 0 {
			j.StartedLinked++
		}
	}
	j.StartedUnlinked = j.StartedEvents - j.StartedLinked
	for _, n := range estPerDial {
		if n > 0 {
			j.EstablishedMatchedDial++
		}
	}
	j.NeitherEvent = int64(in.ConnectCalls) - int64(j.StartedEvents) - int64(j.OutcomesUnlinked)
	// The bench polls the daemon from this process, one connect per excluded
	// started event or outcome at most; more than it made means the identity
	// at that endpoint is not only the bench's own client.
	if j.ExcludedStarted > in.BenchConnects || j.ExcludedOutcomes > in.BenchConnects {
		j.Misattributed++
		j.MisattributedByReason["daemon_endpoint_overcount"]++
	}

	j.CrossCheck.Events = crossEvents
	var top uint64
	for tgid, c := range modal {
		if c > top || (c == top && tgid < j.CrossCheck.ModalTGID) {
			top, j.CrossCheck.ModalTGID = c, tgid
		}
	}
	j.CrossCheck.Disagreeing = crossEvents - top
	return j
}

// failedDialsCover reports whether each of the events (indexes into all) can be
// given a failed dial of its own, to its destination, whose window holds the
// event's connect start. Taking the events in start order and giving each the
// open window that ends soonest finds a complete assignment whenever one
// exists, so the answer does not depend on the order the events arrived in.
func failedDialsCover(all []gtEvent, events []int, failed []failedDial, targets []gtEndpoint) bool {
	if len(events) > len(failed) {
		return false
	}
	evs := slices.Clone(events)
	slices.SortFunc(evs, func(a, b int) int { return cmp.Compare(all[a].StartNS, all[b].StartNS) })
	windows := slices.Clone(failed)
	slices.SortFunc(windows, func(a, b failedDial) int { return cmp.Compare(a.StartNS, b.StartNS) })
	used := make([]bool, len(windows))
	for _, ei := range evs {
		ev := &all[ei]
		best := -1
		for i, w := range windows {
			if w.StartNS > ev.StartNS {
				break
			}
			if used[i] || ev.StartNS > w.EndNS || int(w.Dest) >= len(targets) || targets[w.Dest] != ev.Dst {
				continue
			}
			if best < 0 || w.EndNS < windows[best].EndNS {
				best = i
			}
		}
		if best < 0 {
			return false
		}
		used[best] = true
	}
	return true
}

// gtRecording is what recording the dials cost.
type gtRecording struct {
	RecordBytes int `json:"record_bytes"`
	Records     int `json:"records"`
	Capacity    int `json:"capacity"`
	// NsPerRecord is the measured cost of the two clock reads and the slot
	// write, from a calibration before the run. EstimatedCPUPct is that cost
	// times the dials over the run's length, as a share of one core. The
	// Dialer and its Control closure replace DialTimeout's own and are not
	// included.
	NsPerRecord     float64 `json:"ns_per_record"`
	EstimatedCPUPct float64 `json:"estimated_cpu_pct_of_one_core"`
}

// groundTruthResult is the ground_truth section of a repeat or trial.
type groundTruthResult struct {
	Status        string   `json:"status"`
	InputsMissing []string `json:"inputs_missing"`
	Failures      []string `json:"failures"`
	// Diagnostic is true for a run that tolerates absent loss counters (the
	// pre-fix agent has none); such a result is never a claim input.
	Diagnostic bool `json:"diagnostic"`

	PIDNamespace  pidNSCheck `json:"pid_namespace"`
	TGIDChecked   bool       `json:"tgid_checked"`
	GeneratorComm string     `json:"generator_comm"`
	GeneratorTGID uint32     `json:"generator_tgid,omitempty"`
	Targets       []string   `json:"targets"`

	// ConnectCalls is C and DialSuccesses is S. DialsUnrecorded is the
	// successes with no usable record.
	ConnectCalls    uint64 `json:"connect_calls"`
	DialSuccesses   uint64 `json:"dial_successes"`
	DialErrors      uint64 `json:"dial_errors"`
	DialsRecorded   int    `json:"dials_recorded"`
	DialsUnrecorded uint64 `json:"dials_unrecorded"`
	DialsCap        int    `json:"dial_records_cap"`
	// FailedDialsRecorded is the failed dials whose windows were kept;
	// FailedDialsTruncated is true when more failed than fit.
	FailedDialsRecorded  int  `json:"failed_dials_recorded"`
	FailedDialsTruncated bool `json:"failed_dial_records_truncated"`
	// Truncated is true when dial records or stream events were not all kept.
	Truncated       bool   `json:"truncated"`
	DialsTruncated  bool   `json:"dial_records_truncated"`
	EventsTruncated bool   `json:"events_truncated"`
	EventsTotal     uint64 `json:"stream_events_total"`
	EventsStored    int    `json:"stream_events_stored"`
	DecodeErrors    uint64 `json:"stream_decode_errors"`
	StreamError     string `json:"stream_error,omitempty"`
	QuietReached    bool   `json:"stream_quiet_reached"`

	// DaemonEndpoint is the daemon's HTTP address the bench polls, and
	// BenchConnects is K, the connects its HTTP client made during the session.
	DaemonEndpoint string `json:"daemon_endpoint,omitempty"`
	BenchConnects  uint64 `json:"bench_connects"`

	// SubscriberDrops is the change in go_live_subscriber_drops over the
	// bracket; null when it could not be read. It must be 0.
	SubscriberDrops *int64 `json:"go_live_subscriber_drops"`

	gtJoin
	Recording gtRecording `json:"recording"`
}

// gtRun is everything evaluateGroundTruth needs.
type gtRun struct {
	Dials   []dialRecord
	DialCap int
	// FailedDials is the windows of the failed dials, FailedTruncated whether
	// more failed than were kept.
	FailedDials     []failedDial
	FailedTruncated bool
	// ConnectCalls is C, Successes is S.
	ConnectCalls uint64
	Successes    uint64
	DialErrors   uint64
	// Unrecorded is successes that have no usable record (past the cap, or no
	// address or clock reading).
	Unrecorded uint64

	Events          []gtEvent
	Strings         *gtStrings
	EventsTotal     uint64
	EventsTruncated bool
	DecodeErrors    uint64
	StreamErr       string
	QuietReached    bool

	GenComm string
	GenTGID uint32
	PIDNS   pidNSCheck
	Targets []gtEndpoint
	// Daemon is the daemon's HTTP endpoint and BenchConnects the connects the
	// bench's HTTP client made during the session.
	Daemon        *gtEndpoint
	BenchConnects uint64

	Drops       *int64
	MetricsPre  map[string]uint64
	MetricsPost map[string]uint64
	Drained     bool
	Recording   gtRecording
	Diagnostic  bool
}

// evaluateGroundTruth runs the join and the checks and decides the status.
// fail needs a failed check; misattribution, one-to-one and misclassification
// evidence is real whatever the stream's integrity. With no failed check, any
// missing input makes the result inputs_missing. Whether the lost events are
// covered by counted losses is not decided here: the agent-gate mapper does it
// from the counts recorded in the result.
func evaluateGroundTruth(r gtRun) groundTruthResult {
	targets := make([]string, len(r.Targets))
	for i, t := range r.Targets {
		targets[i] = t.String()
	}
	join := joinGroundTruth(gtJoinInput{
		Dials: r.Dials, Events: r.Events, Strings: r.Strings, Targets: r.Targets,
		GenComm: r.GenComm, GenTGID: r.GenTGID, TGIDCheckable: r.PIDNS.tgidUsable(), Daemon: r.Daemon,
		ConnectCalls: r.ConnectCalls, Successes: r.Successes, BenchConnects: r.BenchConnects, DialErrors: r.DialErrors, Unrecorded: r.Unrecorded,
		Failed: r.FailedDials, FailedTruncated: r.FailedTruncated,
	})
	res := groundTruthResult{
		InputsMissing: []string{}, Failures: []string{}, Diagnostic: r.Diagnostic,
		PIDNamespace: r.PIDNS, TGIDChecked: r.PIDNS.tgidUsable(), GeneratorComm: r.GenComm, Targets: targets,
		ConnectCalls: r.ConnectCalls, DialSuccesses: r.Successes, DialErrors: r.DialErrors, DialsRecorded: len(r.Dials),
		DialsUnrecorded: r.Unrecorded, DialsCap: r.DialCap,
		FailedDialsRecorded: len(r.FailedDials), FailedDialsTruncated: r.FailedTruncated,
		DialsTruncated: r.Unrecorded > 0, EventsTruncated: r.EventsTruncated,
		EventsTotal: r.EventsTotal, EventsStored: len(r.Events), DecodeErrors: r.DecodeErrors,
		StreamError: r.StreamErr, QuietReached: r.QuietReached, BenchConnects: r.BenchConnects, SubscriberDrops: r.Drops,
		gtJoin: join, Recording: r.Recording,
	}
	if r.Daemon != nil {
		res.DaemonEndpoint = r.Daemon.String()
	}
	res.Truncated = res.DialsTruncated || res.EventsTruncated
	if r.PIDNS.tgidUsable() {
		res.GeneratorTGID = r.GenTGID
	}

	missing := func(cond bool, reason string) {
		if cond {
			res.InputsMissing = append(res.InputsMissing, reason)
		}
	}
	missing(!r.PIDNS.tgidUsable(), gtMissPIDNamespace)
	missing(r.Drops == nil, gtMissDropsRead)
	missing(r.Drops != nil && *r.Drops != 0, gtMissDrops)
	missing(res.DialsTruncated, gtMissDialTruncated)
	missing(res.EventsTruncated, gtMissEventTrunc)
	if r.StreamErr == gtMissNoSocket {
		missing(true, gtMissNoSocket)
	} else {
		missing(r.StreamErr != "", gtMissStream)
	}
	missing(!r.QuietReached && r.StreamErr == "", gtMissNotQuiet)
	missing(r.DecodeErrors > 0, gtMissDecode)
	missing(!r.Drained, gtMissNotDrained)
	missing(r.MetricsPre == nil || r.MetricsPost == nil, gtMissLossesUnread)
	missing(r.ConnectCalls == 0 || r.Successes == 0, gtMissNoLoad)
	// More successes than connect calls means a dial path the generator does
	// not count; C - S is meaningless then, so nothing is read from it.
	missing(r.Successes > r.ConnectCalls, gtMissCountsInconsist)
	missing(join.EstablishedUnchecked > 0, gtMissFailedTrunc)
	missing(join.EventsUnknownKind > 0, gtMissUnknownKind)
	missing(join.ForeignTraffic > 0, gtMissForeignTraffic)

	failed := func(cond bool, name string) {
		if cond {
			res.Failures = append(res.Failures, name)
		}
	}
	failed(join.Misattributed > 0, gtFailMisattribution)
	failed(join.Misclassified > 0, gtFailMisclass)
	failed(join.OneToOneViolations > 0, gtFailOneToOne)
	failed(join.NeitherEvent < 0, gtFailAttemptOvercount)
	failed(r.Successes <= r.ConnectCalls && join.SetupErrors+join.PostConnectFailures > r.ConnectCalls-r.Successes, gtFailFailedAttemptOvercount)
	failed(join.EstablishedAfterDialError > 0, gtFailEstablishedAfterDialError)

	switch {
	case len(res.Failures) > 0:
		res.Status = gtFail
	case len(res.InputsMissing) > 0:
		res.Status = gtInputsMissing
	default:
		res.Status = gtPass
	}
	return res
}
