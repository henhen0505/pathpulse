package main

// Generator ground truth: the bench checks the agent's attribution against
// the generator's own records of what it dialed.
//
// Each successful dial leaves a dialRecord: the local source address and port,
// and raw CLOCK_MONOTONIC readings taken just before connect(2) and just after
// it returns. The agent's live stream carries, for every event, the source
// address and port and the kernel time the connect started (observed_at_ns for
// a started event, connect_start_ns for an outcome or retransmit). Every event
// on the stream, whatever its destination or tgid, is joined to the dial with
// the same source address and port whose [start, end] window contains that
// time. Source ports are reused, so the time window is part of the key.
//
// Checks, all recorded and none gated here:
//
//	misattribution   an event on a generator source port under another comm,
//	                 tgid or destination, or an event that looks like the
//	                 generator's (its comm, its tgid, or the target as
//	                 destination) with no containing dial
//	one-to-one       at most one started and one outcome per dial, and exactly
//	                 one dial per event
//	misclassified    a matched outcome that is not "established", because every
//	                 recorded dial succeeded
//	completeness     dials that succeeded minus dials with a matched established
//	                 outcome must not exceed the counted losses
//
// The tgid comparison is only valid when this process's pid is the kernel's
// tgid, which holds only in the initial PID namespace (a single-level NSpid is
// not enough: WSL shows one level and still differs from the kernel). Outside
// it the tgid check is skipped, the result is inputs missing (pid_namespace),
// and an event-against-event cross-check is recorded as a diagnostic.

import (
	"fmt"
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
	gtMissPIDNamespace  = "pid_namespace"
	gtMissNoSocket      = "no_daemon_socket"
	gtMissStream        = "stream_error"
	gtMissNotQuiet      = "stream_not_quiet"
	gtMissDecode        = "stream_decode_errors"
	gtMissDrops         = "subscriber_drops_nonzero"
	gtMissDropsRead     = "subscriber_drops_unreadable"
	gtMissDialTruncated = "dial_records_truncated"
	gtMissEventTrunc    = "events_truncated"
	gtMissDialErrors    = "generator_dial_errors"
	gtMissNotDrained    = "generator_not_drained"
	gtMissLossesUnread  = "counted_losses_unavailable"
	gtMissLossTerms     = "counted_loss_terms_missing"
)

// Check names in groundTruthResult.Failures.
const (
	gtFailMisattribution = "misattribution"
	gtFailMisclass       = "misclassification"
	gtFailOneToOne       = "one_to_one"
	gtFailCompleteness   = "completeness"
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

const (
	gtOutcomeEstablished = "established"
	tcpSynSentState      = 2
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
// port and are only counted.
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

// gtCrossCheck is the event-against-event diagnostic: among events joined to
// generator dials under the generator's comm, how many carry a tgid other than
// the most common one. It needs no pid-namespace assumption.
type gtCrossCheck struct {
	Events      uint64 `json:"events"`
	ModalTGID   uint32 `json:"modal_tgid"`
	Disagreeing uint64 `json:"disagreeing"`
}

// gtJoin is the outcome of joining a stream to the dial records.
type gtJoin struct {
	Events                 uint64 `json:"events_evaluated"`
	EventsIgnored          uint64 `json:"events_ignored_other_traffic"`
	EventsUnknownKind      uint64 `json:"events_unknown_kind"`
	Matched                uint64 `json:"matched"`
	StartedMatched         uint64 `json:"started_matched"`
	OutcomesMatched        uint64 `json:"outcomes_matched"`
	RetransmitsMatched     uint64 `json:"retransmits_matched"`
	EstablishedMatchedDial uint64 `json:"dials_with_established_outcome"`
	DialsWithoutStarted    uint64 `json:"dials_without_started"`
	DialsWithoutOutcome    uint64 `json:"dials_without_outcome"`
	// UnmatchedGenerator counts generator-looking events with no containing
	// dial when the generator also had dial errors: those cannot be told from
	// events of the failed dials, so they are not misattribution then.
	UnmatchedGenerator uint64 `json:"unmatched_generator_events_with_dial_errors"`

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
	Dials   []dialRecord
	Events  []gtEvent
	Strings *gtStrings
	Targets []gtEndpoint
	GenComm string
	GenTGID uint32
	// TGIDCheckable is true when GenTGID is the kernel's tgid.
	TGIDCheckable bool
	// DialErrors is the generator's failed dials; see gtJoin.UnmatchedGenerator.
	DialErrors uint64
}

func dialKey(a [4]byte, p uint16) uint64 {
	return uint64(a[0])<<40 | uint64(a[1])<<32 | uint64(a[2])<<24 | uint64(a[3])<<16 | uint64(p)
}

// joinGroundTruth joins every event to the dials and runs the per-event and
// per-dial checks. It is pure.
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
		slices.SortFunc(s, func(a, b int32) int {
			switch x, y := in.Dials[a].StartNS, in.Dials[b].StartNS; {
			case x < y:
				return -1
			case x > y:
				return 1
			}
			return 0
		})
	}
	targetSet := make(map[gtEndpoint]struct{}, len(in.Targets))
	for _, t := range in.Targets {
		targetSet[t] = struct{}{}
	}

	started := make([]uint8, len(in.Dials))
	outcomes := make([]uint8, len(in.Dials))
	established := make([]uint8, len(in.Dials))
	sEv := make([]int32, len(in.Dials))
	oEv := make([]int32, len(in.Dials))
	for i := range sEv {
		sEv[i], oEv[i] = -1, -1
	}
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

	modal := map[uint32]uint64{}
	var crossEvents uint64
	for ei := range in.Events {
		ev := &in.Events[ei]
		if ev.Kind < gtKindStarted || ev.Kind > gtKindRetransmit {
			j.EventsUnknownKind++
			continue
		}
		j.Events++
		comm := in.Strings.name(ev.Comm)
		_, toTarget := targetSet[ev.Dst]
		generatorLike := comm == in.GenComm || toTarget || (in.TGIDCheckable && ev.TGID == in.GenTGID)

		var cand int32 = -1
		var n int
		for _, di := range byKey[dialKey(ev.Src.Addr, ev.Src.Port)] {
			d := &in.Dials[di]
			if d.StartNS > ev.StartNS {
				break
			}
			if ev.StartNS <= d.EndNS {
				cand = di
				n++
			}
		}
		switch {
		case n == 0:
			switch {
			case !generatorLike:
				j.EventsIgnored++
			case in.DialErrors > 0:
				j.UnmatchedGenerator++
			default:
				j.Misattributed++
				j.MisattributedByReason["no_containing_dial"]++
				example(&j.MisattributedExamples, "no_containing_dial", ev)
			}
			continue
		case n > 1:
			oneToOne("event_matches_several_dials", ev)
			continue
		}

		d := &in.Dials[cand]
		j.Matched++
		bad := false
		flag := func(reason string) {
			bad = true
			j.MisattributedByReason[reason]++
			example(&j.MisattributedExamples, reason, ev)
		}
		if comm != in.GenComm {
			flag("comm")
		}
		if in.TGIDCheckable && ev.TGID != in.GenTGID {
			flag("tgid")
		}
		if int(d.Dest) >= len(in.Targets) || ev.Dst != in.Targets[d.Dest] {
			flag("destination")
		}
		if bad {
			j.Misattributed++
		}
		if comm == in.GenComm {
			modal[ev.TGID]++
			crossEvents++
		}

		switch ev.Kind {
		case gtKindStarted:
			j.StartedMatched++
			bump(&started[cand])
			if sEv[cand] < 0 {
				sEv[cand] = int32(ei)
			}
		case gtKindOutcome:
			j.OutcomesMatched++
			bump(&outcomes[cand])
			if oEv[cand] < 0 {
				oEv[cand] = int32(ei)
			}
			if name := in.Strings.name(ev.Outcome); name == gtOutcomeEstablished {
				bump(&established[cand])
				if ev.OldState != tcpSynSentState {
					j.EstablishedNotFromSynSent++
				}
			} else {
				j.Misclassified++
				j.MisclassifiedByOutcome[name]++
				example(&j.MisclassifiedExamples, "outcome_"+name, ev)
			}
		case gtKindRetransmit:
			j.RetransmitsMatched++
		}
	}

	for i := range in.Dials {
		if started[i] == 0 {
			j.DialsWithoutStarted++
		}
		if outcomes[i] == 0 {
			j.DialsWithoutOutcome++
		}
		if established[i] > 0 {
			j.EstablishedMatchedDial++
		}
		if started[i] > 1 && sEv[i] >= 0 {
			oneToOne("dial_has_several_started", &in.Events[sEv[i]])
		}
		if outcomes[i] > 1 && oEv[i] >= 0 {
			oneToOne("dial_has_several_outcomes", &in.Events[oEv[i]])
		}
		if sEv[i] >= 0 && oEv[i] >= 0 {
			s, o := &in.Events[sEv[i]], &in.Events[oEv[i]]
			if s.Comm != o.Comm || s.TGID != o.TGID || s.TID != o.TID || s.StartNS != o.StartNS {
				oneToOne("started_and_outcome_disagree", o)
			}
		}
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

// The counters a lost outcome can be charged to. U, the census's change in
// unclaimed entries, is the fifth.
var gtLossKeys = []string{
	"bpf_outcome_dropped", "bpf_stale_outcome_lost", "bpf_insert_fail_e2big",
	"go_queue_overflow", "go_decode_errors", "go_ring_read_errors",
}

// gtLosses is the counted losses over a bracket.
type gtLosses struct {
	Terms   map[string]int64 `json:"terms"`
	Missing []string         `json:"missing_terms"`
	Total   int64            `json:"total"`
	Error   string           `json:"error,omitempty"`
}

// countedLosses sums the loss counters' deltas between two /metrics snapshots
// and the census's change in unclaimed entries (nil when there is no census).
// A term absent from a snapshot is named in Missing and contributes 0; a
// counter that went down is an Error. A negative change in U counts as 0.
func countedLosses(pre, post map[string]uint64, deltaU *int64) gtLosses {
	l := gtLosses{Terms: map[string]int64{}, Missing: []string{}}
	for _, k := range gtLossKeys {
		p, okP := pre[k]
		q, okQ := post[k]
		switch {
		case !okP || !okQ:
			l.Missing = append(l.Missing, k)
		case q < p:
			l.Error = fmt.Sprintf("counter %s went down (%d to %d): the daemon restarted", k, p, q)
			return l
		default:
			l.Terms[k] = int64(q - p)
			l.Total += int64(q - p)
		}
	}
	if deltaU == nil {
		l.Missing = append(l.Missing, termU)
	} else {
		l.Terms[termU] = *deltaU
		if *deltaU > 0 {
			l.Total += *deltaU
		}
	}
	return l
}

// gtCompleteness is generator successes against matched established outcomes.
type gtCompleteness struct {
	Successes          uint64   `json:"generator_successes"`
	MatchedEstablished uint64   `json:"matched_established"`
	Shortfall          int64    `json:"shortfall"`
	CountedLosses      int64    `json:"counted_losses"`
	Pass               bool     `json:"pass"`
	Losses             gtLosses `json:"loss_terms"`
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

	DialSuccesses uint64 `json:"dial_successes"`
	DialErrors    uint64 `json:"dial_errors"`
	DialsRecorded int    `json:"dials_recorded"`
	DialsCap      int    `json:"dial_records_cap"`
	// Truncated is true when dial records or stream events were not all kept.
	Truncated       bool   `json:"truncated"`
	DialsTruncated  bool   `json:"dial_records_truncated"`
	EventsTruncated bool   `json:"events_truncated"`
	EventsTotal     uint64 `json:"stream_events_total"`
	EventsStored    int    `json:"stream_events_stored"`
	DecodeErrors    uint64 `json:"stream_decode_errors"`
	StreamError     string `json:"stream_error,omitempty"`
	QuietReached    bool   `json:"stream_quiet_reached"`

	// SubscriberDrops is the change in go_live_subscriber_drops over the
	// bracket; null when it could not be read. It must be 0.
	SubscriberDrops *int64 `json:"go_live_subscriber_drops"`

	gtJoin
	Completeness gtCompleteness `json:"completeness"`
	Recording    gtRecording    `json:"recording"`
}

// gtRun is everything evaluateGroundTruth needs.
type gtRun struct {
	Dials      []dialRecord
	DialCap    int
	Successes  uint64
	DialErrors uint64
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

	Drops            *int64
	MetricsPre       map[string]uint64
	MetricsPost      map[string]uint64
	DeltaU           *int64
	AllowMissingLoss bool
	Drained          bool
	Recording        gtRecording
	Diagnostic       bool
}

// evaluateGroundTruth runs the join and the checks and decides the status.
// fail needs a failed check; a failed completeness check only counts when the
// stream and the dial records are intact, since a short stream would fail it
// for the wrong reason. Misattribution, one-to-one and misclassification
// evidence is real whatever the stream's integrity. With no failed check, any
// missing input makes the result inputs_missing.
func evaluateGroundTruth(r gtRun) groundTruthResult {
	targets := make([]string, len(r.Targets))
	for i, t := range r.Targets {
		targets[i] = t.String()
	}
	join := joinGroundTruth(gtJoinInput{
		Dials: r.Dials, Events: r.Events, Strings: r.Strings, Targets: r.Targets,
		GenComm: r.GenComm, GenTGID: r.GenTGID, TGIDCheckable: r.PIDNS.tgidUsable(), DialErrors: r.DialErrors,
	})
	res := groundTruthResult{
		InputsMissing: []string{}, Failures: []string{}, Diagnostic: r.Diagnostic,
		PIDNamespace: r.PIDNS, TGIDChecked: r.PIDNS.tgidUsable(), GeneratorComm: r.GenComm, Targets: targets,
		DialSuccesses: r.Successes, DialErrors: r.DialErrors, DialsRecorded: len(r.Dials), DialsCap: r.DialCap,
		DialsTruncated: r.Unrecorded > 0, EventsTruncated: r.EventsTruncated,
		EventsTotal: r.EventsTotal, EventsStored: len(r.Events), DecodeErrors: r.DecodeErrors,
		StreamError: r.StreamErr, QuietReached: r.QuietReached, SubscriberDrops: r.Drops,
		gtJoin: join, Recording: r.Recording,
	}
	res.Truncated = res.DialsTruncated || res.EventsTruncated
	if r.PIDNS.tgidUsable() {
		res.GeneratorTGID = r.GenTGID
	}

	losses := countedLosses(r.MetricsPre, r.MetricsPost, r.DeltaU)
	if r.MetricsPre == nil || r.MetricsPost == nil {
		losses.Error = "no /metrics snapshots"
	}
	matched := join.EstablishedMatchedDial
	res.Completeness = gtCompleteness{
		Successes: r.Successes, MatchedEstablished: matched,
		Shortfall: int64(r.Successes) - int64(matched), CountedLosses: losses.Total, Losses: losses,
	}
	res.Completeness.Pass = res.Completeness.Shortfall <= losses.Total

	missing := func(cond bool, reason string) {
		if cond {
			res.InputsMissing = append(res.InputsMissing, reason)
		}
	}
	integrity := false // anything that makes completeness unreliable
	note := func(cond bool, reason string) {
		missing(cond, reason)
		integrity = integrity || cond
	}
	missing(!r.PIDNS.tgidUsable(), gtMissPIDNamespace)
	note(r.Drops == nil, gtMissDropsRead)
	note(r.Drops != nil && *r.Drops != 0, gtMissDrops)
	note(res.DialsTruncated, gtMissDialTruncated)
	note(res.EventsTruncated, gtMissEventTrunc)
	if r.StreamErr == gtMissNoSocket {
		note(true, gtMissNoSocket)
	} else {
		note(r.StreamErr != "", gtMissStream)
	}
	note(!r.QuietReached && r.StreamErr == "", gtMissNotQuiet)
	note(r.DecodeErrors > 0, gtMissDecode)
	note(!r.Drained, gtMissNotDrained)
	note(losses.Error != "", gtMissLossesUnread)
	missing(r.DialErrors > 0, gtMissDialErrors)
	missing(losses.Error == "" && len(losses.Missing) > 0 && !r.AllowMissingLoss, gtMissLossTerms)

	if join.Misattributed > 0 {
		res.Failures = append(res.Failures, gtFailMisattribution)
	}
	if join.Misclassified > 0 {
		res.Failures = append(res.Failures, gtFailMisclass)
	}
	if join.OneToOneViolations > 0 {
		res.Failures = append(res.Failures, gtFailOneToOne)
	}
	if !res.Completeness.Pass && !integrity {
		res.Failures = append(res.Failures, gtFailCompleteness)
	}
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
