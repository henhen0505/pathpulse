package main

// Reconcile mode: a low-rate controlled run that compares what the generator
// dialed, per destination, with what the daemon reports for this tool's own
// command.
//
//	attempts:  dialed - pre-connect errors   vs  d(Attempts)
//	successes: dials that returned no error  vs  d(Established)
//	errors:    dials that failed after socket() vs d(Failed)
//
// A shortfall is explained only by counters that show an event was dropped:
//
//	attempts: connect-path ring failures (fentryRuns -
//	          d(connect_started_emitted)), go_queue_overflow,
//	          go_edge_cardinality_overflow
//	outcomes: bpf_outcome_dropped, go_queue_overflow,
//	          go_edge_cardinality_overflow
//
// bpf_metadata_insert_fail and bpf_metadata_miss never explain anything: a
// failed insert can leave a connection reported under another process's
// identity, and metadata_miss counts retransmits on any untracked socket on
// the host. Both are reported as diagnostics; a nonzero insert_fail delta
// fails the trial, and so does any nonzero queue or edge-cardinality overflow.
// The explanation counters are host-wide, so an explained
// shortfall is an upper bound on what they account for, never a lower one.
//
// Observed counts above the dialed counts mean something else produced
// events for these destinations, which fails the trial rather than being
// netted against a shortfall elsewhere.

import (
	"context"
	"flag"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
)

// reconcileWindow is the window passed to /api/v1/top. The daemon answers
// from its live window whatever the value, and the reconcile run needs it to
// be one that does not rotate mid-trial (`pathpulse run --window 1h`).
const reconcileWindow = time.Hour

// reconcileDialTimeout bounds the wait for in-flight dials after the list is
// exhausted.
const reconcileDialTimeout = 5 * time.Second

// destDial is what the generator did for one destination.
type destDial struct {
	Dialed     uint64 `json:"dialed"`
	Succeeded  uint64 `json:"succeeded"`
	Errored    uint64 `json:"errored"`
	Preconnect uint64 `json:"preconnect_errors"`
}

// destObserved is the change in the daemon's own-comm edge stats for one
// destination across a trial.
type destObserved struct {
	Attempts    uint64 `json:"attempts"`
	Established uint64 `json:"established"`
	Failed      uint64 `json:"failed"`
}

// reconcileDeltas are the /metrics deltas over one trial.
type reconcileDeltas struct {
	StartedEmitted          int64 `json:"connect_started_emitted"`
	MetadataInsertOk        int64 `json:"metadata_insert_ok"`
	MetadataInsertFail      int64 `json:"metadata_insert_fail"`
	MetadataMiss            int64 `json:"metadata_miss"`
	RingReserveFailed       int64 `json:"ring_reserve_failed"`
	StartedReserveFailed    int64 `json:"started_reserve_failed"`
	ConnectPathRingFailures int64 `json:"connect_path_ring_failures"`
	OutcomeDropped          int64 `json:"outcome_dropped"`
	QueueOverflow           int64 `json:"queue_overflow"`
	EdgeCardinalityOverflow int64 `json:"edge_cardinality_overflow"`
	DecodeErrors            int64 `json:"decode_errors"`
	RingReadErrors          int64 `json:"ring_read_errors"`
	WindowsCompleted        int64 `json:"windows_completed"`
}

var reconcileDeltaKeys = []string{
	"bpf_connect_started_emitted", "bpf_metadata_insert_ok", "bpf_metadata_insert_fail",
	"bpf_metadata_miss", "bpf_ring_reserve_failed", "bpf_outcome_dropped", "bpf_started_reserve_failed",
	"go_queue_overflow", "go_edge_cardinality_overflow", "go_decode_errors",
	"go_ring_read_errors", "go_aggregator_windows_completed",
}

// computeReconcileDeltas reads every counter reconcile uses. A missing key or
// a decrease is an error.
func computeReconcileDeltas(pre, post map[string]uint64) (reconcileDeltas, error) {
	d, err := deltas(pre, post, reconcileDeltaKeys...)
	if err != nil {
		return reconcileDeltas{}, err
	}
	runs, err := fentryRuns(statDeltas{statStartedEmitted: d[0], statStartedReserveFail: d[6]})
	if err != nil {
		return reconcileDeltas{}, err
	}
	return reconcileDeltas{
		StartedEmitted:          d[0],
		MetadataInsertOk:        d[1],
		MetadataInsertFail:      d[2],
		MetadataMiss:            d[3],
		RingReserveFailed:       d[4],
		StartedReserveFailed:    d[6],
		ConnectPathRingFailures: runs - d[0],
		OutcomeDropped:          d[5],
		QueueOverflow:           d[7],
		EdgeCardinalityOverflow: d[8],
		DecodeErrors:            d[9],
		RingReadErrors:          d[10],
		WindowsCompleted:        d[11],
	}, nil
}

type reconcileInput struct {
	Dials            map[string]destDial
	Observed         map[string]destObserved
	Deltas           reconcileDeltas
	Recursion        recursionResult
	DrainStable      bool
	GeneratorDrained bool

	// RefusedAddr and RefusedFraction are the plan: the closed-port
	// destination and the share of dials aimed at it. Both are only used to
	// detect plan deviations; RefusedFraction 0 means none are checked.
	RefusedAddr     string
	RefusedFraction float64
}

// destResidual is one destination's comparison. Each residual is expected
// minus observed: positive is a shortfall, negative is contamination.
type destResidual struct {
	Destination string `json:"destination"`
	destDial
	ExpectedAttempts    int64 `json:"expected_attempts"`
	ObservedAttempts    int64 `json:"observed_attempts"`
	AttemptsResidual    int64 `json:"attempts_residual"`
	ExpectedEstablished int64 `json:"expected_established"`
	ObservedEstablished int64 `json:"observed_established"`
	EstablishedResidual int64 `json:"established_residual"`
	ExpectedFailed      int64 `json:"expected_failed"`
	ObservedFailed      int64 `json:"observed_failed"`
	FailedResidual      int64 `json:"failed_residual"`
}

// explanation is the pool of counters allowed to account for a shortfall.
// Each component is floored at 0 when pooled; the raw deltas are reported
// under diagnostics.
type explanation struct {
	ConnectPathRingFailures int64 `json:"connect_path_ring_failures,omitempty"`
	OutcomeDropped          int64 `json:"outcome_dropped,omitempty"`
	QueueOverflow           int64 `json:"queue_overflow"`
	EdgeCardinalityOverflow int64 `json:"edge_cardinality_overflow"`
	Total                   int64 `json:"total"`
}

type reconcileResult struct {
	Valid        bool           `json:"valid"`
	InvalidCause string         `json:"invalid_cause,omitempty"`
	Destinations []destResidual `json:"destinations"`

	AttemptShortfall   int64       `json:"attempt_shortfall"`
	AttemptExplained   explanation `json:"attempt_explanation"`
	AttemptUnexplained int64       `json:"attempt_unexplained"`

	OutcomeShortfall   int64       `json:"outcome_shortfall"`
	OutcomeExplained   explanation `json:"outcome_explanation"`
	OutcomeUnexplained int64       `json:"outcome_unexplained"`

	NegativeResidual bool `json:"negative_residual"`

	// PlanDeviations names where the trial did less than the plan claims: the
	// "closed" port accepted connections, or no dial was refused although
	// refused_fraction > 0. A deviating trial can still pass.
	PlanDeviations []string `json:"plan_deviations"`

	// HostWideExplanationEvents sums the raw explanation counter deltas
	// (connect-path ring failures, outcome_dropped, queue overflow, edge
	// overflow), floored at 0. They are host-wide, so this is not a count of
	// this tool's own losses.
	HostWideExplanationEvents int64 `json:"host_wide_explanation_events"`

	// Exact is true only for a passing trial with every residual 0, every
	// explanation counter 0 and no plan deviation: reconciled with nothing
	// explained away.
	Exact bool `json:"exact"`

	Diagnostics reconcileDeltas `json:"diagnostics"`
	Recursion   recursionResult `json:"recursion"`

	Blockers []string `json:"no_unexplained_loss_blockers"`
	Pass     bool     `json:"pass"`
}

func floorZero(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

// reconcile compares the dialed and observed counts per destination and
// decides whether the trial passes. It is pure.
func reconcile(in reconcileInput) reconcileResult {
	res := reconcileResult{Valid: true, Destinations: []destResidual{}, Diagnostics: in.Deltas, Recursion: in.Recursion}

	dests := make([]string, 0, len(in.Dials))
	for k := range in.Dials {
		dests = append(dests, k)
	}
	slices.Sort(dests)

	var preconnect uint64
	var attemptShort, outcomeShort int64
	for _, k := range dests {
		dial, obs := in.Dials[k], in.Observed[k]
		pre := int64(dial.Preconnect)
		preconnect += dial.Preconnect
		r := destResidual{
			Destination:         k,
			destDial:            dial,
			ExpectedAttempts:    int64(dial.Dialed) - pre,
			ObservedAttempts:    int64(obs.Attempts),
			ExpectedEstablished: int64(dial.Succeeded),
			ObservedEstablished: int64(obs.Established),
			ExpectedFailed:      int64(dial.Errored) - pre,
			ObservedFailed:      int64(obs.Failed),
		}
		r.AttemptsResidual = r.ExpectedAttempts - r.ObservedAttempts
		r.EstablishedResidual = r.ExpectedEstablished - r.ObservedEstablished
		r.FailedResidual = r.ExpectedFailed - r.ObservedFailed
		for _, v := range []int64{r.AttemptsResidual, r.EstablishedResidual, r.FailedResidual} {
			if v < 0 {
				res.NegativeResidual = true
			}
		}
		attemptShort += floorZero(r.AttemptsResidual)
		outcomeShort += floorZero(r.EstablishedResidual) + floorZero(r.FailedResidual)
		res.Destinations = append(res.Destinations, r)
	}

	d := in.Deltas
	res.AttemptShortfall, res.OutcomeShortfall = attemptShort, outcomeShort
	res.AttemptExplained = explanation{
		ConnectPathRingFailures: floorZero(d.ConnectPathRingFailures),
		QueueOverflow:           floorZero(d.QueueOverflow),
		EdgeCardinalityOverflow: floorZero(d.EdgeCardinalityOverflow),
	}
	res.AttemptExplained.Total = res.AttemptExplained.ConnectPathRingFailures + res.AttemptExplained.QueueOverflow + res.AttemptExplained.EdgeCardinalityOverflow
	res.OutcomeExplained = explanation{
		OutcomeDropped:          floorZero(d.OutcomeDropped),
		QueueOverflow:           floorZero(d.QueueOverflow),
		EdgeCardinalityOverflow: floorZero(d.EdgeCardinalityOverflow),
	}
	res.OutcomeExplained.Total = res.OutcomeExplained.OutcomeDropped + res.OutcomeExplained.QueueOverflow + res.OutcomeExplained.EdgeCardinalityOverflow
	res.AttemptUnexplained = floorZero(attemptShort - res.AttemptExplained.Total)
	res.OutcomeUnexplained = floorZero(outcomeShort - res.OutcomeExplained.Total)

	r := in.Recursion
	res.Blockers = []string{}
	add := func(failed bool, name string) {
		if failed {
			res.Blockers = append(res.Blockers, name)
		}
	}
	add(res.AttemptUnexplained > 0, "unexplained_attempt_loss")
	add(res.OutcomeUnexplained > 0, "unexplained_outcome_loss")
	add(res.NegativeResidual, "negative_residual_contamination")
	add(d.WindowsCompleted != 0, "window_rotated")
	add(d.QueueOverflow > 0, "queue_overflow_nonzero")
	add(d.EdgeCardinalityOverflow > 0, "edge_cardinality_overflow_nonzero")
	add(d.MetadataInsertFail != 0, "metadata_insert_fail_nonzero")
	add(d.DecodeErrors != 0, "decode_errors")
	add(d.RingReadErrors != 0, "ring_read_errors")
	add(preconnect != 0, "generator_preconnect_errors")
	add(!r.Available, "recursion_unavailable")
	add(r.Available && r.anyMiss(), "recursion_misses_nonzero")
	add(!in.DrainStable, "drain_unstable")
	add(!in.GeneratorDrained, "generator_not_drained")
	res.Pass = len(res.Blockers) == 0

	res.PlanDeviations = []string{}
	if in.RefusedAddr != "" {
		refused := in.Dials[in.RefusedAddr]
		if refused.Succeeded > 0 {
			res.PlanDeviations = append(res.PlanDeviations, "closed_port_accepted_connections")
		}
		if in.RefusedFraction > 0 && refused.Errored == 0 {
			res.PlanDeviations = append(res.PlanDeviations, "no_refusals_despite_refused_fraction")
		}
	}

	res.HostWideExplanationEvents = floorZero(d.ConnectPathRingFailures) + floorZero(d.OutcomeDropped) + floorZero(d.QueueOverflow) + floorZero(d.EdgeCardinalityOverflow)
	residualsZero := true
	for _, r := range res.Destinations {
		if r.AttemptsResidual != 0 || r.EstablishedResidual != 0 || r.FailedResidual != 0 {
			residualsZero = false
		}
	}
	countersZero := d.ConnectPathRingFailures == 0 && d.OutcomeDropped == 0 && d.QueueOverflow == 0 && d.EdgeCardinalityOverflow == 0
	res.Exact = res.Pass && residualsZero && countersZero && len(res.PlanDeviations) == 0
	return res
}

// buildReconcileDests returns n destinations: n minus round(refusedFraction x
// n) copies of successAddr and the rest refusedAddr, interleaved by a shuffle
// seeded with seed, so the same arguments give the same order.
func buildReconcileDests(n int, refusedFraction float64, successAddr, refusedAddr string, seed int64) ([]string, error) {
	if n <= 0 {
		return nil, fmt.Errorf("--n: %d must be greater than 0", n)
	}
	if math.IsNaN(refusedFraction) || refusedFraction < 0 || refusedFraction > 1 {
		return nil, fmt.Errorf("--refused-fraction: %v is outside 0..1", refusedFraction)
	}
	refused := int(math.Round(refusedFraction * float64(n)))
	out := make([]string, 0, n)
	for i := 0; i < n-refused; i++ {
		out = append(out, successAddr)
	}
	for i := 0; i < refused; i++ {
		out = append(out, refusedAddr)
	}
	rng := rand.New(rand.NewPCG(uint64(seed), 0x70617468))
	rng.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out, nil
}

// reserveClosedAddr returns a loopback ip:port with no listener, so a dial
// is refused.
func reserveClosedAddr() (string, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("reserve closed port: %w", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		return "", fmt.Errorf("release closed port: %w", err)
	}
	return addr, nil
}

// ownEdgeTotals sums the stats of edges made by comm toward each destination
// in dests. Edges to other destinations or from other commands are ignored.
func ownEdgeTotals(top topResponse, comm string, dests map[string]bool) map[string]destObserved {
	out := make(map[string]destObserved, len(dests))
	for _, e := range top.Ranked {
		key := fmt.Sprintf("%s:%d", e.Key.DestinationAddr, e.Key.DestinationPort)
		if e.Key.Command != comm || !dests[key] {
			continue
		}
		o := out[key]
		o.Attempts += e.Stats.Attempts
		o.Established += e.Stats.Established
		o.Failed += e.Stats.Failed
		out[key] = o
	}
	return out
}

// observedDelta returns post-pre per destination; a decrease is an error
// (the window was replaced or the daemon restarted).
func observedDelta(pre, post map[string]destObserved, dests map[string]bool) (map[string]destObserved, error) {
	out := make(map[string]destObserved, len(dests))
	for k := range dests {
		a, b := pre[k], post[k]
		if b.Attempts < a.Attempts || b.Established < a.Established || b.Failed < a.Failed {
			return nil, fmt.Errorf("edge stats for %s went down (%+v -> %+v); the window was replaced or the daemon restarted", k, a, b)
		}
		out[k] = destObserved{Attempts: b.Attempts - a.Attempts, Established: b.Established - a.Established, Failed: b.Failed - a.Failed}
	}
	return out, nil
}

type reconcileConfig struct {
	Client          *http.Client
	MetricsBase     string
	AgentPID        int
	ClkTck          int64
	Comm            string
	N               int
	Rate            int
	RefusedFraction float64
	Trials          int
	Seed            int64
	SuccessAddr     string
	RefusedAddr     string
	Out             string
	Provenance      provenance
	// DaemonSocket is the daemon's --socket path for the census; empty
	// records not_taken censuses. censusFor nil means the live source.
	DaemonSocket string
	censusFor    func(socketPath string) censusSource
	// settleClock is the clock the closing census settles on; the zero value
	// records no settle.
	settleClock settleClock

	// runTrial runs one trial; nil means runReconcileTrial.
	runTrial func(ctx context.Context, cfg reconcileConfig, index int, plan []string) (reconcileTrial, error)
}

type reconcileTrial struct {
	Index int   `json:"index"`
	Seed  int64 `json:"seed"`
	reconcileResult

	GeneratorN        uint64            `json:"generator_n"`
	GeneratorDialErrs uint64            `json:"generator_dial_errors"`
	GeneratorPreconn  uint64            `json:"generator_preconnect_errors"`
	DialSeconds       float64           `json:"dial_seconds"`
	AchievedPerSecond float64           `json:"achieved_attempts_per_sec"`
	DrainStable       bool              `json:"drain_stable"`
	GeneratorDrained  bool              `json:"generator_drained"`
	TopWindowRotated  bool              `json:"top_window_rotated"`
	UptimeSecondsPre  uint64            `json:"uptime_seconds_pre"`
	UptimeSecondsPost uint64            `json:"uptime_seconds_post"`
	MetricsPre        map[string]uint64 `json:"metrics_pre"`
	MetricsPost       map[string]uint64 `json:"metrics_post"`

	// Steal is the /proc/stat steal-time delta over the whole trial.
	Steal stealResult `json:"steal"`

	// The census at the trial's start and end, the dead-entry join, and H and
	// R from the two censuses. Recorded only.
	accountingEvidence
}

type reconcileReport struct {
	reportHeader
	Mode             string           `json:"mode"`
	AgentPID         int              `json:"agent_pid"`
	ClkTck           int64            `json:"clk_tck"`
	GeneratedAt      string           `json:"generated_at"`
	N                int              `json:"n"`
	Rate             int              `json:"rate"`
	RefusedFraction  float64          `json:"refused_fraction"`
	Seed             int64            `json:"seed"`
	TrialsRequested  int              `json:"trials_requested"`
	ScopeLimitations []string         `json:"scope_limitations"`
	Trials           []reconcileTrial `json:"trials"`
	TrialsPassed     int              `json:"trials_passed"`

	// ExactTrials counts trials with exact true. Exact is true only if the
	// report passed and every trial is exact. PlanDeviationTrials counts trials
	// with a plan deviation; HostWideExplanationEvents sums the trials' counts.
	// Summary is the one-line reading of these.
	ExactTrials               int    `json:"exact_trials"`
	Exact                     bool   `json:"exact"`
	PlanDeviationTrials       int    `json:"plan_deviation_trials"`
	HostWideExplanationEvents int64  `json:"host_wide_explanation_events"`
	Summary                   string `json:"summary"`
	Pass                      bool   `json:"pass"`
}

var reconcileScopeLimitations = []string{
	"The daemon must run with --window 1h (the default is 5s) so no aggregator window rotates during a trial; each trial checks go_aggregator_windows_completed and the /api/v1/top window start instead of assuming it, and a rotation makes the trial fail.",
	"Destinations are loopback IPv4 only: successes dial a listener inside the bench process, refusals dial a closed loopback port.",
	"The bpf_* counters, including metadata_miss and the connect-path ring failure figure, are host-wide. Other processes' events can inflate an explanation, so an explained shortfall is an upper bound on what the drop counters account for.",
	"Edges are matched by command name (comm), not PID, and only this tool's own comm is compared.",
	"At this low rate go_queue_overflow and go_edge_cardinality_overflow must be 0; both are listed as allowed explanations but any nonzero value fails the trial. A host-wide edge overflow (for example from background processes filling the edge cap over a 1h window) would otherwise excuse a shortfall this tool did not cause.",
	"A trial is exact only if every residual is 0 and every explanation counter is 0; plan_deviations marks trials whose closed port accepted connections or that saw no refusals despite refused_fraction > 0, and those are never exact.",
	"steal is the /proc/stat steal delta over the whole trial; it is reported, not used to pass or fail.",
	"Dials that fail at socket(2) never reach the connect hook; any such error fails the trial instead of being subtracted silently.",
}

func (cfg reconcileConfig) census() censusSource {
	if cfg.censusFor != nil {
		return cfg.censusFor(cfg.DaemonSocket)
	}
	return liveCensusSource(cfg.DaemonSocket)
}

func runReconcileTrial(ctx context.Context, cfg reconcileConfig, index int, plan []string) (reconcileTrial, error) {
	client, base := cfg.Client, cfg.MetricsBase
	seed := cfg.Seed + int64(index)
	dests := make(map[string]bool)
	for _, p := range plan {
		dests[p] = true
	}

	m0, err := verifyAgent(client, base, cfg.AgentPID, cfg.ClkTck)
	if err != nil {
		return reconcileTrial{}, err
	}
	// Quiescent point: the dialer has not started.
	censusSrc := cfg.census()
	var evidence accountingEvidence
	evidence.CensusPre = censusSrc.pre(ctx)
	t0, err := fetchTop(client, base, reconcileWindow)
	if err != nil {
		return reconcileTrial{}, fmt.Errorf("T0: %w", err)
	}
	stealStart := readStealSample()
	startedAt := time.Now()

	dialer := newTrackedDialer(plan)
	runDone := make(chan struct{})
	var runStart, runEnd time.Time
	stop := startDialer(ctx, func(c context.Context) {
		defer close(runDone)
		runStart = time.Now()
		dialer.Run(c, cfg.Rate)
		runEnd = time.Now()
	})
	defer stop()
	select {
	case <-runDone:
	case <-ctx.Done():
		return reconcileTrial{}, ctx.Err()
	}
	stop()
	if attempts, _ := dialer.Snapshot(); attempts != uint64(len(plan)) {
		return reconcileTrial{}, fmt.Errorf("dialer made %d of %d attempts", attempts, len(plan))
	}
	dialSeconds := runEnd.Sub(runStart).Seconds()
	if !(dialSeconds > 0) {
		return reconcileTrial{}, fmt.Errorf("dialer ran for %v", runEnd.Sub(runStart))
	}
	generatorDrained := dialer.Wait(reconcileDialTimeout)
	settling := censusSettling{Clock: cfg.settleClock, DrainEndNS: cfg.settleClock.nowNS(), Drained: generatorDrained}

	stable, err := waitDrain(ctx, func() (map[string]uint64, error) { return fetchMetrics(client, base) })
	if err != nil {
		return reconcileTrial{}, err
	}
	t1, err := fetchTop(client, base, reconcileWindow)
	if err != nil {
		return reconcileTrial{}, fmt.Errorf("T1: %w", err)
	}
	stealEnd := readStealSample()
	if err := settling.wait(ctx); err != nil {
		return reconcileTrial{}, err
	}
	m1, err := fetchMetrics(client, base)
	if err != nil {
		return reconcileTrial{}, fmt.Errorf("M1: %w", err)
	}
	if err := requireUptimeAdvanced(m0, m1, time.Since(startedAt)); err != nil {
		return reconcileTrial{}, err
	}
	// Quiescent point: dialer done and pipeline drained.
	evidence.closeAccounting(ctx, censusSrc, settling)

	d, err := computeReconcileDeltas(m0, m1)
	if err != nil {
		return reconcileTrial{}, err
	}
	tally := dialer.Tally()
	genN, genErrs := dialer.Snapshot()
	trial := reconcileTrial{
		Index:              index,
		Seed:               seed,
		GeneratorN:         genN,
		GeneratorDialErrs:  genErrs,
		GeneratorPreconn:   dialer.PreconnectErrors(),
		DialSeconds:        dialSeconds,
		AchievedPerSecond:  float64(genN) / dialSeconds,
		DrainStable:        stable,
		GeneratorDrained:   generatorDrained,
		UptimeSecondsPre:   m0["uptime_seconds"],
		UptimeSecondsPost:  m1["uptime_seconds"],
		MetricsPre:         m0,
		MetricsPost:        m1,
		Steal:              stealBetween(stealStart, stealEnd),
		accountingEvidence: evidence,
	}
	trial.TopWindowRotated = t0.Window.StartNS != 0 && t1.Window.StartNS != t0.Window.StartNS

	if d.WindowsCompleted != 0 || trial.TopWindowRotated {
		trial.reconcileResult = reconcileResult{
			Valid:          false,
			InvalidCause:   fmt.Sprintf("aggregator window rotated during the trial (windows_completed delta %d, top window changed %v); run the daemon with --window 1h", d.WindowsCompleted, trial.TopWindowRotated),
			Destinations:   []destResidual{},
			PlanDeviations: []string{},
			Diagnostics:    d,
			Blockers:       []string{"window_rotated"},
		}
		return trial, nil
	}

	observed, err := observedDelta(ownEdgeTotals(t0, cfg.Comm, dests), ownEdgeTotals(t1, cfg.Comm, dests), dests)
	if err != nil {
		return reconcileTrial{}, err
	}
	trial.reconcileResult = reconcile(reconcileInput{
		Dials:            tally,
		Observed:         observed,
		Deltas:           d,
		Recursion:        computeRecursion(m0, m1),
		DrainStable:      stable,
		GeneratorDrained: generatorDrained,
	})
	return trial, nil
}

// runReconcile runs cfg.Trials trials, checkpointing after each. The overall
// result passes only if every trial does.
func runReconcile(ctx context.Context, cfg reconcileConfig) (reconcileReport, error) {
	if cfg.Out != "" {
		if err := refuseExistingOutput(cfg.Out); err != nil {
			return reconcileReport{}, err
		}
	}
	runTrial := cfg.runTrial
	if runTrial == nil {
		runTrial = runReconcileTrial
	}
	report := reconcileReport{
		reportHeader:     reportHeader{Provenance: cfg.Provenance},
		Mode:             "reconcile",
		AgentPID:         cfg.AgentPID,
		ClkTck:           cfg.ClkTck,
		GeneratedAt:      time.Now().Format(time.RFC3339),
		N:                cfg.N,
		Rate:             cfg.Rate,
		RefusedFraction:  cfg.RefusedFraction,
		Seed:             cfg.Seed,
		TrialsRequested:  cfg.Trials,
		ScopeLimitations: reconcileScopeLimitations,
		Trials:           []reconcileTrial{},
	}
	fail := func(index int, cause error) (reconcileReport, error) {
		report.FailedAt = &failedAt{Mode: report.Mode, RepeatIndex: index}
		report.Error = cause.Error()
		if cfg.Out == "" {
			return report, cause
		}
		return report, failPartial(cfg.Out, report, cause)
	}

	for i := 0; i < cfg.Trials; i++ {
		if ctx.Err() != nil {
			return fail(i, ctx.Err())
		}
		plan, err := buildReconcileDests(cfg.N, cfg.RefusedFraction, cfg.SuccessAddr, cfg.RefusedAddr, cfg.Seed+int64(i))
		if err != nil {
			return fail(i, err)
		}
		fmt.Fprintf(os.Stderr, "pathpulse-bench: reconcile trial %d/%d\n", i+1, cfg.Trials)
		trial, err := runTrial(ctx, cfg, i, plan)
		if err != nil {
			return fail(i, fmt.Errorf("trial %d: %w", i, err))
		}
		report.Trials = append(report.Trials, trial)
		if trial.Pass {
			report.TrialsPassed++
		}
		if cfg.Out != "" {
			if err := writePartial(cfg.Out, report); err != nil {
				return report, fmt.Errorf("checkpoint after trial %d: %w", i, err)
			}
		}
	}

	report.Complete = true
	report.Pass = report.TrialsPassed == cfg.Trials && len(report.Trials) == cfg.Trials
	summarizeReconcile(&report)
	finishProvenance(&report.Provenance, liveProvenance)
	if cfg.Out != "" {
		if err := writeFinal(cfg.Out, report); err != nil {
			return report, err
		}
	}
	return report, nil
}

func runReconcileCmd(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("reconcile", flag.ContinueOnError)
	agentPID := flags.Int("agent-pid", 0, "PID of the running `pathpulse run --window 1h` daemon (required)")
	metricsAddr := flags.String("http", "http://127.0.0.1:7780", "pathpulse run's HTTP base URL")
	n := flags.Int("n", 1000, "connections dialed per trial")
	rate := flags.Int("rate", 100, "conn/s dial rate")
	refused := flags.Float64("refused-fraction", 0.1, "fraction of dials aimed at a closed loopback port")
	trials := flags.Int("trials", 10, "number of trials")
	seed := flags.Int64("seed", 1, "seed for the destination interleave; trial i uses seed+i")
	daemonSocket := flags.String("daemon-socket", "", "the daemon's --socket path; the census (exact accounting) is requested on it. Without it H and R are recorded as inputs missing")
	instanceType := flags.String("instance-type", "", "instance type of this host, recorded verbatim in the report provenance")
	out := flags.String("out", "", "output JSON path (default: pathpulse-bench-reconcile-<timestamp>.json)")
	const usage = "usage: pathpulse-bench reconcile --agent-pid PID [--http url] [--daemon-socket path] [--n N] [--rate N] [--refused-fraction F] [--trials N] [--seed N] [--instance-type s] [--out path]"
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%s: %w", usage, err)
	}
	if *agentPID <= 0 {
		return fmt.Errorf("%s: --agent-pid is required", usage)
	}
	if *n < 1 {
		return fmt.Errorf("--n: %d must be at least 1", *n)
	}
	if *rate < 1 {
		return fmt.Errorf("--rate: %d must be at least 1", *rate)
	}
	if *trials < 1 {
		return fmt.Errorf("--trials: %d must be at least 1", *trials)
	}
	if math.IsNaN(*refused) || *refused < 0 || *refused > 1 {
		return fmt.Errorf("--refused-fraction: %v is outside 0..1", *refused)
	}

	base := strings.TrimRight(*metricsAddr, "/")
	client := &http.Client{Timeout: 5 * time.Second}
	clkTck := detectClkTck()
	daemonMetrics, err := verifyAgent(client, base, *agentPID, clkTck)
	if err != nil {
		return err
	}
	comm, err := selfComm()
	if err != nil {
		return fmt.Errorf("reading own comm: %w", err)
	}
	successAddr, stopTarget, err := startSelfTarget()
	if err != nil {
		return fmt.Errorf("starting self-target listener: %w", err)
	}
	defer func() { _ = stopTarget() }()
	refusedAddr, err := reserveClosedAddr()
	if err != nil {
		return err
	}
	for _, a := range []string{successAddr, refusedAddr} {
		if err := rejectDaemonTarget(a, base); err != nil {
			return err
		}
	}
	if *out == "" {
		*out = fmt.Sprintf("pathpulse-bench-reconcile-%s.json", time.Now().Format("20060102-150405"))
	}

	benchConfig := map[string]any{
		"n":                *n,
		"rate":             *rate,
		"refused_fraction": *refused,
		"trials":           *trials,
		"seed":             *seed,
		"http":             base,
		"daemon_socket":    *daemonSocket,
		"top_window":       reconcileWindow.String(),
		"success_target":   successAddr,
		"refused_target":   refusedAddr,
	}
	cfg := reconcileConfig{
		Client:          client,
		MetricsBase:     base,
		AgentPID:        *agentPID,
		ClkTck:          clkTck,
		Comm:            comm,
		N:               *n,
		Rate:            *rate,
		RefusedFraction: *refused,
		Trials:          *trials,
		Seed:            *seed,
		SuccessAddr:     successAddr,
		RefusedAddr:     refusedAddr,
		DaemonSocket:    *daemonSocket,
		settleClock:     liveSettleClock(),
		Out:             *out,
		Provenance:      collectProvenance(liveProvenance, *agentPID, daemonMetrics, *instanceType, benchConfig),
	}
	report, err := runReconcile(ctx, cfg)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "pathpulse-bench: wrote %s\n", cfg.Out)
	if !report.Pass {
		return fmt.Errorf("reconcile: %d of %d trials passed", report.TrialsPassed, cfg.Trials)
	}
	return nil
}

// summarizeReconcile fills the report's exactness fields from its trials.
func summarizeReconcile(r *reconcileReport) {
	r.ExactTrials, r.PlanDeviationTrials, r.HostWideExplanationEvents = 0, 0, 0
	for _, t := range r.Trials {
		if t.Exact {
			r.ExactTrials++
		}
		if len(t.PlanDeviations) > 0 {
			r.PlanDeviationTrials++
		}
		r.HostWideExplanationEvents += t.HostWideExplanationEvents
	}
	r.Exact = r.Pass && len(r.Trials) > 0 && r.ExactTrials == len(r.Trials)
	switch {
	case !r.Pass:
		r.Summary = fmt.Sprintf("not reconciled: %d of %d trials passed", r.TrialsPassed, r.TrialsRequested)
	case r.Exact:
		r.Summary = fmt.Sprintf("reconciled exactly: %d of %d trials, no explanation counter moved", r.ExactTrials, len(r.Trials))
	default:
		r.Summary = fmt.Sprintf("reconciled with %d explained host-wide drops; %d of %d trials exact, %d with a plan deviation",
			r.HostWideExplanationEvents, r.ExactTrials, len(r.Trials), r.PlanDeviationTrials)
	}
}
