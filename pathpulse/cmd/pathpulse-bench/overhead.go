package main

// Overhead mode: paired agent-on / agent-off arms under the same load, for
// the V1 target "under 3% of one CPU at 1,000 new connections/s".
//
// The figure that matters is system-wide: the BPF programs run in the
// connecting task's context and in softirq, so the agent process's own CPU
// misses part of the cost. Each arm records the system busy CPU from
// /proc/stat, the workload process, the agent process and the remainder.
// This mode records the raw per-block pairs; the statistics are computed
// from them elsewhere.
//
// The tool starts the daemon itself so its PID is known, and an off arm
// verifies that no pathpulse process or program exists. A block is
//
//	valid           both arms ran and the on arm passed the treatment check
//	excluded_steal  steal over either arm exceeded --steal-limit-pct
//	invalid         the settle limit was hit, the daemon failed to start or
//	                exit cleanly, the treatment check failed, or a reading
//	                could not be taken
//
// and every block is recorded, with its reason.
//
// The treatment check requires fentryRuns (d(connect_started_emitted) +
// d(started_reserve_failed)) >= attempts - pre-connect errors over the whole
// arm, so a daemon that is running but not attached cannot pass as zero
// overhead. d(insert_fail) is recorded separately as a warning.
//
// Each on arm also records the exact accounting (accounting.go): the daemon
// census before the load starts and after the drain, the dead-entry join, and
// H and R from the two censuses. The census is never taken inside the load
// window. Recording only; the gates read it elsewhere.

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"runtime/debug"
	"strings"
	"time"
)

// Overhead modes.
const (
	overheadOnOff = "on-off"
	overheadAA    = "aa"

	overheadCalibrate = "calibrate"
)

// Block statuses.
const (
	blockValid         = "valid"
	blockExcludedSteal = "excluded_steal"
	blockInvalid       = "invalid"
	// blockExcludedEnvironment is a block whose every reason is the
	// environment's: it is counted and listed, never paired.
	blockExcludedEnvironment = "excluded_environment"
)

type overheadConfig struct {
	AgentBin string
	Mode     string
	Load     loadSpec
	Blocks   int
	// Seed orders the blocks; SeedSource is seedDerived or seedExplicit.
	Seed          uint64
	SeedSource    string
	Warmup        time.Duration
	Steady        time.Duration
	SettleTW      uint64
	SettleMax     time.Duration
	StealLimitPct float64
	// MaxIdlePct and MaxConnectErrFrac are the closed-loop saturation limits;
	// MaxIdlePct is unused with a fixed load.
	MaxIdlePct        float64
	MaxConnectErrFrac float64
	// Workers is the list a calibrate run steps through, in order.
	Workers      []int
	Window       string
	RingPoll     string
	CollectorURL string
	Out          string
	// LedgerPath is the run ledger; it is required and cannot be disabled.
	LedgerPath string
	ClkTck     int64
	Provenance provenance
}

// ledgerStart describes this run for its ledger start line.
func (c overheadConfig) ledgerStart() ledgerStart {
	load := c.Load.String()
	if c.Mode == overheadCalibrate {
		load = "closed:" + joinInts(c.Workers)
	}
	h := c.Provenance.Host
	return ledgerStart{
		Subcommand: "overhead", Mode: c.Mode, Load: load,
		Seed: &c.Seed, SeedSource: c.SeedSource, Blocks: &c.Blocks,
		Out: c.Out, BootID: h.BootID, MachineID: h.MachineID,
		BenchRevision: c.Provenance.BenchBinary.VCS.Revision,
	}
}

// overheadEnv is everything an arm reads from or starts on the host,
// injectable so the sequence runs without root.
type overheadEnv struct {
	start      daemonStarter
	client     *http.Client
	clkTck     int64
	readFile   func(string) ([]byte, error)
	readDir    func(string) ([]os.DirEntry, error)
	procs      func() ([]int, error)
	bpfProgs   func() ([]string, error)
	isRoot     func() bool
	sysStat    func() (cpuTimes, error)
	selfStat   func() (procStat, error)
	pidStat    func(pid int) (procStat, error)
	status     func(pid int) (statusMem, error)
	bpfMem     func(pid int) (uint64, string, string)
	buildInfo  func(exePath string) (*debug.BuildInfo, error)
	newLoad    func(spec loadSpec, target string) (loadGen, error)
	sleep      func(context.Context, time.Duration) error
	tempDir    func() (string, error)
	freeAddr   func() (string, error)
	identityOK func(client *http.Client, base string, pid int, clkTck int64) (map[string]uint64, error)
	now        func() time.Time
	// censusFor returns the census source for a daemon socket path; nil gives
	// a source that records not_taken.
	censusFor func(socketPath string) censusSource
	// monoNow reads CLOCK_MONOTONIC in ns, the base of the agent's window
	// bounds; windowTruth reads the daemon's completed windows; intervals holds
	// every arm's load span. Any left nil makes an on arm's window ground truth
	// inputs missing.
	monoNow     func() uint64
	windowTruth windowTruthSource
	intervals   *intervalLog
}

// census is the census source for the daemon listening on socketPath.
func (e *overheadEnv) census(socketPath string) censusSource {
	if e.censusFor == nil {
		return censusSource{Socket: socketPath}
	}
	return e.censusFor(socketPath)
}

// provenanceSource is the live provenance sources reading through the env's
// file reader, so finishProvenance sees the same host the arms did.
func (e *overheadEnv) provenanceSource() provenanceSources {
	src := liveProvenance
	src.readFile = e.readFile
	return src
}

func liveOverheadEnv(clkTck int64) *overheadEnv {
	return &overheadEnv{
		start:    execDaemon,
		client:   &http.Client{Timeout: 10 * time.Second},
		clkTck:   clkTck,
		readFile: os.ReadFile,
		readDir:  os.ReadDir,
		procs:    pathpulseProcs,
		bpfProgs: listBPFProgramNames,
		isRoot:   func() bool { return os.Geteuid() == 0 },
		sysStat: func() (cpuTimes, error) {
			data, err := readSystemStat()
			if err != nil {
				return cpuTimes{}, err
			}
			return parseCPUStat(string(data))
		},
		selfStat: func() (procStat, error) {
			data, err := os.ReadFile("/proc/self/stat")
			if err != nil {
				return procStat{}, fmt.Errorf("read /proc/self/stat: %w", err)
			}
			return parseProcStat(string(data))
		},
		pidStat:    readProcStat,
		status:     readStatusMem,
		bpfMem:     bpfKernelMemory,
		buildInfo:  liveProvenance.daemonBuildInfo,
		newLoad:    func(spec loadSpec, target string) (loadGen, error) { return spec.New(target) },
		sleep:      sleepCtx,
		tempDir:    func() (string, error) { return os.MkdirTemp("", "pathpulse-bench-") },
		freeAddr:   freeLoopbackAddr,
		identityOK: verifyAgent,
		now:        time.Now,
		censusFor:  liveCensusSource,

		monoNow:     monoNowNS,
		windowTruth: liveWindowTruthSource(),
		intervals:   &intervalLog{},
	}
}

// treatmentCheck is the on arm's proof that the agent was attached: the
// insert counters advanced by at least the dials that reached connect.
type treatmentCheck struct {
	Pass             bool   `json:"pass"`
	Attempts         uint64 `json:"attempts"`
	PreconnectErrors uint64 `json:"preconnect_errors"`
	Required         uint64 `json:"required_inserts"`
	InsertOkDelta    int64  `json:"metadata_insert_ok_delta"`
	InsertFailDelta  int64  `json:"metadata_insert_fail_delta"`
	// FentryRuns is d(connect_started_emitted) + d(started_reserve_failed),
	// the figure the check compares; ObservedInserts is d(insert_ok +
	// insert_fail), kept as a diagnostic (H = FentryRuns - ObservedInserts).
	FentryRuns        int64  `json:"fentry_runs"`
	ObservedInserts   int64  `json:"observed_inserts"`
	InsertFailWarning bool   `json:"insert_fail_warning"`
	Reason            string `json:"reason,omitempty"`
}

// computeTreatment applies the treatment check over the arm's bracket.
func computeTreatment(pre, post map[string]uint64, attempts, preconnect uint64) (treatmentCheck, error) {
	if preconnect > attempts {
		return treatmentCheck{}, fmt.Errorf("pre-connect errors %d exceed attempts %d", preconnect, attempts)
	}
	d, err := deltas(pre, post, "bpf_metadata_insert_ok", "bpf_metadata_insert_fail")
	if err != nil {
		return treatmentCheck{}, err
	}
	runs, err := metricsFentryRuns(pre, post)
	if err != nil {
		return treatmentCheck{}, err
	}
	t := treatmentCheck{
		Attempts:          attempts,
		PreconnectErrors:  preconnect,
		Required:          attempts - preconnect,
		InsertOkDelta:     d[0],
		InsertFailDelta:   d[1],
		FentryRuns:        runs,
		ObservedInserts:   d[0] + d[1],
		InsertFailWarning: d[1] > 0,
	}
	switch {
	case t.Required == 0:
		t.Reason = "no dial reached connect, so attachment cannot be shown"
	case t.FentryRuns < int64(t.Required):
		t.Reason = fmt.Sprintf("the hook saw %d connects, fewer than the %d dials that reached connect; the agent was not attached for the whole arm", t.FentryRuns, t.Required)
	default:
		t.Pass = true
	}
	return t, nil
}

// armLoss is loss items 1-3 over the arm's drained bracket.
type armLoss struct {
	EventLossNumerator      int64   `json:"event_loss_numerator"`
	EventLossDenominator    int64   `json:"event_loss_denominator"`
	EventLossFraction       float64 `json:"event_loss_fraction"`
	PipelineResidual        int64   `json:"pipeline_residual"`
	DecodeErrorsDelta       int64   `json:"decode_errors_delta"`
	RingReadErrorsDelta     int64   `json:"ring_read_errors_delta"`
	HookGap                 int64   `json:"hook_gap"`
	MetadataInsertOkDelta   int64   `json:"metadata_insert_ok_delta"`
	MetadataInsertFailDelta int64   `json:"metadata_insert_fail_delta"`
}

// onArmResult is what only an arm with the agent records.
type onArmResult struct {
	PID           int               `json:"pid"`
	LogPath       string            `json:"log_path"`
	Build         binaryInfo        `json:"daemon_binary"`
	Config        daemonConfig      `json:"daemon_config"`
	Treatment     *treatmentCheck   `json:"treatment_check,omitempty"`
	Loss          *armLoss          `json:"loss,omitempty"`
	Recursion     recursionResult   `json:"recursion"`
	DrainStable   bool              `json:"drain_stable"`
	VmRSSBytes    uint64            `json:"vm_rss_bytes"`
	VmHWMBytes    uint64            `json:"vm_hwm_bytes"`
	BPFMemBytes   uint64            `json:"bpf_kernel_mem_bytes"`
	BPFMemSource  string            `json:"bpf_kernel_mem_source"`
	BPFMemWarning string            `json:"bpf_kernel_mem_warning,omitempty"`
	ExitClean     bool              `json:"exit_clean"`
	ExitError     string            `json:"exit_error,omitempty"`
	MetricsPre    map[string]uint64 `json:"metrics_pre,omitempty"`
	MetricsPost   map[string]uint64 `json:"metrics_post,omitempty"`
	// The census before the load started and after the drain, the dead-entry
	// join, and H and R from the two censuses.
	accountingEvidence
}

// armResult is one arm. The numeric measurement fields are nil when the arm
// is invalid before they could be measured.
type armResult struct {
	Label           string          `json:"label"`
	Position        int             `json:"position_in_block"`
	AgentPresent    bool            `json:"agent_present"`
	AgentProvenance string          `json:"agent_provenance"`
	InvalidReasons  []invalidReason `json:"invalid_reasons"`
	Settle          settleResult    `json:"settle"`
	TWEnd           *uint64         `json:"tw_end"`
	// The TcpExt TIME_WAIT counters' change over the arm, from after the settle
	// wait to after the load drained. TCPTimeWaitOverflow means TIME_WAIT hit
	// tcp_max_tw_buckets and sockets were dropped: a fixed-load arm with a
	// window is gated on it (fixedGates), a closed load only records it.
	twDeltas

	WindowSeconds       float64  `json:"window_seconds"`
	System              *sysCPU  `json:"system_cpu"`
	Process             *procCPU `json:"process_cpu"`
	CPUMicrosPerSuccess *float64 `json:"cpu_us_per_success"`

	WindowAttempts   uint64  `json:"window_attempts"`
	WindowSuccesses  uint64  `json:"window_successes"`
	PreconnectErrors uint64  `json:"window_dial_errors_preconnect"`
	ConnectErrors    uint64  `json:"window_dial_errors_connect"`
	AttemptsPerSec   float64 `json:"attempts_per_sec"`
	SuccessesPerSec  float64 `json:"successes_per_sec"`

	TotalAttempts         uint64 `json:"arm_total_attempts"`
	TotalPreconnectErrors uint64 `json:"arm_total_preconnect_errors"`
	LoadDrained           bool   `json:"load_drained"`

	// PacerStats is set for fixed loads only. A dropped dial lowers
	// attempts_per_sec, which the rate gate already checks, so these fields
	// explain a shortfall and are not gated themselves.
	*PacerStats

	AgentAbsentVerified bool         `json:"agent_absent_verified"`
	Agent               *onArmResult `json:"agent,omitempty"`

	// GroundTruthCPU is the arm's generator counts checked against the daemon's
	// completed windows (groundtruth_cpu.go): not_applicable for an arm with no
	// agent. Recorded only; nothing gates on it here.
	GroundTruthCPU *cpuArmGroundTruth `json:"ground_truth_cpu,omitempty"`

	// Incomplete is set only on an arm a fatal error cut short: the phase it
	// was in and the error. The arm keeps every reason and reading collected
	// before it stopped.
	Incomplete *armIncomplete `json:"incomplete,omitempty"`
}

// Arm phases, in the order an arm passes through them. An arm interrupted in
// phasePrecheck had not yet shown that no agent was left from the arm before.
const (
	phasePrecheck    = "precheck"
	phaseSettle      = "settle"
	phaseDaemonStart = "daemon_start"
	phaseLoadStart   = "load_start"
	phaseWarmup      = "warmup"
	phaseWindow      = "window"
	phaseDrain       = "drain"
	phasePost        = "post"
	phaseAbsentCheck = "absent_check"
)

// armIncomplete says where a fatal error stopped an arm.
type armIncomplete struct {
	Phase string `json:"phase"`
	Error string `json:"error"`
}

// pacerStats returns the arm's pacer record, creating it on first use.
func (a *armResult) pacerStats() *PacerStats {
	if a.PacerStats == nil {
		a.PacerStats = &PacerStats{}
	}
	return a.PacerStats
}

func (a *armResult) invalidate(code, format string, args ...any) {
	a.InvalidReasons = append(a.InvalidReasons, newInvalidReason(code, a, format, args...))
}

func binaryInfoFor(read func(string) (*debug.BuildInfo, error), path string) binaryInfo {
	bi, err := read(path)
	if err != nil {
		return binaryInfo{
			VCS:         vcsInfo{Revision: "unknown", Modified: "unknown"},
			GoVersion:   "unknown",
			Race:        raceUnknown,
			Unavailable: unavailableErr(err),
		}
	}
	return binaryFromBuildInfo(bi)
}

// runArm runs one arm. A non-nil error is fatal to the run (the context
// ended or a pre-check refused); anything that only invalidates the block
// is recorded in InvalidReasons.
func runArm(ctx context.Context, env *overheadEnv, cfg overheadConfig, blockIdx, position int, label string) (res armResult, err error) {
	withAgent := label == "on"
	arm := armResult{
		Label:          label,
		Position:       position,
		AgentPresent:   withAgent,
		InvalidReasons: []invalidReason{},
	}
	if withAgent {
		arm.AgentProvenance = "agent present; daemon build info under agent.daemon_binary"
	} else {
		arm.AgentProvenance = "agent absent"
	}

	phase := phasePrecheck
	// An error return leaves the arm marked incomplete, in the phase it was in.
	defer func() {
		if err != nil {
			res.Incomplete = &armIncomplete{Phase: phase, Error: err.Error()}
		}
	}()
	if err := preCheck(ctx, env); err != nil {
		return arm, err
	}
	// ctxFail records the arm's own failure against it, then ends the run if
	// the run was canceled. The failure is kept either way: a canceled run must
	// not turn the arm's reasons into the context error.
	ctxFail := func(code, format string, args ...any) (armResult, error) {
		arm.invalidate(code, format, args...)
		if err := ctx.Err(); err != nil {
			return arm, err
		}
		return arm, nil
	}

	phase = phaseSettle
	settle, err := settleTW(ctx, env.readFile, cfg.SettleTW, cfg.SettleMax, env.sleep)
	if err != nil {
		return ctxFail(codeSettleRead, "%v", err)
	}
	arm.Settle = settle
	if settle.TimedOut {
		return ctxFail(codeSettleLimit, "tw %d still above %d after %v", settle.TWStart, cfg.SettleTW, cfg.SettleMax)
	}

	// The arm's TIME_WAIT counter span starts once the settle wait is over.
	twStart := readTWCounters(env.readFile)

	var (
		handle daemonHandle
		base   string
		spec   daemonSpec
		m0     map[string]uint64
		// censusPre is the census at m0.
		censusPre *censusRecord
	)
	if withAgent {
		phase = phaseDaemonStart
		dir, err := env.tempDir()
		if err != nil {
			return ctxFail(codeTempDir, "%v", err)
		}
		defer func() { _ = os.RemoveAll(dir) }()
		addr, err := env.freeAddr()
		if err != nil {
			return ctxFail(codeFreeAddr, "%v", err)
		}
		spec = daemonSpec{
			Bin:          cfg.AgentBin,
			HTTPAddr:     addr,
			SocketPath:   dir + "/pathpulse.sock",
			Window:       cfg.Window,
			RingPoll:     cfg.RingPoll,
			CollectorURL: cfg.CollectorURL,
			LogPath:      fmt.Sprintf("%s.block%d-%s.daemon.log", cfg.Out, blockIdx, label),
		}
		base = "http://" + addr
		if handle, err = env.start(spec); err != nil {
			return ctxFail(codeDaemonStart, "%v", err)
		}
		defer handle.Kill()
		if err := waitReady(ctx, env.client, base, handle.Exited(), readyLimit, env.sleep); err != nil {
			return ctxFail(codeDaemonStart, "%v", err)
		}
		if m0, err = env.identityOK(env.client, base, handle.PID(), env.clkTck); err != nil {
			return ctxFail(codeDaemonIdentity, "%v", err)
		}
		// Quiescent point: the daemon is up and no load has started.
		censusPre = env.census(spec.SocketPath).pre(ctx)
	}

	phase = phaseLoadStart
	target, stopTarget, err := startSelfTargetIPs(max(cfg.Load.NumIPs, 1))
	if err != nil {
		return ctxFail(codeListener, "self-target listener: %v", err)
	}
	defer func() { _ = stopTarget() }()
	if withAgent {
		if err := rejectDaemonTarget(target, base); err != nil {
			return ctxFail(codeFreeAddr, "%v", err)
		}
	}
	load, err := env.newLoad(cfg.Load, target)
	if err != nil {
		return ctxFail(codeLoadCreate, "%v", err)
	}
	var loadStartNS uint64
	if env.monoNow != nil {
		loadStartNS = env.monoNow()
	}
	intervalID := -1
	if env.intervals != nil {
		intervalID = env.intervals.add(loadInterval{Label: label, Block: blockIdx, Position: position, StartNS: loadStartNS})
	}
	stopLoad := load.Start(ctx)
	defer stopLoad()

	phase = phaseWarmup
	if err := env.sleep(ctx, cfg.Warmup); err != nil {
		return arm, err
	}
	phase = phaseWindow

	type edge struct {
		at     time.Time
		sys    cpuTimes
		self   procStat
		agent  procStat
		counts loadCounts
	}
	// read takes one window edge in a fixed order: /proc/stat, this
	// process, the agent, then the generator counts.
	read := func() (edge, string, error) {
		e := edge{at: env.now()}
		var err error
		if e.sys, err = env.sysStat(); err != nil {
			return e, codeWindowReadSystem, fmt.Errorf("/proc/stat: %w", err)
		}
		if e.self, err = env.selfStat(); err != nil {
			return e, codeWindowReadSelf, err
		}
		if withAgent {
			if e.agent, err = env.pidStat(handle.PID()); err != nil {
				return e, codeWindowReadAgent, err
			}
		}
		e.counts = load.Snapshot()
		return e, "", nil
	}
	e0, code, err := read()
	if err != nil {
		return ctxFail(code, "window start: %v", err)
	}
	if err := env.sleep(ctx, cfg.Steady); err != nil {
		return arm, err
	}
	e1, code, err := read()
	if err != nil {
		return ctxFail(code, "window end: %v", err)
	}

	phase = phaseDrain
	stopLoad()
	arm.LoadDrained = load.Wait(dialWaitLimit)
	var loadEndNS uint64
	if env.monoNow != nil {
		loadEndNS = env.monoNow()
		if env.intervals != nil {
			env.intervals.setEnd(intervalID, loadEndNS)
		}
	}
	if !arm.LoadDrained {
		arm.invalidate(codeLoadNotDrained, "the load generator had not drained after %v", dialWaitLimit)
	}
	final := load.Snapshot()
	arm.TotalAttempts, arm.TotalPreconnectErrors = final.Attempts, final.Preconnect
	if final.Pacer != nil {
		arm.pacerStats().TotalDropped = final.Pacer.Dropped
	}
	if tw, err := readSockstatTW(env.readFile); err != nil {
		arm.invalidate(codeTWEndRead, "%v", err)
	} else {
		arm.TWEnd = &tw
	}
	arm.recordTWDeltas(env.readFile, twStart)

	arm.measure(env, cfg, e0.at, e1.at, e0.sys, e1.sys, e0.self, e1.self, e0.agent, e1.agent, e0.counts, e1.counts)

	if withAgent {
		phase = phasePost
		truth := cpuTruthInput{
			Target: target, NumIPs: cfg.Load.NumIPs, IntervalID: intervalID,
			LoadStartNS: loadStartNS, LoadEndNS: loadEndNS, Drained: arm.LoadDrained, Final: final,
		}
		if err := arm.finishOn(ctx, env, handle, base, spec, m0, censusPre, truth); err != nil {
			return arm, err
		}
	} else {
		arm.GroundTruthCPU = notApplicableCPUTruth()
		phase = phaseAbsentCheck
		if err := requireAgentAbsent(ctx, env); err != nil {
			if ctx.Err() != nil {
				return arm, ctx.Err()
			}
			arm.invalidate(codeAgentAppeared, "%v", err)
		} else {
			arm.AgentAbsentVerified = true
		}
	}
	return arm, nil
}

// measure fills the window CPU, process split and rates.
func (a *armResult) measure(env *overheadEnv, cfg overheadConfig, t0, t1 time.Time, sys0, sys1 cpuTimes, self0, self1, agent0, agent1 procStat, c0, c1 loadCounts) {
	elapsed := t1.Sub(t0)
	sys, err := computeSysCPU(sys0, sys1, elapsed, env.clkTck)
	if err != nil {
		a.invalidate(codeSystemCPU, "%v", err)
		return
	}
	a.System = &sys
	a.WindowSeconds = sys.ElapsedSeconds

	var ap0, ap1 *procStat
	if a.AgentPresent {
		ap0, ap1 = &agent0, &agent1
	}
	proc, err := computeProcCPU(sys, self0, self1, ap0, ap1, env.clkTck)
	if err != nil {
		a.invalidate(codeProcessCPU, "%v", err)
	} else {
		a.Process = &proc
	}

	if c1.Attempts < c0.Attempts || c1.Errors < c0.Errors || c1.Preconnect < c0.Preconnect {
		a.invalidate(codeGeneratorCountsDecreased, "generator counts went down across the window")
		return
	}
	attempts, errs, pre := c1.Attempts-c0.Attempts, c1.Errors-c0.Errors, c1.Preconnect-c0.Preconnect
	if errs > attempts || pre > errs {
		a.invalidate(codeGeneratorCountsInconsistent, "attempts %d, errors %d, pre-connect %d", attempts, errs, pre)
		return
	}
	if c0.Pacer != nil && c1.Pacer != nil {
		a.pacerStats().window(c0.Pacer, c1.Pacer)
	}
	a.WindowAttempts, a.WindowSuccesses = attempts, attempts-errs
	a.PreconnectErrors, a.ConnectErrors = pre, errs-pre
	a.AttemptsPerSec = float64(attempts) / a.WindowSeconds
	a.SuccessesPerSec = float64(a.WindowSuccesses) / a.WindowSeconds
	us, err := cpuMicrosPerSuccess(sys.BusyJiffies, env.clkTck, int64(a.WindowSuccesses))
	if err != nil {
		a.invalidate(codeCPUUsPerSuccess, "%v", err)
		return
	}
	a.CPUMicrosPerSuccess = &us
}

// finishOn drains the daemon, reads its memory and counters, stops it and
// applies the treatment check. A non-nil error is fatal (context ended).
func (a *armResult) finishOn(ctx context.Context, env *overheadEnv, handle daemonHandle, base string, spec daemonSpec, m0 map[string]uint64, censusPre *censusRecord, truth cpuTruthInput) error {
	on := &onArmResult{PID: handle.PID(), LogPath: spec.LogPath, MetricsPre: m0}
	on.CensusPre = censusPre
	a.Agent = on
	on.Build = binaryInfoFor(env.buildInfo, fmt.Sprintf("/proc/%d/exe", handle.PID()))
	on.Config = daemonConfig{Flags: spec.args(), CollectorEnabled: spec.CollectorURL != ""}
	if v, err := ringPollIntervalMS(m0); err != nil {
		on.Config.RingPollNote = unavailable(err.Error())
	} else {
		on.Config.RingPollIntervalMS = &v
	}

	var m1 map[string]uint64
	stable, err := waitDrain(ctx, func() (map[string]uint64, error) { return fetchMetrics(env.client, base) })
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	// The drain wait counts toward the settle. This is after the window's end
	// read (e1), so the settle never delays an edge.
	settling := censusSettling{Clock: settleClock{now: env.monoNow, sleep: env.sleep}, DrainEndNS: truth.LoadEndNS, Drained: a.LoadDrained}
	if werr := settling.wait(ctx); werr != nil {
		return werr
	}
	if err != nil {
		a.invalidate(codeDrainError, "%v", err)
	} else {
		on.DrainStable = stable
		if !stable {
			a.invalidate(codeDrainUnstable, "the daemon's counters were still moving at the drain limit")
		}
		if m1, err = fetchMetrics(env.client, base); err != nil {
			a.invalidate(codePostMetrics, "%v", err)
		}
	}
	on.MetricsPost = m1
	// Quiescent point: the load has drained and so has the pipeline. Dump,
	// census, dump; then H and R from the two censuses. Taken even when the
	// drain failed, so the report shows what the census saw.
	on.closeAccounting(ctx, env.census(spec.SocketPath), settling)

	// After the census, so the nudges the wait makes cannot touch the exact
	// accounting, and before the memory read, so VmHWM includes the history at
	// its size at the end of the arm.
	truth.Socket, truth.Base, truth.Window = spec.SocketPath, base, spec.Window
	gt, err := env.cpuArmTruth(ctx, truth)
	if err != nil {
		return err
	}
	a.GroundTruthCPU = gt

	if mem, err := env.status(handle.PID()); err != nil {
		a.invalidate(codeVMStatusRead, "%v", err)
	} else {
		on.VmRSSBytes, on.VmHWMBytes = mem.VmRSSBytes, mem.VmHWMBytes
	}
	on.BPFMemBytes, on.BPFMemSource, on.BPFMemWarning = env.bpfMem(handle.PID())

	if err := handle.Stop(daemonStopLimit); err != nil {
		on.ExitError = err.Error()
		a.invalidate(codeDaemonUncleanExit, "%v", err)
	} else {
		on.ExitClean = true
	}

	if m1 == nil {
		return nil
	}
	on.Recursion = computeRecursion(m0, m1)
	t, err := computeTreatment(m0, m1, a.TotalAttempts, a.TotalPreconnectErrors)
	if err != nil {
		a.invalidate(codeTreatmentCheckError, "%v", err)
		return nil
	}
	on.Treatment = &t
	if !t.Pass {
		a.invalidate(codeTreatmentCheckFailed, "%s", t.Reason)
	}
	loss, err := computeLoss(m0, m1, m0, m1, a.TotalAttempts, a.TotalPreconnectErrors)
	if err != nil {
		a.invalidate(codeLossCompute, "%v", err)
		return nil
	}
	on.Loss = &armLoss{
		EventLossNumerator:      loss.EventLossNumerator,
		EventLossDenominator:    loss.EventLossDenominator,
		EventLossFraction:       loss.EventLossFraction,
		PipelineResidual:        loss.PipelineResidual,
		DecodeErrorsDelta:       loss.DecodeErrorsDelta,
		RingReadErrorsDelta:     loss.RingReadErrorsDelta,
		HookGap:                 loss.HookGap,
		MetadataInsertOkDelta:   loss.MetadataInsertOkDelta,
		MetadataInsertFailDelta: loss.MetadataInsertFailDelta,
	}
	return nil
}

// overheadBlock is one randomized-order pair of arms. Arms are in the order
// they ran; pair them by label.
type overheadBlock struct {
	Index  int      `json:"index"`
	Order  []string `json:"order"`
	Status string   `json:"status"`
	Reason string   `json:"reason,omitempty"`
	// InvalidReasons is the union of the arms' reasons and the block gate
	// reasons.
	InvalidReasons []invalidReason `json:"invalid_reasons"`
	// StealTriggeredBy lists the arms whose steal was over the limit.
	StealTriggeredBy []string `json:"steal_triggered_by,omitempty"`
	rateParity
	Arms []armResult `json:"arms"`

	// inFlight is the arm a fatal error stopped; runBlock sets it with the
	// error and it is never written as part of a block.
	inFlight *armResult

	// agentKind is the input kind regateBlock judged the block's agent records
	// under; empty on a block that was not re-gated. It is never written.
	agentKind string
}

// armLabels returns the two arm labels for a mode, in canonical order.
func armLabels(mode string) [2]string {
	if mode == overheadAA {
		return [2]string{"a", "b"}
	}
	return [2]string{"on", "off"}
}

// blockOrders returns the arm order of each block: exactly half the blocks run
// the test arm first, placed by a seeded shuffle, so a position effect cannot
// bias the paired delta. The same arguments give the same orders. blocks must
// be even.
func blockOrders(mode string, blocks int, seed uint64) ([][2]string, error) {
	if blocks%2 != 0 {
		return nil, fmt.Errorf("blocks: %d is odd; --mode %s needs an even count so exactly half run the test arm first", blocks, mode)
	}
	labels := armLabels(mode)
	out := make([][2]string, blocks)
	for i, testFirst := range testFirstSchedule(blocks, seed) {
		if testFirst {
			out[i] = labels
		} else {
			out[i] = [2]string{labels[1], labels[0]}
		}
	}
	return out, nil
}

// armReasons is the union of the arms' reasons, in arm order.
func armReasons(arms []armResult) []invalidReason {
	out := []invalidReason{}
	for _, a := range arms {
		out = append(out, a.InvalidReasons...)
	}
	return out
}

// joinReasons renders reasons for a block's human-readable reason.
func joinReasons(reasons []invalidReason) string {
	parts := make([]string, len(reasons))
	for i, r := range reasons {
		parts[i] = r.String()
	}
	return strings.Join(parts, "; ")
}

// classifyBlock decides a block's status from its arms' reasons.
func classifyBlock(arms []armResult, limitPct float64) (status, reason string) {
	return classifyReasons(armReasons(arms), arms, limitPct)
}

// classifyReasons decides a block's status from its reasons. Any agent or
// harness reason makes the block invalid. Otherwise steal over the limit in
// either arm excludes both; otherwise a block whose reasons are all the
// environment's is excluded_environment.
func classifyReasons(reasons []invalidReason, arms []armResult, limitPct float64) (status, reason string) {
	for _, r := range reasons {
		if r.Cause != causeEnvironment {
			return blockInvalid, joinReasons(reasons)
		}
	}
	var over []string
	for _, a := range arms {
		if a.System != nil && a.System.StealPctOfTotal > limitPct {
			over = append(over, fmt.Sprintf("arm %s steal %.3f%% of total CPU", a.Label, a.System.StealPctOfTotal))
		}
	}
	if len(over) > 0 {
		return blockExcludedSteal, fmt.Sprintf("%s exceeds --steal-limit-pct %v; both arms excluded", strings.Join(over, ", "), limitPct)
	}
	if len(reasons) > 0 {
		return blockExcludedEnvironment, joinReasons(reasons)
	}
	return blockValid, ""
}

// errorFraction is the window's dial errors over its attempts; 0 with no
// attempts, which an arm that measured nothing has already been invalidated for.
func (a *armResult) errorFraction() float64 {
	if a.WindowAttempts == 0 {
		return 0
	}
	return float64(a.ConnectErrors+a.PreconnectErrors) / float64(a.WindowAttempts)
}

func runBlock(ctx context.Context, env *overheadEnv, cfg overheadConfig, idx int, order [2]string) (overheadBlock, error) {
	b := overheadBlock{Index: idx, Order: order[:], Arms: []armResult{}, InvalidReasons: []invalidReason{}}
	for pos, label := range order {
		fmt.Fprintf(os.Stderr, "pathpulse-bench: overhead block %d/%d arm %s\n", idx+1, cfg.Blocks, label)
		arm, err := runArm(ctx, env, cfg, idx, pos, label)
		if err != nil {
			b.inFlight = &arm
			return b, err
		}
		b.Arms = append(b.Arms, arm)
		if len(arm.InvalidReasons) > 0 {
			break
		}
	}
	g := cfg.gates()
	b.InvalidReasons = append(armReasons(b.Arms), blockGates(b.Arms, cfg.Load, g)...)
	b.StealTriggeredBy = stealArms(b.Arms, g.StealLimitPct)
	b.rateParity = blockRateParity(b.Arms, cfg.Load)
	b.Status, b.Reason = classifyReasons(b.InvalidReasons, b.Arms, g.StealLimitPct)
	if (b.Status == blockInvalid || b.Status == blockExcludedEnvironment) && len(b.Arms) < len(order) {
		b.Reason += fmt.Sprintf("; arm %s not run", order[len(b.Arms)])
	}
	return b, nil
}

type overheadReport struct {
	reportHeader
	SchemaVersion int         `json:"schema_version"`
	Mode          string      `json:"mode"`
	OverheadMode  string      `json:"overhead_mode"`
	Load          string      `json:"load"`
	ClkTck        int64       `json:"clk_tck"`
	GeneratedAt   string      `json:"generated_at"`
	Seed          uint64      `json:"seed"`
	SeedSource    string      `json:"seed_source"`
	SeedMethod    string      `json:"seed_method"`
	BlockOrder    [][2]string `json:"block_order"`
	StealLimitPct float64     `json:"steal_limit_pct"`
	// Gates are the constants this run applied; ProtocolGates are the protocol
	// values, so a run on other constants can be told from one on the protocol.
	Gates          gateConstants   `json:"gates"`
	ProtocolGates  gateConstants   `json:"protocol_gates"`
	Requested      int             `json:"blocks_requested"`
	BlocksValid    int             `json:"blocks_valid"`
	BlocksExcluded int             `json:"blocks_excluded_steal"`
	BlocksExclEnv  int             `json:"blocks_excluded_environment"`
	BlocksInvalid  int             `json:"blocks_invalid"`
	Blocks         []overheadBlock `json:"blocks"`
	// IncompleteBlock holds the arms completed in the block a fatal error
	// (including cancellation) interrupted. It is not counted in any tally.
	IncompleteBlock *incompleteBlock `json:"incomplete_block,omitempty"`
	// NotableProcesses are diagnostic warnings only; they never gate a block.
	NotableProcesses notableSnapshots `json:"notable_processes"`
	// Closed-loop settings, present with a closed load.
	NumIPs            int      `json:"num_ips,omitempty"`
	MaxIdlePct        *float64 `json:"max_idle_pct,omitempty"`
	MaxConnectErrFrac *float64 `json:"max_connect_error_frac,omitempty"`
}

func (r *overheadReport) tally() {
	r.BlocksValid, r.BlocksExcluded, r.BlocksExclEnv, r.BlocksInvalid = 0, 0, 0, 0
	for _, b := range r.Blocks {
		switch b.Status {
		case blockValid:
			r.BlocksValid++
		case blockExcludedSteal:
			r.BlocksExcluded++
		case blockExcludedEnvironment:
			r.BlocksExclEnv++
		default:
			r.BlocksInvalid++
		}
	}
}

// runOverhead runs cfg.Blocks blocks, checkpointing after each.
func runOverhead(ctx context.Context, env *overheadEnv, cfg overheadConfig) (overheadReport, error) {
	if cfg.Out != "" {
		if err := refuseExistingOutput(cfg.Out); err != nil {
			return overheadReport{}, err
		}
	}
	orders, err := blockOrders(cfg.Mode, cfg.Blocks, cfg.Seed)
	if err != nil {
		return overheadReport{}, err
	}
	// The clocksource is checked before the ledger start line too, so a refused
	// run spends nothing.
	if err := requireClocksource(env.readFile); err != nil {
		return overheadReport{}, err
	}
	// A fixed load needs the TIME_WAIT cap checked before the ledger start line,
	// so a refused run spends nothing.
	if cfg.Load.Kind != loadClosed {
		if err := requireTWBuckets(env.readFile, cfg.Load.Rate, cfg.SettleTW); err != nil {
			return overheadReport{}, err
		}
	}
	run, err := beginLedgerRun(cfg.LedgerPath, cfg.ledgerStart())
	if err != nil {
		return overheadReport{}, err
	}
	report := overheadReport{
		reportHeader:  reportHeader{Provenance: cfg.Provenance, LedgerRef: run.ref()},
		SchemaVersion: overheadSchemaVersion,
		Mode:          "overhead",
		OverheadMode:  cfg.Mode,
		Load:          cfg.Load.String(),
		ClkTck:        cfg.ClkTck,
		GeneratedAt:   time.Now().Format(time.RFC3339),
		Seed:          cfg.Seed,
		SeedSource:    cfg.SeedSource,
		SeedMethod:    seedMethod,
		BlockOrder:    orders,
		StealLimitPct: cfg.StealLimitPct,
		Gates:         cfg.gates(),
		ProtocolGates: protocolGateConstants(),
		Requested:     cfg.Blocks,
		Blocks:        []overheadBlock{},
	}
	if cfg.Load.Kind == loadClosed {
		report.NumIPs = max(cfg.Load.NumIPs, 1)
		report.MaxIdlePct, report.MaxConnectErrFrac = &cfg.MaxIdlePct, &cfg.MaxConnectErrFrac
	}
	report.NotableProcesses.Start = scanNotable(env.readDir, env.readFile)
	fail := func(index int, cause error) (overheadReport, error) {
		report.recordFail(ctx, cause)
		report.FailAbsent = failPathAbsentCheck(env)
		finishProvenance(&report.Provenance, env.provenanceSource())
		report.NotableProcesses.End = scanNotable(env.readDir, env.readFile)
		report.FailedAt = &failedAt{Mode: report.Mode, RepeatIndex: index}
		report.Error = cause.Error()
		report.tally()
		return report, run.fail(cfg.Out, report, cause, ledgerCounts{Blocks: intPtr(len(report.Blocks))})
	}
	for i, order := range orders {
		if ctx.Err() != nil {
			return fail(i, ctx.Err())
		}
		block, err := runBlock(ctx, env, cfg, i, order)
		if err != nil {
			report.IncompleteBlock = &incompleteBlock{Index: i, Order: order[:], Arms: append([]armResult{}, block.Arms...), InFlight: block.inFlight}
			return fail(i, fmt.Errorf("block %d: %w", i, err))
		}
		report.Blocks = append(report.Blocks, block)
		report.tally()
		if cfg.Out != "" {
			if err := writePartial(cfg.Out, report); err != nil {
				return report, run.abort(fmt.Errorf("checkpoint after block %d: %w", i, err), ledgerCounts{Blocks: intPtr(len(report.Blocks))})
			}
		}
	}
	report.Complete = true
	report.tally()
	finishProvenance(&report.Provenance, env.provenanceSource())
	report.NotableProcesses.End = scanNotable(env.readDir, env.readFile)
	if err := run.complete(cfg.Out, report, ledgerCounts{Blocks: intPtr(len(report.Blocks))}); err != nil {
		return report, err
	}
	return report, nil
}

// incompleteBlock is the block a fatal error interrupted: the arms that
// completed before it, and the arm that was running, marked incomplete with its
// phase and the reasons it had collected.
type incompleteBlock struct {
	Index    int         `json:"index"`
	Order    []string    `json:"order"`
	Arms     []armResult `json:"arms"`
	InFlight *armResult  `json:"in_flight_arm,omitempty"`
}
