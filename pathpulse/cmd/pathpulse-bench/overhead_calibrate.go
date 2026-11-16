package main

// Calibrate mode: find the closed-loop worker count W that saturates the
// host, before published runs freeze it. Only off arms run, one per W in the
// order given, each with the normal settle, warmup and steady window; --blocks
// repeats the whole list. A run is judged only by the arm's own checks and the
// steal limit: idle and connect errors are what is being measured, and
// recommended_w is where they and the throughput say W is enough.

import (
	"context"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"
	"time"
)

// recommendThroughputTol is how close to the best throughput a W must be to
// be recommended: 2% below the best is the widest gap still counted as
// saturated (docs/benchmark-protocol.md, calibration).
const recommendThroughputTol = 0.02

// minCalibrationPasses is how many valid runs a W needs before it can be
// recommended or counted as the best, so one lucky run cannot pick W
// (docs/benchmark-protocol.md, calibration). It is also the default --blocks
// for calibrate mode.
const minCalibrationPasses = 3

// calibrateRun is one off arm at one W.
type calibrateRun struct {
	Block   int       `json:"block"`
	Workers int       `json:"workers"`
	Status  string    `json:"status"`
	Reason  string    `json:"reason,omitempty"`
	Arm     armResult `json:"arm"`
}

// calibrateWorker is one W over its repeats. The means and the error fraction
// cover valid runs only; steal covers every run that measured it.
type calibrateWorker struct {
	Workers         int      `json:"workers"`
	RunsValid       int      `json:"runs_valid"`
	RunsExcluded    int      `json:"runs_excluded_steal"`
	RunsExclEnv     int      `json:"runs_excluded_environment"`
	RunsInvalid     int      `json:"runs_invalid"`
	SuccessesPerSec *float64 `json:"successes_per_sec"`
	IdlePct         *float64 `json:"idle_pct_of_total"`
	ConnectErrFrac  *float64 `json:"connect_error_frac"`
	StealPct        *float64 `json:"steal_pct_of_total_max"`
}

type calibrateReport struct {
	reportHeader
	SchemaVersion int `json:"schema_version"`
	// Calibrate randomizes nothing; the seed fields record what the run would
	// have used, derived the same way as for the paired modes.
	Seed              uint64            `json:"seed"`
	SeedSource        string            `json:"seed_source"`
	SeedMethod        string            `json:"seed_method"`
	NotableProcesses  notableSnapshots  `json:"notable_processes"`
	Mode              string            `json:"mode"`
	OverheadMode      string            `json:"overhead_mode"`
	Load              string            `json:"load"`
	WorkerList        []int             `json:"worker_list"`
	NumIPs            int               `json:"num_ips"`
	ClkTck            int64             `json:"clk_tck"`
	GeneratedAt       string            `json:"generated_at"`
	StealLimitPct     float64           `json:"steal_limit_pct"`
	MaxIdlePct        float64           `json:"max_idle_pct"`
	Gates             gateConstants     `json:"gates"`
	ProtocolGates     gateConstants     `json:"protocol_gates"`
	BlocksRequested   int               `json:"blocks_requested"`
	Runs              []calibrateRun    `json:"runs"`
	PerWorker         []calibrateWorker `json:"per_worker"`
	RecommendedW      *int              `json:"recommended_w"`
	RecommendedReason string            `json:"recommended_w_reason"`
	IncompleteRun     *calibrateRun     `json:"incomplete_run,omitempty"`
}

// summarizeWorkers aggregates runs per W, in ascending W.
func summarizeWorkers(workers []int, runs []calibrateRun) []calibrateWorker {
	ws := slices.Clone(workers)
	slices.Sort(ws)
	out := make([]calibrateWorker, 0, len(ws))
	for _, w := range ws {
		s := calibrateWorker{Workers: w}
		var succ, idle, steal float64
		var attempts, errs uint64
		haveSteal := false
		for _, r := range runs {
			if r.Workers != w {
				continue
			}
			if r.Arm.System != nil {
				steal, haveSteal = math.Max(steal, r.Arm.System.StealPctOfTotal), true
			}
			switch r.Status {
			case blockValid:
				s.RunsValid++
				succ += r.Arm.SuccessesPerSec
				idle += r.Arm.System.IdlePctOfTotal
				attempts += r.Arm.WindowAttempts
				errs += r.Arm.ConnectErrors + r.Arm.PreconnectErrors
			case blockExcludedSteal:
				s.RunsExcluded++
			case blockExcludedEnvironment:
				s.RunsExclEnv++
			default:
				s.RunsInvalid++
			}
		}
		if haveSteal {
			s.StealPct = &steal
		}
		if s.RunsValid > 0 {
			n := float64(s.RunsValid)
			ms, mi := succ/n, idle/n
			s.SuccessesPerSec, s.IdlePct = &ms, &mi
			// A valid run has measured attempts, so the divisor is not zero.
			f := float64(errs) / float64(attempts)
			s.ConnectErrFrac = &f
		}
		out = append(out, s)
	}
	return out
}

// recommendLimits are the limits a worker count must meet to be recommended:
// mean idle strictly below MaxIdlePct and a mean connect-error fraction of at
// most MaxConnectErrFrac. Collection and the report's recomputation share
// recommendWorkers and pass their own limits.
type recommendLimits struct {
	MaxIdlePct        float64
	MaxConnectErrFrac float64
}

// protocolRecommendLimits are the limits a published run's closed W must meet.
func protocolRecommendLimits() recommendLimits {
	return recommendLimits{MaxIdlePct: protocolClosedMaxIdlePct, MaxConnectErrFrac: protocolClosedMaxConnectErrFrac}
}

// recommendWorkers picks the smallest W whose throughput is within
// recommendThroughputTol of the best across the list, with idle below
// lim.MaxIdlePct and a connect-error fraction of at most lim.MaxConnectErrFrac.
// A W with fewer than minCalibrationPasses valid runs is skipped and cannot be
// the best. perWorker is in ascending W. It returns nil and the reason when
// none qualifies, and one note per W saying whether it qualifies and why not.
func recommendWorkers(perWorker []calibrateWorker, lim recommendLimits) (*int, string, []string) {
	tolPct := 100 * recommendThroughputTol
	best, bestW := 0.0, 0
	for _, s := range perWorker {
		if s.RunsValid >= minCalibrationPasses && s.SuccessesPerSec != nil && *s.SuccessesPerSec > best {
			best, bestW = *s.SuccessesPerSec, s.Workers
		}
	}
	if bestW == 0 {
		notes := make([]string, len(perWorker))
		for i, s := range perWorker {
			notes[i] = fmt.Sprintf("W=%d: %d valid runs, need %d", s.Workers, s.RunsValid, minCalibrationPasses)
		}
		return nil, fmt.Sprintf("no worker count had at least %d valid runs with successes", minCalibrationPasses), notes
	}
	var chosen *int
	var chosenIdle float64
	var notes, why []string
	for _, s := range perWorker {
		var n string
		switch {
		case s.RunsValid < minCalibrationPasses || s.SuccessesPerSec == nil:
			n = fmt.Sprintf("W=%d: %d valid runs, need %d", s.Workers, s.RunsValid, minCalibrationPasses)
		case *s.SuccessesPerSec < (1-recommendThroughputTol)*best:
			n = fmt.Sprintf("W=%d: %.0f/s is more than %g%% below the best %.0f/s", s.Workers, *s.SuccessesPerSec, tolPct, best)
		case !(*s.IdlePct < lim.MaxIdlePct):
			n = fmt.Sprintf("W=%d: idle %.1f%% is not below the idle limit %v", s.Workers, *s.IdlePct, lim.MaxIdlePct)
		case *s.ConnectErrFrac > lim.MaxConnectErrFrac:
			n = fmt.Sprintf("W=%d: dial errors %.2f%% exceed the limit %g%%", s.Workers, 100**s.ConnectErrFrac, 100*lim.MaxConnectErrFrac)
		default:
			notes = append(notes, fmt.Sprintf("W=%d: qualifies", s.Workers))
			if chosen == nil {
				w := s.Workers
				chosen, chosenIdle = &w, *s.IdlePct
			}
			continue
		}
		notes = append(notes, n)
		why = append(why, n)
	}
	if chosen != nil {
		return chosen, fmt.Sprintf("smallest W within %g%% of the best %.0f/s (W=%d) with idle %.1f%% below %v and dial errors within %g%%", tolPct, best, bestW, chosenIdle, lim.MaxIdlePct, 100*lim.MaxConnectErrFrac), notes
	}
	return nil, fmt.Sprintf("no W qualifies (best %.0f/s at W=%d); %s", best, bestW, strings.Join(why, "; ")), notes
}

func (r *calibrateReport) refresh() {
	r.PerWorker = summarizeWorkers(r.WorkerList, r.Runs)
	// Collection keeps its recorded idle limit and the protocol's dial-error
	// limit: any dial error in the valid runs disqualifies a W.
	r.RecommendedW, r.RecommendedReason, _ = recommendWorkers(r.PerWorker, recommendLimits{MaxIdlePct: r.MaxIdlePct, MaxConnectErrFrac: protocolClosedMaxConnectErrFrac})
}

// runCalibrate runs cfg.Blocks passes over cfg.Workers, checkpointing after
// each run. A fatal error, cancellation included, writes a failed partial with
// the interrupted run under incomplete_run.
func runCalibrate(ctx context.Context, env *overheadEnv, cfg overheadConfig) (calibrateReport, error) {
	if cfg.Out != "" {
		if err := refuseExistingOutput(cfg.Out); err != nil {
			return calibrateReport{}, err
		}
	}
	led, err := beginLedgerRun(cfg.LedgerPath, cfg.ledgerStart())
	if err != nil {
		return calibrateReport{}, err
	}
	report := calibrateReport{
		reportHeader:    reportHeader{Provenance: cfg.Provenance, LedgerRef: led.ref()},
		SchemaVersion:   overheadSchemaVersion,
		Seed:            cfg.Seed,
		SeedSource:      cfg.SeedSource,
		SeedMethod:      seedMethod,
		Mode:            "overhead",
		OverheadMode:    overheadCalibrate,
		Load:            "closed:" + joinInts(cfg.Workers),
		WorkerList:      cfg.Workers,
		NumIPs:          max(cfg.Load.NumIPs, 1),
		ClkTck:          cfg.ClkTck,
		GeneratedAt:     time.Now().Format(time.RFC3339),
		StealLimitPct:   cfg.StealLimitPct,
		MaxIdlePct:      cfg.MaxIdlePct,
		Gates:           cfg.calibrateGates(),
		ProtocolGates:   protocolGateConstants(),
		BlocksRequested: cfg.Blocks,
		Runs:            []calibrateRun{},
	}
	report.NotableProcesses.Start = scanNotable(env.readDir, env.readFile)
	fail := func(block, w int, inFlight *armResult, cause error) (calibrateReport, error) {
		report.recordFail(ctx, cause)
		report.FailAbsent = failPathAbsentCheck(env)
		finishProvenance(&report.Provenance, env.provenanceSource())
		report.NotableProcesses.End = scanNotable(env.readDir, env.readFile)
		report.FailedAt = &failedAt{Mode: report.Mode, RepeatIndex: block}
		report.Error = cause.Error()
		if inFlight != nil {
			report.IncompleteRun = &calibrateRun{Block: block, Workers: w, Arm: *inFlight}
		}
		report.refresh()
		return report, led.fail(cfg.Out, report, cause, calibrateCounts(report, cfg))
	}
	for block := 0; block < cfg.Blocks; block++ {
		for _, w := range cfg.Workers {
			if ctx.Err() != nil {
				return fail(block, w, nil, ctx.Err())
			}
			runCfg := cfg
			runCfg.Load = loadSpec{Kind: loadClosed, Workers: w, NumIPs: cfg.Load.NumIPs}
			fmt.Fprintf(os.Stderr, "pathpulse-bench: calibrate pass %d/%d W=%d\n", block+1, cfg.Blocks, w)
			arm, err := runArm(ctx, env, runCfg, block, 0, "off")
			if err != nil {
				return fail(block, w, &arm, fmt.Errorf("pass %d W=%d: %w", block, w, err))
			}
			run := calibrateRun{Block: block, Workers: w, Arm: arm}
			g := cfg.calibrateGates()
			reasons := append(armReasons([]armResult{arm}), blockGates([]armResult{arm}, runCfg.Load, g)...)
			run.Status, run.Reason = classifyReasons(reasons, []armResult{arm}, g.StealLimitPct)
			report.Runs = append(report.Runs, run)
			report.refresh()
			if cfg.Out != "" {
				if err := writePartial(cfg.Out, report); err != nil {
					return report, led.abort(fmt.Errorf("checkpoint after pass %d W=%d: %w", block, w, err), calibrateCounts(report, cfg))
				}
			}
		}
	}
	report.Complete = true
	report.refresh()
	finishProvenance(&report.Provenance, env.provenanceSource())
	report.NotableProcesses.End = scanNotable(env.readDir, env.readFile)
	if err := led.complete(cfg.Out, report, calibrateCounts(report, cfg)); err != nil {
		return report, err
	}
	return report, nil
}

func joinInts(v []int) string {
	parts := make([]string, len(v))
	for i, n := range v {
		parts[i] = fmt.Sprint(n)
	}
	return strings.Join(parts, ",")
}

// calibrateCounts is the calibrate run's end-line tally. Its start line's
// blocks is the number of passes, so blocks_completed counts completed passes
// too; runs_completed is the arm runs, every pass having one per worker count.
func calibrateCounts(r calibrateReport, cfg overheadConfig) ledgerCounts {
	passes := 0
	if len(cfg.Workers) > 0 {
		passes = len(r.Runs) / len(cfg.Workers)
	}
	return ledgerCounts{Blocks: intPtr(passes), Passes: intPtr(passes), Runs: intPtr(len(r.Runs))}
}
