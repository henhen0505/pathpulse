package main

// overhead-report calibration input. A published closed-load result runs at a
// worker count W fixed beforehand by a calibrate run on the same host. The
// report reads that calibrate report (--calibration), recomputes the
// recommendation from its recorded runs under the protocol constants, and
// requires the closed on-off report's W to be that recommendation.
//
// The calibrate report's own gates are deliberately relaxed (idle and connect
// errors are what it measures), so they are compared to nothing. Its
// protocol_gates must equal this binary's, as for every other input.
//
// Refusals: a partial, a report that is not a calibrate report, a different
// boot, machine or bench revision, drifted protocol constants, a calibration
// that ended after a closed run started, and a num_ips that differs from the
// closed reports' (the calibration then measured another port space). Everything else is an
// unpublishable reason on the throughput result, worded "<code>: <detail>".

import (
	"encoding/json"
	"fmt"
	"time"
)

// roleCalibration is the calibration input's role in inputs[].
const roleCalibration = "calibration"

// Unpublishable reason codes owned by this file. They apply to the throughput
// result.
const (
	// codeCalibrationMissing is closed reports given without --calibration.
	codeCalibrationMissing = "calibration_missing"
	// codeCalibrationNoW is a calibration under which no W qualifies.
	codeCalibrationNoW = "calibration_no_w"
	// codeClosedWNotCalibrated is a closed on-off W that is not the recomputed one.
	codeClosedWNotCalibrated = "closed_w_not_calibrated"
)

// calibrationInput is a loaded complete calibrate report.
type calibrationInput struct {
	Path  string
	Raw   []byte
	Rep   calibrateReport
	Extra calibrationExtras
}

// calibrationExtras carries each run's gate inputs as pointers, so an absent
// key shows (it would read as 0 in armResult, which passes the idle gate).
type calibrationExtras struct {
	Runs []struct {
		Arm armGateFields `json:"arm"`
	} `json:"runs"`
}

// loadCalibrationInput reads a complete calibrate report. A partial, a report
// of another mode and a schema below the current one are refused.
func loadCalibrationInput(path string) (calibrationInput, error) {
	r, err := loadReport(path)
	if err != nil {
		return calibrationInput{}, err
	}
	if r.Mode != "overhead" {
		return calibrationInput{}, fmt.Errorf("%s: mode %q is not an overhead report", path, r.Mode)
	}
	if err := probeSchemaVersion(path, r.Raw, overheadSchemaVersion); err != nil {
		return calibrationInput{}, err
	}
	c := calibrationInput{Path: path, Raw: r.Raw}
	if err := json.Unmarshal(r.Raw, &c.Rep); err != nil {
		return calibrationInput{}, fmt.Errorf("decode calibration report %s: %w", path, err)
	}
	if err := json.Unmarshal(r.Raw, &c.Extra); err != nil {
		return calibrationInput{}, fmt.Errorf("decode calibration report %s: %w", path, err)
	}
	return c, nil
}

// asOverheadInput presents the calibration's identity fields (provenance,
// mode, load) to the checks written for overhead inputs. It has no blocks.
func (c calibrationInput) asOverheadInput() overheadInput {
	return overheadInput{
		Path: c.Path,
		Raw:  c.Raw,
		Rep: overheadReport{
			reportHeader:  c.Rep.reportHeader,
			SchemaVersion: c.Rep.SchemaVersion,
			Mode:          c.Rep.Mode,
			OverheadMode:  c.Rep.OverheadMode,
			Load:          c.Rep.Load,
		},
	}
}

// calibrationRefusals lists why the calibration cannot be used with these
// closed reports. Boot, machine and revision agreement is checked with the
// other inputs by identityRefusals and revisionRefusals.
func calibrationRefusals(c calibrationInput, closed []overheadInput) []string {
	var out []string
	if !c.Rep.Complete {
		out = append(out, c.Path+": calibration report is not complete")
	}
	if c.Rep.OverheadMode != overheadCalibrate {
		out = append(out, fmt.Sprintf("%s: overhead_mode is %q, want %q", c.Path, c.Rep.OverheadMode, overheadCalibrate))
	}
	if proto := protocolGateConstants(); c.Rep.ProtocolGates != proto {
		out = append(out, fmt.Sprintf("%s: recorded protocol_gates %+v differ from this binary's %+v: collector and report constants have drifted", c.Path, c.Rep.ProtocolGates, proto))
	}
	for _, in := range closed {
		if in.Rep.NumIPs != c.Rep.NumIPs {
			out = append(out, fmt.Sprintf("%s: num_ips is %d, the calibration's is %d: the calibration measured a different port space, so its W does not carry over", in.Path, in.Rep.NumIPs, c.Rep.NumIPs))
		}
	}
	ended, err := time.Parse(time.RFC3339, c.Rep.Provenance.EndedAt)
	if err != nil {
		return append(out, fmt.Sprintf("%s: provenance.ended_at %q is not an RFC 3339 time, so the calibration cannot be ordered before the closed runs", c.Path, c.Rep.Provenance.EndedAt))
	}
	for _, in := range closed {
		started, err := time.Parse(time.RFC3339, in.Rep.Provenance.StartedAt)
		switch {
		case err != nil:
			out = append(out, fmt.Sprintf("%s: provenance.started_at %q is not an RFC 3339 time, so the calibration cannot be ordered before it", in.Path, in.Rep.Provenance.StartedAt))
		case ended.After(started):
			out = append(out, fmt.Sprintf("%s: the calibration ended at %s, after this closed report started at %s: the closed W cannot have been chosen before the closed run", c.Path, c.Rep.Provenance.EndedAt, in.Rep.Provenance.StartedAt))
		}
	}
	return out
}

// calibrationRuns re-judges every recorded run under the protocol: the arm's
// recorded reasons with their cause recomputed, the closed gates with idle and
// the dial-error fraction relaxed (the recommendation applies the protocol
// limits to the means), the whole-arm pre-connect check, a missing gate input,
// and the protocol steal limit. The recorded status is not used.
func calibrationRuns(c calibrationInput) []calibrateRun {
	proto := protocolGateConstants()
	relaxed := relaxCalibrateGates(proto)
	out := make([]calibrateRun, len(c.Rep.Runs))
	for i, r := range c.Rep.Runs {
		arm := r.Arm
		arms := []armResult{arm}
		var reasons []invalidReason
		for _, rr := range arm.InvalidReasons {
			rr.Cause = reasonCause(rr.Code, rr.AgentPresent)
			reasons = append(reasons, rr)
		}
		reasons = append(reasons, blockGates(arms, loadSpec{Kind: loadClosed, Workers: r.Workers, NumIPs: c.Rep.NumIPs}, relaxed)...)
		if arm.System != nil && arm.WindowSeconds > 0 {
			var fields armGateFields
			if i < len(c.Extra.Runs) {
				fields = c.Extra.Runs[i].Arm
			}
			for _, name := range missingGateFields(fields) {
				reasons = append(reasons, newInvalidReason(codeGateInputsMissing, &arm, "arm %s record lacks %s, so the gates cannot be applied", arm.Label, name))
			}
		}
		r.Status, r.Reason = classifyReasons(reasons, arms, proto.StealLimitPct)
		out[i] = r
	}
	return out
}

// calibrationLimits records the constants the recomputation used.
type calibrationLimits struct {
	IdleBelowPct        float64 `json:"idle_below_pct"`
	MaxConnectErrFrac   float64 `json:"max_connect_error_frac"`
	ThroughputTolerance float64 `json:"throughput_tolerance"`
	MinValidRuns        int     `json:"min_valid_runs_per_w"`
}

// calibrationVerdict is the verdict's calibration section.
type calibrationVerdict struct {
	Input      inputRecord       `json:"input"`
	Load       string            `json:"load"`
	WorkerList []int             `json:"worker_list"`
	Limits     calibrationLimits `json:"limits"`
	// PerWorker is the recomputed per-W summary; PerWorkerReasons says for each
	// W whether it qualifies and why not.
	PerWorker        []calibrateWorker `json:"per_worker"`
	PerWorkerReasons []string          `json:"per_worker_reasons"`
	RecomputedW      *int              `json:"recomputed_w"`
	Reason           string            `json:"reason"`
	// RecordedW is the calibrate report's own recommendation, for comparison; the
	// closed W is checked against the recomputed one only.
	RecordedW *int `json:"recorded_recommended_w"`
	ClosedW   int  `json:"closed_w_used"`
}

// buildCalibrationVerdict recomputes the recommendation from c's runs.
func buildCalibrationVerdict(c calibrationInput, closedW int) calibrationVerdict {
	lim := protocolRecommendLimits()
	perW := summarizeWorkers(c.Rep.WorkerList, calibrationRuns(c))
	w, reason, notes := recommendWorkers(perW, lim)
	return calibrationVerdict{
		Input:      recordInput(roleCalibration, c.asOverheadInput()),
		Load:       c.Rep.Load,
		WorkerList: c.Rep.WorkerList,
		Limits: calibrationLimits{
			IdleBelowPct: lim.MaxIdlePct, MaxConnectErrFrac: lim.MaxConnectErrFrac,
			ThroughputTolerance: recommendThroughputTol, MinValidRuns: minCalibrationPasses,
		},
		PerWorker: perW, PerWorkerReasons: notes,
		RecomputedW: w, Reason: reason, RecordedW: c.Rep.RecommendedW, ClosedW: closedW,
	}
}

// calibrationReasons lists why the throughput result is not publishable on
// account of the calibration. cal is nil when none was given. closedW is the
// closed on-off report's W, 0 when it did not record one.
func calibrationReasons(cal *calibrationVerdict, closedW int) []string {
	switch {
	case cal == nil:
		return []string{codeCalibrationMissing + ": closed-load reports need --calibration cal.json, a calibrate report that fixes the closed W"}
	case cal.RecomputedW == nil:
		return []string{fmt.Sprintf("%s: no W qualifies under the protocol limits: %s", codeCalibrationNoW, cal.Reason)}
	case closedW != *cal.RecomputedW:
		return []string{fmt.Sprintf("%s: the closed on-off report ran at W=%d, the calibration recommends W=%d", codeClosedWNotCalibrated, closedW, *cal.RecomputedW)}
	}
	return nil
}
