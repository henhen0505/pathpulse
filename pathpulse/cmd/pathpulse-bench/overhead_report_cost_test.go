package main

import (
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
)

// The cost calibration is a ledger claim role of its own: pinned in shape,
// checked against the on arms' daemon, ordered after the fixed on-off and A/A
// runs, and read back by the summary.

func TestCostCalibrationShapeIsPinnedInTheReport(t *testing.T) {
	fo, _ := ohrFixedPair(t, nil, nil)
	for _, c := range []struct {
		name string
		edit func(*rateSweepReport)
		want string
	}{
		{"another rate", func(r *rateSweepReport) { r.Points[0].TargetRatePerSec = 500 }, "want only the fixed on-off rate 1000"},
		{"a second rate", func(r *rateSweepReport) {
			p := r.Points[0]
			p.TargetRatePerSec = 1500
			r.Points = append(r.Points, p)
		}, "want only the fixed on-off rate 1000"},
		{"two repeats", func(r *rateSweepReport) { r.Points[0].Runs = r.Points[0].Runs[:2] }, "has 2 repeats, want 3"},
		{"short warmup", func(r *rateSweepReport) { r.Points[0].Runs[1].Warmup = 2 }, "repeat 1 ran warmup 2s"},
		{"long steady", func(r *rateSweepReport) { r.Points[0].Runs[0].Steady = 60 }, "steady 60s"},
		{"other cooldown", func(r *rateSweepReport) { r.Points[0].Runs[2].Cooldown = 0 }, "cooldown 0s"},
		{"loss tolerance", func(r *rateSweepReport) { r.LossTolerance = ptr(int64(3)) }, "has a loss tolerance"},
		{"not marked as the calibration", func(r *rateSweepReport) { r.Provenance.BenchConfig.(map[string]any)["cost_calibration"] = false }, "bench_config.cost_calibration is false"},
		{"external target", func(r *rateSweepReport) { r.Provenance.BenchConfig.(map[string]any)["self_target"] = false }, "bench_config.self_target is false"},
		{"self target not recorded", func(r *rateSweepReport) { delete(r.Provenance.BenchConfig.(map[string]any), "self_target") }, "bench_config.self_target is <nil>"},
		{"another observer", func(r *rateSweepReport) { r.Provenance.BenchConfig.(map[string]any)["top_poll_interval_ms"] = 50 }, "default observer's 100"},
		{"no bench_config", func(r *rateSweepReport) { r.Provenance.BenchConfig = nil }, "bench_config.cost_calibration"},
	} {
		in := ohrCostWith(t, c.edit)
		if rs := bpfCostRefusals(*in, fo); !hasReason(rs, c.want) {
			t.Errorf("%s: refusals %v lack %q", c.name, rs, c.want)
		}
	}

	// A calibration is held to the on-off report's own rate.
	on200, _ := ohrFixedPair(t, func(r *overheadReport) { r.Load = "fixed:200" }, nil)
	if rs := bpfCostRefusals(*ohrCostDefault(t), on200); !hasReason(rs, "want only the fixed on-off rate 200") {
		t.Errorf("rate of another load: %v", rs)
	}
	bad, _ := ohrFixedPair(t, func(r *overheadReport) { r.Load = "closed:4" }, nil)
	if rs := bpfCostRefusals(*ohrCostDefault(t), bad); !hasReason(rs, "has no rate to compare") {
		t.Errorf("a load with no rate: %v", rs)
	}
}

func TestCostCalibrationDaemonMustMatchTheOnArms(t *testing.T) {
	fo, _ := ohrFixedPair(t, nil, nil)
	for _, c := range []struct {
		name string
		edit func(*daemonConfig)
		want string // "" accepts
	}{
		{"same flags in another order and path", func(c *daemonConfig) {
			c.Flags = []string{"/opt/pathpulse", "run", "--socket", "/run/pp.sock", "--http", "127.0.0.1:9999"}
		}, ""},
		{"window", func(c *daemonConfig) { c.Flags = append(c.Flags, "--window", "5s") }, `window "5s"`},
		{"window with equals", func(c *daemonConfig) { c.Flags = append(c.Flags, "-window=5s") }, `window "5s"`},
		{"ring poll interval flag", func(c *daemonConfig) { c.Flags = append(c.Flags, "--ring-poll-interval=10ms") }, `ring-poll-interval "10ms"`},
		{"ring poll gauge", func(c *daemonConfig) { c.RingPollIntervalMS = ptr(uint64(10)) }, "ring_poll_interval_ms 10"},
		{"ring poll gauge not recorded", func(c *daemonConfig) { c.RingPollIntervalMS = nil }, "ring_poll_interval_ms not recorded"},
		{"collector", func(c *daemonConfig) {
			c.Flags = append(c.Flags, "--collector-url", "http://x")
			c.CollectorEnabled = true
		}, `collector-url "http://x" (enabled true)`},
		{"flag name that only starts like one", func(c *daemonConfig) { c.Flags = append(c.Flags, "--windows", "5s") }, ""},
	} {
		in := ohrCostWith(t, func(r *rateSweepReport) { c.edit(&r.Provenance.DaemonConfig) })
		rs := bpfCostRefusals(*in, fo)
		if c.want == "" {
			if len(rs) != 0 {
				t.Errorf("%s: refused %v", c.name, rs)
			}
			continue
		}
		if !hasReason(rs, c.want) || !hasReason(rs, "the calibration's daemon ran with") {
			t.Errorf("%s: refusals %v lack %q", c.name, rs, c.want)
		}
		if len(rs) != 1 {
			t.Errorf("%s: %d refusals, want one for ten identical on arms: %v", c.name, len(rs), rs)
		}
	}

	// An on-off report with no on arm record has nothing to compare with.
	noOn, _ := ohrFixedPair(t, func(r *overheadReport) {
		for i := range r.Blocks {
			for j := range r.Blocks[i].Arms {
				r.Blocks[i].Arms[j].Agent = nil
			}
		}
	}, nil)
	if rs := bpfCostRefusals(*ohrCostDefault(t), noOn); !hasReason(rs, "no on arm daemon configuration") {
		t.Errorf("no on arm: %v", rs)
	}
}

func TestFlagArg(t *testing.T) {
	args := []string{"/bin/pathpulse", "run", "--http", "127.0.0.1:1", "--window=5s", "-ring-poll-interval", "10ms", "--collector-url"}
	for name, want := range map[string]string{"window": "5s", "ring-poll-interval": "10ms", "http": "127.0.0.1:1", "collector-url": "", "socket": "", "run": ""} {
		if got := flagArg(args, name); got != want {
			t.Errorf("flagArg(%q) = %q, want %q", name, got, want)
		}
	}
}

// The calibration's c_e covers the CPU sampler's span and the events of that
// span, not the whole event bracket.
func TestCostPerEventUsesTheCPUBracket(t *testing.T) {
	in := ohrCostWith(t, func(r *rateSweepReport) {
		for i := range r.Points[0].Runs {
			r.Points[0].Runs[i].InnerBracketSeconds = 30.03
		}
	})
	costs, why := bpfCostsFor(*in, 1000)
	if why != "" {
		t.Fatal(why)
	}
	wantEvents := 3 * 60000 * 30 / 30.03
	if !near2(costs.EventsInCPUBracket, wantEvents, 1e-6) || costs.Events != 180000 {
		t.Errorf("events %d, in the CPU bracket %v, want %v", costs.Events, costs.EventsInCPUBracket, wantEvents)
	}
	// The CPU is 1% of one CPU over the 30 s span; fewer events share it, so c_e is
	// higher than the unscaled 5000 ns.
	if want := 3 * 0.01 * 30 * 1e9 / wantEvents; !near2(costs.EventNS, want, 1e-6) || costs.EventNS <= ohrCostEventNS {
		t.Errorf("c_e %v, want %v", costs.EventNS, want)
	}
}

// A ratio that is not a finite number is null with a reason, so the
// verdict still encodes.
func TestBoundOverHalfWidth(t *testing.T) {
	for _, c := range []struct {
		name     string
		w        skippedWorkResult
		hasStats bool
		half     float64
		want     float64 // NaN: null
		note     string
	}{
		{"finite", skippedWorkResult{Status: skippedWorkStatusComputed, BoundPct: 0.3}, true, 0.15, 2, ""},
		{"zero bound", skippedWorkResult{Status: skippedWorkStatusComputed}, true, 0.15, 0, ""},
		{"zero half-width", skippedWorkResult{Status: skippedWorkStatusComputed, BoundPct: 0.3}, true, 0, math.NaN(), "half-width is 0"},
		{"zero over zero", skippedWorkResult{Status: skippedWorkStatusComputed}, true, 0, math.NaN(), "half-width is 0"},
		{"negative half-width", skippedWorkResult{Status: skippedWorkStatusComputed, BoundPct: 0.3}, true, -1, math.NaN(), "half-width is -1"},
		{"infinite half-width", skippedWorkResult{Status: skippedWorkStatusComputed, BoundPct: 0.3}, true, math.Inf(1), math.NaN(), "half-width is +Inf"},
		{"NaN half-width", skippedWorkResult{Status: skippedWorkStatusComputed, BoundPct: 0.3}, true, math.NaN(), math.NaN(), "half-width is NaN"},
		{"tiny half-width overflows", skippedWorkResult{Status: skippedWorkStatusComputed, BoundPct: 1e300}, true, 1e-300, math.NaN(), "is not finite"},
		{"no interval", skippedWorkResult{Status: skippedWorkStatusComputed, BoundPct: 0.3}, false, 0.15, math.NaN(), "no confidence interval"},
		{"bound not computed", skippedWorkResult{Status: skippedWorkStatusBadCalibration}, true, 0.15, math.NaN(), "was not computed (calibration_invalid)"},
	} {
		w := c.w
		w.setBoundOverHalfWidth(c.hasStats, c.half)
		if math.IsNaN(c.want) != (w.BoundOverHalfWidth == nil) || (w.BoundOverHalfWidth != nil && !near2(*w.BoundOverHalfWidth, c.want, 1e-12)) {
			t.Errorf("%s: ratio %v, want %v", c.name, w.BoundOverHalfWidth, c.want)
		}
		if !strings.Contains(w.BoundOverHalfWidthNote, c.note) || (c.note != "" && w.BoundOverHalfWidth != nil) || (c.note == "" && w.BoundOverHalfWidthNote != "") {
			t.Errorf("%s: note %q, want %q", c.name, w.BoundOverHalfWidthNote, c.note)
		}
		raw, err := json.Marshal(w)
		if err != nil {
			t.Errorf("%s: the result does not encode: %v", c.name, err)
			continue
		}
		var back struct {
			Ratio *float64 `json:"bound_over_ci_half_width"`
		}
		if err := json.Unmarshal(raw, &back); err != nil || !strings.Contains(string(raw), `"bound_over_ci_half_width"`) || (back.Ratio == nil) != math.IsNaN(c.want) {
			t.Errorf("%s: encoded %s (%v)", c.name, raw, err)
		}
	}
}

// The ratio is in the verdict, and the verdict prints it.
func TestVerdictCarriesTheBoundOverTheHalfWidth(t *testing.T) {
	v, err := ohrVerdict(t, func(r *overheadReport) { ohrApplySkippedWork(r, skippedWorkCounts{stateChange: 200000}) }, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	w := v.CPUDelta.SkippedWork
	half := v.CPUDelta.OnOff.Headline.Stats.HalfWidth
	if w.BoundOverHalfWidth == nil || !(half > 0) || !near2(*w.BoundOverHalfWidth, w.BoundPct/half, 1e-12) {
		t.Fatalf("ratio %v for bound %v over half-width %v (%q)", w.BoundOverHalfWidth, w.BoundPct, half, w.BoundOverHalfWidthNote)
	}
	if !strings.Contains(v.summary(), "times the CI half-width") {
		t.Errorf("the summary lacks the ratio:\n%s", v.summary())
	}

	// With no calibration there is no ratio, and the verdict says why.
	s := newOhrScenario(t, false)
	s.cost = nil
	s.recordAll()
	nv, err := s.verdict()
	if err != nil {
		t.Fatal(err)
	}
	if nv.CPUDelta.SkippedWork.BoundOverHalfWidth != nil || !strings.Contains(nv.CPUDelta.SkippedWork.BoundOverHalfWidthNote, "calibration_missing") ||
		!strings.Contains(nv.summary(), "not available") {
		t.Errorf("no calibration: %+v", nv.CPUDelta.SkippedWork)
	}
	if _, err := json.Marshal(nv); err != nil {
		t.Errorf("the verdict does not encode: %v", err)
	}
}

// --- the ledger role ----------------------------------------------------------

// endedSweep writes a cost-calibration-shaped rate-sweep run with no report.
func (b *ohrBook) endedSweep(s ledgerStart, status string, runs int) *ledgerRun {
	b.t.Helper()
	run := b.begin(s)
	if err := run.finish(status, "", ledgerCounts{Points: intPtr(0), Runs: intPtr(runs)}, errors.New("stopped")); err != nil {
		b.t.Fatal(err)
	}
	return run
}

func TestCostCalibrationRoleKeys(t *testing.T) {
	cost := &ledgerStart{Subcommand: "rate-sweep", Mode: "rate-sweep", CostCalibration: true}
	loss := &ledgerStart{Subcommand: "rate-sweep", Mode: "rate-sweep", LossTolerance: ptr(int64(3))}
	plain := &ledgerStart{Subcommand: "rate-sweep", Mode: "rate-sweep"}
	for _, c := range []struct {
		name string
		s    *ledgerStart
		want string
	}{{"cost", cost, roleBPFCost}, {"loss", loss, roleLossRun}, {"plain sweep", plain, ""}} {
		if got := ledgerRoleKey(c.s); c.want != "" && got != c.want {
			t.Errorf("%s: ledgerRoleKey %q, want %q", c.name, got, c.want)
		}
		if got := reportedRole(c.s); got != c.want {
			t.Errorf("%s: reportedRole %q, want %q", c.name, got, c.want)
		}
		if got := claimRoleOf(c.s, false); got != c.want {
			t.Errorf("%s: claimRoleOf %q, want %q", c.name, got, c.want)
		}
	}
	if got := ledgerRoleKey(plain); got != "rate-sweep|rate-sweep|" {
		t.Errorf("a plain sweep's key %q", got)
	}
	if !slices.Contains(claimRolesRequired(false), roleBPFCost) || !slices.Contains(claimRolesRequired(true), roleBPFCost) || !slices.Contains(claimInputRoles, roleBPFCost) {
		t.Error("the cost calibration is not a required claim role and a claim input role")
	}
}

func TestCostCalibrationIsALedgerRole(t *testing.T) {
	t.Run("in order it is publishable and hashed", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.recordAll()
		v, err := s.verdict()
		if err != nil {
			t.Fatal(err)
		}
		if !v.Publishable {
			t.Errorf("unpublishable: %v", v.Unpublishable)
		}
	})
	t.Run("a rerun with progress spends the role", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.recordAll()
		later := s.book.endedSweep(ohrCostCfg(s.cost).ledgerStart(), endPartial, 1)
		rs := s.reasons()
		ohrWantReason(t, rs, codeRoleSpent)
		if !hasReason(rs, later.runID) || !hasReason(rs, roleBPFCost) {
			t.Errorf("the reason does not name run %s and the role: %v", later.runID, rs)
		}
	})
	t.Run("a rerun that recorded nothing does not", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.recordAll()
		s.book.endedSweep(ohrCostCfg(s.cost).ledgerStart(), endError, 0)
		ohrNoReasonWith(t, s.reasons(), codeRoleSpent)
	})
	t.Run("a killed run is a hidden run", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.recordAll()
		s.book.crashed(ohrCostCfg(s.cost).ledgerStart())
		ohrWantReason(t, s.reasons(), codeRunWithoutEnd)
	})
	t.Run("a run that is not given is reported as missing", func(t *testing.T) {
		s := newOhrScenario(t, false)
		given := s.cost
		s.cost = nil
		s.recordAll()
		s.book.recordCost(given)
		rs := s.reasons()
		ohrWantReason(t, rs, codeRoleNotReported)
		if !hasReason(rs, "bpf-cost-calibration") {
			t.Errorf("the reason does not name the role: %v", rs)
		}
	})
	t.Run("a report that is not in the ledger is refused", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.recordAll()
		s.cost = ohrCostDefault(t)
		ohrRefuses(t, s, "input not found in the ledger")
	})
	t.Run("a run of the loss role is not the calibration's", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.recordAll()
		s.book.endedSweep(ohrLossCfg(s.loss).ledgerStart(), endComplete, 6)
		rs := s.reasons()
		ohrWantReason(t, rs, codeRoleSpent)
		ohrNoReasonWith(t, rs, "(bpf-cost-calibration)")
	})
}

func TestCostCalibrationOrder(t *testing.T) {
	t.Run("before the on-off run", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.book.recordCost(s.cost)
		s.book.record(&s.fo)
		s.book.record(&s.fa)
		s.book.recordLoss(s.loss)
		rs := s.reasons()
		ohrWantReason(t, rs, codeBPFCostOrder)
		if !hasReason(rs, "no complete fixed-onoff run before it") || !hasReason(rs, "no complete fixed-aa run before it") || !hasReason(rs, "ended at line") {
			t.Errorf("reasons %v", rs)
		}
	})
	t.Run("between the on-off and the A/A run", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.book.record(&s.fo)
		s.book.recordCost(s.cost)
		s.book.record(&s.fa)
		s.book.recordLoss(s.loss)
		rs := s.reasons()
		ohrWantReason(t, rs, codeBPFCostOrder)
		if hasReason(rs, "no complete fixed-onoff run") || !hasReason(rs, "no complete fixed-aa run before it") {
			t.Errorf("reasons %v", rs)
		}
	})
	t.Run("a rerun of the on-off after it", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.recordAll()
		s.book.endedSweep(ohrCostCfg(s.cost).ledgerStart(), endError, 0)
		s.book.ended(ohrStartFor(s.fo.Rep), endPartial, 2)
		ohrWantReason(t, s.reasons(), codeBPFCostOrder)
	})
	t.Run("a calibration that recorded nothing is not held to it", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.book.endedSweep(ohrCostCfg(s.cost).ledgerStart(), endError, 0)
		s.recordAll()
		ohrNoReasonWith(t, s.reasons(), codeBPFCostOrder)
	})
	t.Run("after the loss run is fine", func(t *testing.T) {
		s := newOhrScenario(t, false)
		s.recordAll()
		ohrNoReasonWith(t, s.reasons(), codeBPFCostOrder)
	})
}

func TestCostCalibrationBuildAndDaemonAreChecked(t *testing.T) {
	// The calibration's builds are held to the same standard as the loss run's.
	s := newOhrScenario(t, false)
	s.cost = ohrCostWith(t, func(r *rateSweepReport) { r.Provenance.BenchBinary.VCS.Modified = "true" })
	s.recordAll()
	ohrRefuses(t, s, "bench binary")
	s = newOhrScenario(t, false)
	s.cost = ohrCostWith(t, func(r *rateSweepReport) { r.Provenance.DaemonBinary.Race = raceTrue })
	s.recordAll()
	ohrRefuses(t, s, "daemon binary")
	s = newOhrScenario(t, false)
	s.cost = ohrCostWith(t, func(r *rateSweepReport) { r.Provenance.DaemonConfig.Flags = nil })
	s.recordAll()
	ohrRefuses(t, s, "cost calibration daemon: daemon_config.flags is empty")

	// A calibration for another rate is refused, not priced.
	s = newOhrScenario(t, false)
	s.cost = ohrCostWith(t, func(r *rateSweepReport) { r.Points[0].TargetRatePerSec = 500 })
	s.recordAll()
	ohrRefuses(t, s, "want only the fixed on-off rate 1000")

	// A calibration with a subscriber cannot price: unpublishable, with the bound
	// not computed.
	s = newOhrScenario(t, false)
	s.cost = ohrCostWith(t, func(r *rateSweepReport) { r.Points[0].Runs[0].MetricsInnerPost["live_subscribers"] = 1 })
	s.recordAll()
	v, err := s.verdict()
	if err != nil {
		t.Fatal(err)
	}
	if v.Publishable || v.CPUDelta.SkippedWork.Status != skippedWorkStatusBadCalibration || !strings.Contains(v.CPUDelta.SkippedWork.Reason, "1 live subscriber") {
		t.Errorf("publishable %v, skipped work %+v", v.Publishable, v.CPUDelta.SkippedWork)
	}
}
