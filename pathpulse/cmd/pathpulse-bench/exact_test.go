package main

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestReconcileExactAndPlanDeviations(t *testing.T) {
	plan := func(in *reconcileInput) {
		in.RefusedAddr, in.RefusedFraction = rcRef, 0.1
	}
	tests := []struct {
		name           string
		mutate         func(in *reconcileInput)
		wantPass       bool
		wantExact      bool
		wantDeviations []string
		wantEvents     int64
	}{
		{name: "clean with plan checked", mutate: plan, wantPass: true, wantExact: true},
		{name: "clean with no plan to check", mutate: func(*reconcileInput) {}, wantPass: true, wantExact: true},
		{
			name: "explained by connect-path ring failures passes but is not exact",
			mutate: func(in *reconcileInput) {
				plan(in)
				in.Observed[rcSucc] = destObserved{Attempts: 88, Established: 90}
				in.Deltas.ConnectPathRingFailures = 2
			},
			wantPass: true, wantEvents: 2,
		},
		{
			name: "outcome drops with zero residuals are not exact",
			mutate: func(in *reconcileInput) {
				plan(in)
				in.Deltas.OutcomeDropped = 4
			},
			wantPass: true, wantEvents: 4,
		},
		{
			name: "queue overflow with zero residuals is not exact and not a pass",
			mutate: func(in *reconcileInput) {
				plan(in)
				in.Deltas.QueueOverflow = 1
			},
			wantEvents: 1,
		},
		{
			name: "edge overflow with zero residuals is not exact and not a pass",
			mutate: func(in *reconcileInput) {
				plan(in)
				in.Deltas.EdgeCardinalityOverflow = 1
			},
			wantEvents: 1,
		},
		{
			name: "closed port accepted connections",
			mutate: func(in *reconcileInput) {
				plan(in)
				in.Dials[rcRef] = destDial{Dialed: 10, Succeeded: 3, Errored: 7}
				in.Observed[rcRef] = destObserved{Attempts: 10, Established: 3, Failed: 7}
			},
			wantPass: true, wantDeviations: []string{"closed_port_accepted_connections"},
		},
		{
			name: "no refusals although refused_fraction is positive",
			mutate: func(in *reconcileInput) {
				plan(in)
				in.Dials[rcSucc] = destDial{Dialed: 100, Succeeded: 100}
				in.Dials[rcRef] = destDial{}
				in.Observed[rcSucc] = destObserved{Attempts: 100, Established: 100}
				in.Observed[rcRef] = destObserved{}
			},
			wantPass: true, wantDeviations: []string{"no_refusals_despite_refused_fraction"},
		},
		{
			name: "no refusals is no deviation when none were asked for",
			mutate: func(in *reconcileInput) {
				in.RefusedAddr, in.RefusedFraction = rcRef, 0
				in.Dials[rcSucc] = destDial{Dialed: 100, Succeeded: 100}
				in.Dials[rcRef] = destDial{}
				in.Observed[rcSucc] = destObserved{Attempts: 100, Established: 100}
				in.Observed[rcRef] = destObserved{}
			},
			wantPass: true, wantExact: true,
		},
		{
			name: "residual with no counter to explain it",
			mutate: func(in *reconcileInput) {
				plan(in)
				in.Observed[rcSucc] = destObserved{Attempts: 89, Established: 90}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := cleanReconcileInput()
			tc.mutate(&in)
			res := reconcile(in)
			if res.Pass != tc.wantPass || res.Exact != tc.wantExact {
				t.Errorf("pass %v exact %v, want %v %v (blockers %v)", res.Pass, res.Exact, tc.wantPass, tc.wantExact, res.Blockers)
			}
			want := tc.wantDeviations
			if want == nil {
				want = []string{}
			}
			if !slices.Equal(res.PlanDeviations, want) {
				t.Errorf("plan deviations = %v, want %v", res.PlanDeviations, want)
			}
			if res.HostWideExplanationEvents != tc.wantEvents {
				t.Errorf("host-wide explanation events = %d, want %d", res.HostWideExplanationEvents, tc.wantEvents)
			}
		})
	}
}

func TestSummarizeReconcile(t *testing.T) {
	trial := func(pass, exact bool, events int64, deviations ...string) reconcileTrial {
		return reconcileTrial{reconcileResult: reconcileResult{Pass: pass, Exact: exact, HostWideExplanationEvents: events, PlanDeviations: deviations}}
	}
	tests := []struct {
		name        string
		trials      []reconcileTrial
		passed      int
		wantExact   bool
		wantExactN  int
		wantDevN    int
		wantEvents  int64
		wantSummary string
	}{
		{"all exact", []reconcileTrial{trial(true, true, 0), trial(true, true, 0)}, 2, true, 2, 0, 0,
			"reconciled exactly: 2 of 2 trials, no explanation counter moved"},
		{"explained drops", []reconcileTrial{trial(true, true, 0), trial(true, false, 3), trial(true, false, 2)}, 3, false, 1, 0, 5,
			"reconciled with 5 explained host-wide drops; 1 of 3 trials exact, 0 with a plan deviation"},
		{"deviation only", []reconcileTrial{trial(true, true, 0), trial(true, false, 0, "closed_port_accepted_connections")}, 2, false, 1, 1, 0,
			"reconciled with 0 explained host-wide drops; 1 of 2 trials exact, 1 with a plan deviation"},
		{"failed trial", []reconcileTrial{trial(true, true, 0), trial(false, false, 0)}, 1, false, 1, 0, 0,
			"not reconciled: 1 of 2 trials passed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := reconcileReport{Trials: tc.trials, TrialsPassed: tc.passed, TrialsRequested: len(tc.trials)}
			r.Pass = tc.passed == len(tc.trials)
			summarizeReconcile(&r)
			if r.Exact != tc.wantExact || r.ExactTrials != tc.wantExactN || r.PlanDeviationTrials != tc.wantDevN ||
				r.HostWideExplanationEvents != tc.wantEvents || r.Summary != tc.wantSummary {
				t.Errorf("got exact %v/%d dev %d events %d %q; want %v/%d %d %d %q", r.Exact, r.ExactTrials, r.PlanDeviationTrials,
					r.HostWideExplanationEvents, r.Summary, tc.wantExact, tc.wantExactN, tc.wantDevN, tc.wantEvents, tc.wantSummary)
			}
		})
	}
}

func TestRefuseExistingOutput(t *testing.T) {
	tests := []struct {
		name    string
		existed func(out string) string
		wantErr bool
	}{
		{"neither exists", func(string) string { return "" }, false},
		{"final exists", func(out string) string { return out }, true},
		{"partial exists", func(out string) string { return partialPath(out) }, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "r.json")
			existing := tc.existed(out)
			if existing != "" {
				if err := os.WriteFile(existing, []byte("{}"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			err := refuseExistingOutput(out)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if err != nil && (!strings.Contains(err.Error(), existing) || !strings.Contains(err.Error(), "--out")) {
				t.Errorf("err = %q, want it to name %s and suggest --out", err, existing)
			}
		})
	}
}

// TestModesRefuseExistingOutput runs each sweep entry point against an
// existing final or partial file: it must fail before running anything and
// leave the file as it was.
func TestModesRefuseExistingOutput(t *testing.T) {
	ran := false
	modes := map[string]func(out string) error{
		"rate-sweep": func(out string) error {
			cfg := rateCfg(out, func(context.Context, rateSweepConfig, int, int, string) (runResult, error) {
				ran = true
				return fakeRun(1), nil
			})
			_, err := runRateSweep(context.Background(), cfg)
			return err
		},
		"cardinality-sweep": func(out string) error {
			cfg := cardCfg(out, []int{2}, func(ctx context.Context, c *http.Client, b string, n int, s int64, d []string, r int, h time.Duration) (cardinalityPointResult, error) {
				ran = true
				return overflowingPoint(ctx, c, b, n, s, d, r, h)
			})
			_, err := runCardinalitySweep(context.Background(), cfg)
			return err
		},
		"reconcile": func(out string) error {
			cfg := reconcileConfig{N: 10, Rate: 100, Trials: 1, SuccessAddr: rcSucc, RefusedAddr: rcRef, Out: out}
			cfg.runTrial = func(context.Context, reconcileConfig, int, []string) (reconcileTrial, error) {
				ran = true
				return stubTrial(true), nil
			}
			_, err := runReconcile(context.Background(), cfg)
			return err
		},
	}
	for mode, run := range modes {
		for _, existing := range []string{"final", "partial"} {
			t.Run(mode+" "+existing, func(t *testing.T) {
				ran = false
				out := filepath.Join(t.TempDir(), "r.json")
				path := out
				if existing == "partial" {
					path = partialPath(out)
				}
				if err := os.WriteFile(path, []byte("stale"), 0o644); err != nil {
					t.Fatal(err)
				}
				err := run(out)
				if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "already exists") {
					t.Fatalf("err = %v, want one naming %s", err, path)
				}
				if ran {
					t.Error("the sweep ran despite an existing output")
				}
				if data, _ := os.ReadFile(path); string(data) != "stale" {
					t.Errorf("existing file was modified: %q", data)
				}
			})
		}
	}
}

func TestRunReconcileTrialStealAndExact(t *testing.T) {
	orig := readSystemStat
	t.Cleanup(func() { readSystemStat = orig })
	calls := 0
	readSystemStat = func() ([]byte, error) {
		calls++
		if calls == 1 {
			return []byte("cpu 1000 0 0 8000 0 0 0 100 0 0\n"), nil
		}
		return []byte("cpu 1100 0 0 8850 0 0 0 150 0 0\n"), nil
	}
	const win = uint64(1_000_000)
	const succ, ref = harnessN - harnessRefused, harnessRefused
	h := newTrialHarness(t,
		func(h *trialHarness) topResponse { return h.topFor(win, 4, 4, 2, 2) },
		func(h *trialHarness) topResponse { return h.topFor(win, 4+succ, 4+succ, 2+ref, 2+ref) },
		allCounters(nil), allCounters(nil), nil)
	trial, err := runReconcileTrial(context.Background(), h.cfg, 0, h.plan)
	if err != nil {
		t.Fatalf("runReconcileTrial: %v", err)
	}
	s := trial.Steal
	if s.Unavailable != "" || s.StealJiffies == nil || *s.StealJiffies != 50 || *s.TotalJiffies != 1000 || s.StealPct == nil || *s.StealPct != 5 {
		t.Errorf("steal = %+v, want 50 of 1000 jiffies, 5 percent", s)
	}
	if !trial.Pass || !trial.Exact || len(trial.PlanDeviations) != 0 {
		t.Errorf("pass %v exact %v deviations %v, want a passing exact trial", trial.Pass, trial.Exact, trial.PlanDeviations)
	}
}
