package main

// overhead-report scope constants, rate-adjusted CPU bound and pacer
// diagnostic for the fixed-load on-off report.

import (
	"fmt"
	"math"
)

// The load and budget a published verdict is for. docs/PROJECT_SCOPE.md
// "Performance": "Initial stretch budget at 1,000 new connections/second: less
// than 3% of one CPU, less than 75 MiB RSS, and no unexplained event loss."
// TestScopeConstantsMatchProjectScope reads that file and checks these.
const (
	scopeFixedLoad = "fixed:1000"
	scopeBudgetPct = 3.0
	// scopeMemoryMiB is the agent memory budget: less than this many MiB of RSS.
	scopeMemoryMiB = 75
)

// Unpublishable reason codes owned by this file.
const (
	// codeLoadNotScope is a fixed on-off load other than scopeFixedLoad.
	codeLoadNotScope = "load_not_scope"
	// codeBudgetNotScope is a --budget-pct other than scopeBudgetPct.
	codeBudgetNotScope = "budget_not_scope"
)

// scopeUnpublishable lists why the verdict is not for the PROJECT_SCOPE load
// and budget. Plumbing runs at other values still get a verdict.
func scopeUnpublishable(fixedLoad string, budget float64) []string {
	var out []string
	if fixedLoad != scopeFixedLoad {
		out = append(out, fmt.Sprintf("%s: fixed on-off load is %q, the PROJECT_SCOPE load is %q", codeLoadNotScope, fixedLoad, scopeFixedLoad))
	}
	if budget != scopeBudgetPct {
		out = append(out, fmt.Sprintf("%s: --budget-pct is %v, the PROJECT_SCOPE budget is %v", codeBudgetNotScope, budget, scopeBudgetPct))
	}
	return out
}

// rateShortfallTolerance is how far a recorded on_rate_shortfall_pct may be
// from the report's own recomputation before collector and report count as
// drifted.
const rateShortfallTolerance = 1e-9

// pacerSide is one side's pacer record summed over the valid blocks.
type pacerSide struct {
	Arms          int    `json:"arms"`
	ArmsNoRecord  int    `json:"arms_without_pacer_record"`
	Wakes1        uint64 `json:"pacer_wakes_1"`
	Wakes2        uint64 `json:"pacer_wakes_2"`
	Wakes3to5     uint64 `json:"pacer_wakes_3_5"`
	Wakes6Plus    uint64 `json:"pacer_wakes_6_plus"`
	MaxDispatch   uint64 `json:"pacer_max_dispatch"`
	WindowDropped uint64 `json:"window_pacer_dropped"`
}

// pacerDiagnostic compares the on and off arms' pacer histograms. It is a
// diagnostic, never a gate.
type pacerDiagnostic struct {
	On  pacerSide `json:"on"`
	Off pacerSide `json:"off"`
}

// rateAdjustment is the rate-parity result of a fixed on-off input.
type rateAdjustment struct {
	// ShortfallPct is the mean over the valid blocks of
	// max(0, (off rate - on rate) / R) x the off arm's busy, in % of one CPU.
	ShortfallPct float64
	Pacer        pacerDiagnostic
	// The per-order-group sums and counts of the same shortfall, over the valid
	// blocks: test-first blocks have the on arm first. The crossover check
	// weights the two groups equally. A valid block whose order is not the arms
	// on and off is in neither group and is counted in BadOrders.
	ShortfallSumTestFirst  float64
	ShortfallSumTestSecond float64
	NTestFirst             int
	NTestSecond            int
	BadOrders              int
}

// rateAdjustmentFor recomputes the rate parity of every valid block of a
// re-gated fixed on-off input from the recorded arms. The recorded
// on_rate_shortfall_pct is only compared, never used: a missing or different
// value is a refusal (collector and report have drifted).
func rateAdjustmentFor(in overheadInput) (rateAdjustment, []string) {
	var res rateAdjustment
	load, err := parseLoadSpec(in.Rep.Load)
	if err != nil || load.Kind != loadFixed {
		return res, nil // regating already refused an unparsable load
	}
	var refusals []string
	var sum float64
	n := 0
	for _, b := range in.Rep.Blocks {
		if b.Status != blockValid {
			continue
		}
		p := blockRateParity(b.Arms, load)
		if p.OnRateShortfallPct == nil {
			refusals = append(refusals, fmt.Sprintf("%s: block %d: cannot recompute the rate parity from its arms", in.Path, b.Index))
			continue
		}
		short := *p.OnRateShortfallPct
		if math.IsNaN(short) || math.IsInf(short, 0) {
			refusals = append(refusals, fmt.Sprintf("%s: block %d: recomputed on-rate shortfall is %v", in.Path, b.Index, short))
			continue
		}
		switch rec := b.OnRateShortfallPct; {
		case rec == nil:
			refusals = append(refusals, fmt.Sprintf("%s: block %d records no on_rate_shortfall_pct", in.Path, b.Index))
		case !(math.Abs(*rec-short) <= rateShortfallTolerance):
			refusals = append(refusals, fmt.Sprintf("%s: block %d records on_rate_shortfall_pct %v but the arms recompute to %v: collector and report have drifted", in.Path, b.Index, *rec, short))
		}
		sum += short
		n++
		switch first, ok := orderTestFirst(b.Order); {
		case !ok:
			res.BadOrders++
		case first:
			res.ShortfallSumTestFirst += short
			res.NTestFirst++
		default:
			res.ShortfallSumTestSecond += short
			res.NTestSecond++
		}
		for i := range b.Arms {
			switch b.Arms[i].Label {
			case "on":
				res.Pacer.On.add(&b.Arms[i])
			case "off":
				res.Pacer.Off.add(&b.Arms[i])
			}
		}
	}
	if n > 0 {
		res.ShortfallPct = sum / float64(n)
	}
	return res, refusals
}

func (s *pacerSide) add(a *armResult) {
	s.Arms++
	p := a.PacerStats
	if p == nil {
		s.ArmsNoRecord++
		return
	}
	s.Wakes1 += p.Wakes1
	s.Wakes2 += p.Wakes2
	s.Wakes3to5 += p.Wakes3to5
	s.Wakes6Plus += p.Wakes6Plus
	s.MaxDispatch = max(s.MaxDispatch, p.MaxDispatch)
	s.WindowDropped += p.WindowDropped
}
