package main

// Sign-flip confidence interval by test inversion, the distribution-free
// cross-check on the t interval. With 8 to 16 blocks the t interval's
// normality assumption is weak, so a favorable CPU verdict must also hold
// under the sign-flip interval.
//
// p(mu0) is the two-sided sign-flip p-value of H0: mean(d - mu0) = 0, with the
// statistic |mean(d - mu0)| and every sign pattern of (d_i - mu0) as the
// reference set. Patterns tied to the observed statistic count as extreme, so
// the test is conservative. The interval is {mu0 : p(mu0) > 0.05}, found by
// bisection outward from the sample mean.

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
)

const (
	signFlipAlpha       = 0.05
	signFlipMCDraws     = 200000
	signFlipBisectTol   = 1e-9
	signFlipBisectIters = 60
	// signFlipTieRelTol lets patterns tied to the observed statistic in exact
	// arithmetic count as ties despite rounding.
	signFlipTieRelTol = 1e-9

	signFlipMethodExact = "exact"
	signFlipMethodMC    = "monte_carlo"
	reasonSignFlip      = "signflip_disagrees"
	reasonSignFlipNA    = "signflip_unavailable"
)

// signedSums holds one entry per reference sign pattern s: the signed sum of
// (d_i - mu0) is a[j] - mu0*b[j], with a = sum s_i d_i and b = sum s_i. They do
// not depend on mu0, so every mu0 costs one pass over the patterns. The first
// pattern of the exact set is all +, the observed one.
type signedSums struct {
	a     []float64
	b     []int32
	exact bool
}

// exactSignedSums enumerates all 2^n sign patterns. The caller guarantees
// n <= maxSignFlipN.
func exactSignedSums(d []float64) signedSums {
	a := make([]float64, 1, 1<<len(d))
	b := make([]int32, 1, 1<<len(d))
	for _, v := range d {
		h := len(a)
		for m := 0; m < h; m++ {
			a = append(a, a[m]-v)
			b = append(b, b[m]-1)
			a[m] += v
			b[m]++
		}
	}
	return signedSums{a: a, b: b, exact: true}
}

// mcSignedSums draws sign patterns from a seeded generator, so the same
// input always gives the same draws.
func mcSignedSums(d []float64, seed uint64, draws int) signedSums {
	r := rand.New(rand.NewPCG(seed, 0x9e3779b97f4a7c15))
	a := make([]float64, draws)
	b := make([]int32, draws)
	var w uint64
	for j := 0; j < draws; j++ {
		for i, v := range d {
			if i%64 == 0 {
				w = r.Uint64()
			}
			if w>>(uint(i)%64)&1 == 1 {
				a[j] += v
				b[j]++
			} else {
				a[j] -= v
				b[j]--
			}
		}
	}
	return signedSums{a: a, b: b}
}

// pValue is the two-sided sign-flip p-value of H0: mean(d - mu0) = 0. The
// exact set contains the observed pattern; a Monte Carlo draw count is
// corrected as (count+1)/(draws+1), which is never below the exact value's
// sampling expectation.
func (s signedSums) pValue(d []float64, mu0 float64) float64 {
	total, absSum := 0.0, 0.0
	for _, v := range d {
		total += v - mu0
		absSum += math.Abs(v - mu0)
	}
	thresh := math.Abs(total) - signFlipTieRelTol*absSum
	count := 0
	for j, a := range s.a {
		if math.Abs(a-mu0*float64(s.b[j])) >= thresh {
			count++
		}
	}
	if s.exact {
		return float64(count) / float64(len(s.a))
	}
	return float64(count+1) / float64(len(s.a)+1)
}

// signFlipP is the exact two-sided randomization p-value for mean 0: the
// fraction of the 2^n sign patterns whose |sum| is at least the observed
// |sum|, with a relative tolerance so patterns tied to the observed value in
// exact arithmetic count as ties. The caller guarantees n <= maxSignFlipN.
func signFlipP(d []float64) float64 {
	return exactSignedSums(d).pValue(d, 0)
}

// signFlipBounds is the 95% interval, the method that produced it and, for
// Monte Carlo, the draw count.
type signFlipBounds struct {
	Method string
	Draws  int
	Low    float64
	High   float64
}

// signFlipInterval inverts the test. For n <= maxSignFlipN the reference set
// is exact; above it, signFlipMCDraws seeded draws are used, the same for every
// mu0. Each bound is the end of the bisection bracket just outside the
// interval, so the result errs wide by at most signFlipBisectTol.
func signFlipInterval(d []float64, seed uint64) (signFlipBounds, error) {
	n := len(d)
	if n < 2 {
		return signFlipBounds{}, fmt.Errorf("need at least 2 differences, have %d", n)
	}
	mean := 0.0
	for _, v := range d {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return signFlipBounds{}, fmt.Errorf("non-finite difference %v", v)
		}
		mean += v
	}
	mean /= float64(n)
	spread := 1.0
	for _, v := range d {
		spread = math.Max(spread, math.Abs(v-mean)+1)
	}

	var ss signedSums
	out := signFlipBounds{Method: signFlipMethodExact}
	if n <= maxSignFlipN {
		ss = exactSignedSums(d)
	} else {
		ss = mcSignedSums(d, seed, signFlipMCDraws)
		out.Method, out.Draws = signFlipMethodMC, signFlipMCDraws
	}
	p := func(mu0 float64) float64 { return ss.pValue(d, mu0) }

	// Far from the mean every d_i - mu0 has one sign, only the two all-equal
	// patterns reach the observed statistic, and p is at its minimum. If even
	// that is not below alpha the interval is unbounded.
	if p(mean+spread) > signFlipAlpha || p(mean-spread) > signFlipAlpha {
		return signFlipBounds{}, errors.New("too few differences for a bounded 95% sign-flip interval")
	}
	out.High = bisectEdge(p, mean, mean+spread)
	out.Low = bisectEdge(p, mean, mean-spread)
	return out, nil
}

// bisectEdge narrows [inside, outside], where p(inside) > alpha and
// p(outside) <= alpha, and returns the outside end.
func bisectEdge(p func(float64) float64, inside, outside float64) float64 {
	for it := 0; it < signFlipBisectIters && math.Abs(outside-inside) > signFlipBisectTol; it++ {
		mid := (inside + outside) / 2
		if p(mid) > signFlipAlpha {
			inside = mid
		} else {
			outside = mid
		}
	}
	return outside
}

// signFlipCI is the cross-check recorded on the CPU headline. AdjustedHigh is
// High plus the rate shortfall adjustment, the bound the gate compares with the
// budget. GateApplied is set when the t verdict is favorable.
type signFlipCI struct {
	Method string  `json:"method"`
	Draws  int     `json:"draws,omitempty"`
	Low    float64 `json:"low"`
	High   float64 `json:"high"`
	// SkippedWorkPct is the skipped-work bound, a separate term: AdjustedHigh =
	// High + the rate shortfall adjustment + SkippedWorkPct.
	SkippedWorkPct float64 `json:"skipped_work_bound_pct"`
	AdjustedHigh   float64 `json:"adjusted_high"`
	GateApplied    bool    `json:"gate_applied"`
	Error          string  `json:"error,omitempty"`
	Note           string  `json:"note,omitempty"`
}

// MarshalJSON leaves the bounds out when the interval could not be computed: a
// written 0 next to the error would read as a bound.
func (s signFlipCI) MarshalJSON() ([]byte, error) {
	type plain signFlipCI
	if s.Error == "" {
		return json.Marshal(plain(s))
	}
	return json.Marshal(struct {
		Method      string `json:"method"`
		GateApplied bool   `json:"gate_applied"`
		Error       string `json:"error"`
		Note        string `json:"note,omitempty"`
	}{s.Method, s.GateApplied, s.Error, s.Note})
}

// evaluateSignFlip computes the cross-check for the CPU headline and the
// unpublishable reason it raises, if any. The gate applies only to a favorable
// t verdict; for any other verdict a disagreement about the budget is a note.
func evaluateSignFlip(code string, s pairedStats, adj, skipped, budget float64, seed uint64) (*signFlipCI, string) {
	tAdjHigh := s.CIHigh + adj + skipped
	favorable := favorableCPU(code, tAdjHigh, budget)
	b, err := signFlipInterval(s.Differences, seed)
	if err != nil {
		sf := &signFlipCI{Method: signFlipMethodExact, GateApplied: favorable, Error: err.Error()}
		if favorable {
			return sf, fmt.Sprintf("%s: the sign-flip cross-check could not be computed: %v", reasonSignFlipNA, err)
		}
		return sf, ""
	}
	sf := &signFlipCI{Method: b.Method, Draws: b.Draws, Low: b.Low, High: b.High, SkippedWorkPct: skipped, AdjustedHigh: b.High + adj + skipped, GateApplied: favorable}
	if favorable {
		if !(sf.AdjustedHigh < budget) {
			return sf, fmt.Sprintf("%s: t says within budget (adjusted bound %.4f), sign-flip adjusted upper bound %.4f", reasonSignFlip, tAdjHigh, sf.AdjustedHigh)
		}
		return sf, ""
	}
	tWithin, sfWithin := tAdjHigh < budget, sf.AdjustedHigh < budget
	tExceeds, sfExceeds := s.CILow > budget, sf.Low > budget
	if tWithin != sfWithin || tExceeds != sfExceeds {
		sf.Note = fmt.Sprintf("the t and sign-flip intervals disagree about the budget of %g%%: t %+.4f to %+.4f (adjusted upper bound %.4f), sign-flip %+.4f to %+.4f (adjusted upper bound %.4f)",
			budget, s.CILow, s.CIHigh, tAdjHigh, sf.Low, sf.High, sf.AdjustedHigh)
	}
	return sf, ""
}
