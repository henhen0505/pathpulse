package main

import (
	"math"
	"strings"
	"testing"
	"time"
)

// naiveSignFlipP is an independent p-value: it sums the signed differences
// pattern by pattern and shares no code with signedSums.
func naiveSignFlipP(d []float64, mu0 float64) float64 {
	n := len(d)
	abs, obs := 0.0, 0.0
	for _, v := range d {
		abs += math.Abs(v - mu0)
		obs += v - mu0
	}
	obs = math.Abs(obs) - 1e-9*abs
	count := 0
	for mask := 0; mask < 1<<n; mask++ {
		s := 0.0
		for i, v := range d {
			if mask>>i&1 == 1 {
				s -= v - mu0
			} else {
				s += v - mu0
			}
		}
		if math.Abs(s) >= obs {
			count++
		}
	}
	return float64(count) / float64(int(1)<<n)
}

var sfHand = []float64{0.9, 1.4, 0.3, 2.1, 1.1, 0.7, 1.8, 0.5}

func sfMean(d []float64) float64 {
	s := 0.0
	for _, v := range d {
		s += v
	}
	return s / float64(len(d))
}

func TestSignFlipIntervalMatchesGrid(t *testing.T) {
	for _, d := range [][]float64{
		sfHand,
		{0.1, 0.2, 0.15, 0.1, 0.2, 0.15, 0.1, 6.2},
		{-0.5, 0.4, 1.9, -1.2, 0.8, 2.2, 0.1, 0.9, -0.3, 1.5},
	} {
		b, err := signFlipInterval(d, 1)
		if err != nil || b.Method != signFlipMethodExact || b.Draws != 0 {
			t.Fatalf("%v: %+v %v", d, b, err)
		}
		const step = 0.002
		mean := sfMean(d)
		first, last := math.NaN(), math.NaN()
		in := false
		for mu := mean - 8; mu <= mean+8; mu += step {
			if naiveSignFlipP(d, mu) > signFlipAlpha {
				if !in && !math.IsNaN(last) {
					t.Fatalf("%v: the set {p > alpha} is not an interval near %v", d, mu)
				}
				if math.IsNaN(first) {
					first = mu
				}
				last, in = mu, true
			} else {
				in = false
			}
		}
		// The true edge lies in (last, last+step]; the bisection returns the end just
		// outside it.
		if b.High < last-1e-9 || b.High > last+step+1e-9 || b.Low > first+1e-9 || b.Low < first-step-1e-9 {
			t.Errorf("%v: bisection %.6f..%.6f, grid %.6f..%.6f step %v", d, b.Low, b.High, first, last, step)
		}
		// p just outside is at or below alpha and just inside above it.
		if p := naiveSignFlipP(d, b.High); p > signFlipAlpha {
			t.Errorf("%v: p at high %v", d, p)
		}
		if p := naiveSignFlipP(d, b.High-1e-6); p <= signFlipAlpha {
			t.Errorf("%v: p just inside high %v", d, p)
		}
	}
}

func TestSignFlipIntervalSymmetryAndShift(t *testing.T) {
	d := []float64{0.9, 1.4, 0.3, 2.1, 1.1, 0.7, 1.8, 0.5, 1.2, 0.2}
	b, err := signFlipInterval(d, 1)
	if err != nil {
		t.Fatal(err)
	}
	neg := make([]float64, len(d))
	shifted := make([]float64, len(d))
	for i, v := range d {
		neg[i], shifted[i] = -v, v+7.5
	}
	nb, err := signFlipInterval(neg, 1)
	if err != nil || !near(nb.Low, -b.High, 1e-7) || !near(nb.High, -b.Low, 1e-7) {
		t.Errorf("negation: %+v vs %+v (%v)", nb, b, err)
	}
	sb, err := signFlipInterval(shifted, 1)
	if err != nil || !near(sb.Low, b.Low+7.5, 1e-7) || !near(sb.High, b.High+7.5, 1e-7) {
		t.Errorf("shift: %+v vs %+v (%v)", sb, b, err)
	}
}

func TestSignFlipIntervalSmallN(t *testing.T) {
	// n = 8: the smallest attainable p is 2/256, so the interval is finite.
	spread := 1.0
	for _, v := range sfHand {
		spread = math.Max(spread, math.Abs(v-sfMean(sfHand))+1)
	}
	if p := exactSignedSums(sfHand).pValue(sfHand, sfMean(sfHand)+spread); !near(p, 2.0/256, 1e-15) {
		t.Errorf("minimum attainable p %v, want 2/256", p)
	}
	b, err := signFlipInterval(sfHand, 1)
	if err != nil || math.IsInf(b.Low, 0) || math.IsInf(b.High, 0) || !(b.Low < b.High) {
		t.Errorf("n=8: %+v %v", b, err)
	}
	// n = 5: the minimum p is 2/32, above alpha, so no bounded interval exists.
	if _, err := signFlipInterval(sfHand[:5], 1); err == nil {
		t.Error("n=5 must report an unbounded interval, not a number")
	}
	if _, err := signFlipInterval([]float64{1}, 1); err == nil {
		t.Error("n=1 must fail")
	}
	if _, err := signFlipInterval([]float64{1, 2, math.NaN(), 4, 5, 6, 7, 8}, 1); err == nil {
		t.Error("NaN must fail")
	}
}

func TestSignFlipIntervalContainsMean(t *testing.T) {
	mc := make([]float64, 24)
	for i := range mc {
		mc[i] = math.Sin(float64(i)*1.7)*1.5 + 0.8
	}
	for _, d := range [][]float64{sfHand, {5, 5, 5, 5, 5, 5, 5, 5}, {-3, -2, -4, -2.5, -3.5, -3, -2.2, -3.8}, mc} {
		b, err := signFlipInterval(d, 7)
		if err != nil {
			t.Fatal(err)
		}
		if m := sfMean(d); !(b.Low < m && m < b.High) {
			t.Errorf("%v: interval %v..%v excludes the mean %v", d, b.Low, b.High, m)
		}
	}
}

func TestSignFlipIntervalMonteCarloDeterministic(t *testing.T) {
	d := make([]float64, 24)
	for i := range d {
		d[i] = math.Cos(float64(i)*0.9)*1.3 + 0.5
	}
	a, err := signFlipInterval(d, 12345)
	if err != nil {
		t.Fatal(err)
	}
	b, err := signFlipInterval(d, 12345)
	if err != nil || a != b {
		t.Errorf("same input, different interval: %+v vs %+v (%v)", a, b, err)
	}
	if a.Method != signFlipMethodMC || a.Draws != signFlipMCDraws {
		t.Errorf("method %+v", a)
	}
	// Close to the t interval for roughly normal data.
	s, _ := tSummary(d)
	if math.Abs(a.High-s.CIHigh) > 0.3*s.HalfWidth || math.Abs(a.Low-s.CILow) > 0.3*s.HalfWidth {
		t.Errorf("monte carlo %v..%v far from t %v..%v", a.Low, a.High, s.CILow, s.CIHigh)
	}
	c, err := signFlipInterval(d, 999)
	if err != nil || c.Method != signFlipMethodMC {
		t.Fatal(err)
	}
}

func TestSignFlipIntervalN20Runtime(t *testing.T) {
	d := make([]float64, maxSignFlipN)
	for i := range d {
		d[i] = math.Sin(float64(i)*2.3)*1.2 + 0.6
	}
	start := time.Now()
	b, err := signFlipInterval(d, 1)
	el := time.Since(start)
	if err != nil || b.Method != signFlipMethodExact {
		t.Fatalf("%+v %v", b, err)
	}
	t.Logf("n=20 exact interval %.4f..%.4f in %v", b.Low, b.High, el)
	// The bound is for the shipped build. Under -race every slice access in the
	// 2^20-pattern enumeration is instrumented, and that alone can exceed it.
	if !raceDetector && el > 10*time.Second {
		t.Errorf("n=20 took %v", el)
	}
}

func TestSignFlipPUnchangedByFactoring(t *testing.T) {
	d := []float64{0.9, -1.4, 0.3, 2.1, -1.1, 0.7, 1.8}
	if got, want := signFlipP(d), naiveSignFlipP(d, 0); got != want {
		t.Errorf("signFlipP %v, naive %v", got, want)
	}
}

func TestEvaluateSignFlipGate(t *testing.T) {
	stats := func(d []float64) pairedStats {
		s, err := tSummary(d)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	heavy := stats([]float64{0.1, 0.2, 0.15, 0.1, 0.2, 0.15, 0.1, 6.2})
	code, _ := cpuVerdict(heavy, 0, 3)
	if code != verdictNoDiff || !(heavy.CIHigh < 3) {
		t.Fatalf("fixture: t says %s, upper %v", code, heavy.CIHigh)
	}
	sf, reason := evaluateSignFlip(code, heavy, 0, 0, 3, 1)
	if !sf.GateApplied || !strings.HasPrefix(reason, reasonSignFlip+": t says within budget (adjusted bound 2.6") ||
		!strings.Contains(reason, "sign-flip adjusted upper bound 3.1") {
		t.Errorf("heavy outlier: %+v %q", sf, reason)
	}
	// The rate adjustment is added to the sign-flip bound too.
	sf, reason = evaluateSignFlip(code, heavy, 0.5, 0, 4, 1)
	if reason != "" || !near(sf.AdjustedHigh, sf.High+0.5, 1e-12) {
		t.Errorf("adjusted: %+v %q", sf, reason)
	}
	// Equal to the budget is not below it.
	sf, reason = evaluateSignFlip(verdictWithin, heavy, 0, 0, sf.High, 1)
	if reason == "" {
		t.Errorf("adjusted bound at the budget must fail: %+v", sf)
	}
	// Too few blocks: favorable fails closed, unfavorable only records the error.
	few := stats([]float64{0.5, 0.6, 0.4, 0.5})
	if sf, reason = evaluateSignFlip(verdictWithin, few, 0, 0, 3, 1); !strings.HasPrefix(reason, reasonSignFlipNA+":") || sf.Error == "" {
		t.Errorf("n=4 favorable: %+v %q", sf, reason)
	}
	if sf, reason = evaluateSignFlip(verdictInconclusive, few, 0, 0, 3, 1); reason != "" || sf.Error == "" || sf.GateApplied {
		t.Errorf("n=4 unfavorable: %+v %q", sf, reason)
	}
}

func TestSignFlipGateInVerdict(t *testing.T) {
	// A heavy outlier: the t bound is below the budget, the sign-flip bound is not.
	v := ohrVerdictFor(t, []float64{0.1, 0.2, 0.15, 0.1, 0.2, 0.15, 0.1, 6.2}, ohrAADeltas[:8])
	h := v.CPUDelta
	if h.VerdictCode != verdictNoDiff || h.WithinBudget == nil || !*h.WithinBudget {
		t.Fatalf("t verdict %s %v", h.VerdictCode, h.VerdictText)
	}
	if v.Publishable || h.Publishable || !hasReason(h.Unpublishable, reasonSignFlip+": t says within budget (adjusted bound") ||
		h.SignFlipCI == nil || !h.SignFlipCI.GateApplied || !(h.SignFlipCI.AdjustedHigh >= 3) {
		t.Errorf("outlier: publishable %v %+v %v", v.Publishable, h.SignFlipCI, h.Unpublishable)
	}
	if !strings.Contains(v.summary(), "sign-flip 95% CI (test inversion, exact)") {
		t.Errorf("summary lacks the sign-flip line:\n%s", v.summary())
	}

	// A favorable verdict both intervals agree on stays publishable, gate recorded.
	v = ohrVerdictFor(t, ohrOnDeltas, ohrAADeltas)
	if sf := v.CPUDelta.SignFlipCI; !v.Publishable || sf == nil || !sf.GateApplied || sf.Method != signFlipMethodExact || sf.Note != "" {
		t.Errorf("agreeing favorable: %v %+v %v", v.Publishable, sf, v.Unpublishable)
	}

	// An exceeds verdict stays publishable when the intervals disagree, with a note.
	mirrored := []float64{5.9, 5.8, 5.85, 5.9, 5.8, 5.85, 5.9, -0.2}
	v = ohrVerdictFor(t, mirrored, ohrAADeltas[:8])
	h = v.CPUDelta
	if h.VerdictCode != verdictExceeds || !v.Publishable || h.SignFlipCI == nil || h.SignFlipCI.GateApplied ||
		!strings.Contains(h.SignFlipCI.Note, "disagree about the budget") || hasReason(h.Unpublishable, reasonSignFlip) {
		t.Errorf("exceeds: %s publishable %v %+v %v", h.VerdictCode, v.Publishable, h.SignFlipCI, h.Unpublishable)
	}
	if !strings.Contains(v.summary(), "note: the t and sign-flip intervals disagree") {
		t.Error("summary lacks the disagreement note")
	}
}

func TestSignFlipNoteOnUnfavorableDisagreement(t *testing.T) {
	// t straddles the budget (inconclusive) while the sign-flip adjusted bound is
	// below it: recorded as a note, never as a reason.
	s := pairedStats{N: 8, Mean: 2, CILow: 1, CIHigh: 3.2, Differences: sfHand}
	sf, reason := evaluateSignFlip(verdictInconclusive, s, 0, 0, 3, 1)
	if reason != "" || sf.GateApplied || sf.Note == "" {
		t.Errorf("%+v %q", sf, reason)
	}
}
