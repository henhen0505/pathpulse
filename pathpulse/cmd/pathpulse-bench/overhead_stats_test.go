package main

import (
	"math"
	"strings"
	"testing"
)

func near(a, b, tol float64) bool { return math.Abs(a-b) <= tol }

func TestTCrit975(t *testing.T) {
	for _, c := range []struct {
		df   int
		want float64
	}{{1, 12.7062}, {2, 4.3027}, {9, 2.2622}, {29, 2.0452}, {30, 2.0423}, {31, 1.96}, {500, 1.96}} {
		got, err := tCrit975(c.df)
		if err != nil || got != c.want {
			t.Errorf("df %d: got %v, %v want %v", c.df, got, err, c.want)
		}
	}
	if _, err := tCrit975(0); err == nil {
		t.Error("df 0 should error")
	}
}

func TestPairedStatsN2(t *testing.T) {
	// d = {1, 3}: mean 2, sample variance 2, se 1, t(df 1) = 12.7062.
	s, err := computePairedStats([]float64{1, 3})
	if err != nil {
		t.Fatal(err)
	}
	if s.N != 2 || s.DF != 1 || !near(s.Mean, 2, 1e-12) || !near(s.SD, math.Sqrt2, 1e-12) || !near(s.SE, 1, 1e-12) {
		t.Fatalf("stats %+v", s)
	}
	if !near(s.CILow, 2-12.7062, 1e-9) || !near(s.CIHigh, 2+12.7062, 1e-9) {
		t.Errorf("CI %v..%v", s.CILow, s.CIHigh)
	}
	// Patterns: 4, -2, 2, -4. |sum| >= 4 in two of four.
	if s.PValue == nil || *s.PValue != 0.5 {
		t.Errorf("p %v want 0.5", s.PValue)
	}
}

func TestSummaryN30(t *testing.T) {
	// d = 1..30: mean 15.5, sample variance n(n+1)/12 = 77.5, df 29.
	d := make([]float64, 30)
	for i := range d {
		d[i] = float64(i + 1)
	}
	s, err := tSummary(d)
	if err != nil {
		t.Fatal(err)
	}
	se := math.Sqrt(77.5 / 30)
	if !near(s.Mean, 15.5, 1e-12) || !near(s.SD, math.Sqrt(77.5), 1e-12) || !near(s.SE, se, 1e-12) || s.DF != 29 {
		t.Fatalf("stats %+v", s)
	}
	if !near(s.CILow, 15.5-2.0452*se, 1e-9) || !near(s.CIHigh, 15.5+2.0452*se, 1e-9) {
		t.Errorf("CI %v..%v", s.CILow, s.CIHigh)
	}
	if s.PValue != nil {
		t.Error("tSummary must not carry a p-value")
	}
	if _, err := computePairedStats(d); err == nil || !strings.Contains(err.Error(), "sign-flip limit") {
		t.Errorf("n=30 should exceed the sign-flip limit, got %v", err)
	}
}

func TestPairedStatsErrors(t *testing.T) {
	if _, err := computePairedStats([]float64{1}); err == nil {
		t.Error("n=1 should error")
	}
	if _, err := computePairedStats([]float64{1, math.NaN()}); err == nil {
		t.Error("NaN should error")
	}
	if _, err := computePairedStats([]float64{1, math.Inf(1)}); err == nil {
		t.Error("Inf should error")
	}
	if _, err := computePairedStats(make([]float64, maxSignFlipN+1)); err == nil {
		t.Error("n=21 should error")
	}
	if _, err := computePairedStats([]float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}); err != nil {
		t.Errorf("n=20 must work: %v", err)
	}
}

func TestSignFlipP(t *testing.T) {
	for _, c := range []struct {
		name string
		d    []float64
		want float64
	}{
		// n=3: only all-plus and all-minus reach |6|.
		{"n3 all positive", []float64{1, 2, 3}, 2.0 / 8},
		// n=3 patterns: 6, 4, 2, 0, 0, -2, -4, -6; |.| >= 4 in four.
		{"n3 mixed", []float64{3, -1, 2}, 4.0 / 8},
		{"n4 all positive", []float64{1, 2, 3, 4}, 2.0 / 16},
		// n=4 sums of +-1: 4(1) 2(4) 0(6) -2(4) -4(1); |.| >= 2 in ten.
		{"n4 ones", []float64{1, 1, 1, -1}, 10.0 / 16},
		// n=10, d = 1..10: only all-plus and all-minus.
		{"n10 all positive", []float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, 2.0 / 1024},
		// n=10, sum 53: all-plus 55 and flipping only the 1 gives 53, and mirrors.
		{"n10 one negative", []float64{-1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, 4.0 / 1024},
		{"zero sum", []float64{1, -1}, 1},
		// 0.1+0.2+0.3 is not exactly 0.6 in floating point; the tie must still count.
		{"float ties", []float64{0.1, 0.2, 0.3}, 2.0 / 8},
	} {
		if got := signFlipP(c.d); got != c.want {
			t.Errorf("%s: p %v want %v", c.name, got, c.want)
		}
	}
}

func TestLevelStatsHaveNoPValue(t *testing.T) {
	s, err := computeLevelStats([]float64{1, 2, 3})
	if err != nil || s.PValue != nil {
		t.Fatalf("level stats %+v, %v", s, err)
	}
}
