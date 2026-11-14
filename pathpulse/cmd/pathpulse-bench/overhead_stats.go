package main

// Paired-difference statistics for overhead-report: mean, sample SD, a 95%
// two-sided t interval and an exact sign-flip randomization p-value.

import (
	"fmt"
	"math"
)

// maxSignFlipN is the largest n for which all 2^n sign patterns are
// enumerated.
const maxSignFlipN = 20

// tMethod names the t quantile source recorded in every output.
const tMethod = "Student t 0.975 quantile from a 4-digit table for df 1-30, 1.96 for df above 30 (slightly anti-conservative there: the exact df 31 value is 2.0395)"

// tTable975[df-1] is the 0.975 quantile of Student's t with df degrees of
// freedom.
var tTable975 = [30]float64{
	12.7062, 4.3027, 3.1824, 2.7764, 2.5706, 2.4469, 2.3646, 2.3060, 2.2622, 2.2281,
	2.2010, 2.1788, 2.1604, 2.1448, 2.1314, 2.1199, 2.1098, 2.1009, 2.0930, 2.0860,
	2.0796, 2.0739, 2.0687, 2.0639, 2.0595, 2.0555, 2.0518, 2.0484, 2.0452, 2.0423,
}

func tCrit975(df int) (float64, error) {
	if df < 1 {
		return 0, fmt.Errorf("t quantile needs df >= 1, got %d", df)
	}
	if df > len(tTable975) {
		return 1.96, nil
	}
	return tTable975[df-1], nil
}

// pairedStats summarizes one series of per-block differences. PValue is the
// exact two-sided sign-flip p-value for the mean against 0.
type pairedStats struct {
	N           int       `json:"n"`
	Mean        float64   `json:"mean"`
	SD          float64   `json:"sd"`
	SE          float64   `json:"se"`
	DF          int       `json:"df"`
	TCrit       float64   `json:"t_crit"`
	CILow       float64   `json:"ci95_low"`
	CIHigh      float64   `json:"ci95_high"`
	HalfWidth   float64   `json:"ci95_half_width"`
	PValue      *float64  `json:"sign_flip_p_value,omitempty"`
	Differences []float64 `json:"differences"`
}

func (s pairedStats) includesZero() bool { return s.CILow <= 0 && 0 <= s.CIHigh }

// computePairedStats needs 2 to maxSignFlipN differences, all finite.
func computePairedStats(d []float64) (pairedStats, error) {
	if len(d) > maxSignFlipN {
		return pairedStats{}, fmt.Errorf("%d valid blocks exceeds the exact sign-flip limit of %d; refusing rather than approximating", len(d), maxSignFlipN)
	}
	s, err := tSummary(d)
	if err != nil {
		return pairedStats{}, err
	}
	p := signFlipP(d)
	s.PValue = &p
	return s, nil
}

// tSummary is the mean, SD and t interval of 2 or more finite values.
func tSummary(d []float64) (pairedStats, error) {
	n := len(d)
	if n < 2 {
		return pairedStats{}, fmt.Errorf("need at least 2 valid blocks for a confidence interval, have %d", n)
	}
	sum := 0.0
	for _, v := range d {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return pairedStats{}, fmt.Errorf("non-finite difference %v", v)
		}
		sum += v
	}
	mean := sum / float64(n)
	ss := 0.0
	for _, v := range d {
		ss += (v - mean) * (v - mean)
	}
	sd := math.Sqrt(ss / float64(n-1))
	se := sd / math.Sqrt(float64(n))
	tc, err := tCrit975(n - 1)
	if err != nil {
		return pairedStats{}, err
	}
	half := tc * se
	return pairedStats{
		N: n, Mean: mean, SD: sd, SE: se, DF: n - 1, TCrit: tc,
		CILow: mean - half, CIHigh: mean + half, HalfWidth: half,
		Differences: append([]float64{}, d...),
	}, nil
}

// signFlipP is the exact two-sided randomization p-value: the fraction of
// the 2^n sign patterns whose |sum| is at least the observed |sum|, with a
// relative tolerance so patterns tied to the observed value in exact
// arithmetic count as ties. The caller guarantees n <= maxSignFlipN.
func signFlipP(d []float64) float64 {
	n := len(d)
	total, absSum := 0.0, 0.0
	for _, v := range d {
		total += v
		absSum += math.Abs(v)
	}
	obs := math.Abs(total) - 1e-9*absSum
	count := 0
	for mask := 0; mask < 1<<n; mask++ {
		s := total
		for i := 0; i < n; i++ {
			if mask>>i&1 == 1 {
				s -= 2 * d[i]
			}
		}
		if math.Abs(s) >= obs {
			count++
		}
	}
	return float64(count) / float64(int(1)<<n)
}

// computeLevelStats summarizes a series of levels rather than differences:
// the interval is the same, and no p-value is given because a test of a level
// against 0 says nothing.
func computeLevelStats(x []float64) (pairedStats, error) {
	s, err := tSummary(x)
	return s, err
}
