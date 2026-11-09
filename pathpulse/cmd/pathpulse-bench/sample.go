package main

import (
	"math"
	"sort"
)

// percentile returns the p-th percentile (0-100) of samples using linear
// interpolation between closest ranks. It copies samples before sorting so
// callers can keep reporting their own slice in original (temporal) order.
// p is clamped to [0,100]. samples must be non-empty: an empty slice returns
// 0, which is indistinguishable from a real zero, so callers check for
// samples first.
func percentile(samples []float64, p float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	p = math.Max(0, math.Min(100, p))
	sorted := append([]float64(nil), samples...)
	sort.Float64s(sorted)
	if len(sorted) == 1 {
		return sorted[0]
	}
	rank := p / 100 * float64(len(sorted)-1)
	lo := int(rank)
	hi := lo + 1
	if hi >= len(sorted) {
		return sorted[len(sorted)-1]
	}
	frac := rank - float64(lo)
	return sorted[lo] + frac*(sorted[hi]-sorted[lo])
}

func medianFloat64(samples []float64) float64 {
	return percentile(samples, 50)
}

func medianUint64(samples []uint64) uint64 {
	if len(samples) == 0 {
		return 0
	}
	sorted := append([]uint64(nil), samples...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[mid]
	}
	lo, hi := sorted[mid-1], sorted[mid]
	return lo + (hi-lo)/2
}
