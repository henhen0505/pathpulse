package main

import (
	"math"
	"reflect"
	"testing"
)

func floatSeq(from, to int) []float64 {
	out := make([]float64, 0, to-from+1)
	for v := from; v <= to; v++ {
		out = append(out, float64(v))
	}
	return out
}

func TestPercentile(t *testing.T) {
	tests := []struct {
		name    string
		samples []float64
		p       float64
		want    float64
	}{
		{"nil", nil, 50, 0},
		{"empty", []float64{}, 95, 0},
		{"single p0", []float64{7}, 0, 7},
		{"single p50", []float64{7}, 50, 7},
		{"single p100", []float64{7}, 100, 7},
		{"p0 is min", []float64{3, 1, 2}, 0, 1},
		{"p100 is max", []float64{3, 1, 2}, 100, 3},
		{"odd length median", []float64{5, 1, 3}, 50, 3},
		{"even length median interpolates", []float64{4, 1, 3, 2}, 50, 2.5},
		{"two samples p95", []float64{10, 0}, 95, 9.5},
		{"exact rank p25", []float64{50, 10, 40, 20, 30}, 25, 20},
		{"interpolated p90", []float64{50, 10, 40, 20, 30}, 90, 46},
		// rank = 0.95 * 19 = 18.05 -> 19 + 0.05*(20-19)
		{"p95 of 1..20", floatSeq(1, 20), 95, 19.05},
		{"all equal", []float64{2, 2, 2, 2}, 95, 2},
		{"negative values", []float64{-3, -1, -2}, 50, -2},
		{"p above 100 clamps to max", []float64{1, 2, 3}, 150, 3},
		{"p below 0 clamps to min", []float64{1, 2, 3}, -50, 1},
		{"p far above 100 clamps to max", []float64{1, 2, 3}, 1e9, 3},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := percentile(tt.samples, tt.p)
			if math.Abs(got-tt.want) > 1e-9 {
				t.Errorf("percentile(%v, %v) = %v, want %v", tt.samples, tt.p, got, tt.want)
			}
		})
	}
}

func TestPercentileMonotonicInP(t *testing.T) {
	samples := []float64{12.5, 0.3, 7, 7, 99, 41.2, 3.3}
	prev := math.Inf(-1)
	for p := 0.0; p <= 100; p += 2.5 {
		got := percentile(samples, p)
		if got < prev {
			t.Fatalf("percentile(p=%v) = %v < percentile at previous p = %v", p, got, prev)
		}
		prev = got
	}
}

// runResult reports cpu_pct_samples in temporal order after computing
// percentiles from the same slice, so none of these helpers may sort the
// caller's slice in place.
func TestSampleHelpersDoNotMutateInput(t *testing.T) {
	floats := []float64{9, 1, 8, 2, 7, 3}
	floatsCopy := append([]float64(nil), floats...)
	_ = percentile(floats, 95)
	_ = medianFloat64(floats)
	if !reflect.DeepEqual(floats, floatsCopy) {
		t.Errorf("float samples mutated: got %v, want %v", floats, floatsCopy)
	}

	uints := []uint64{9, 1, 8, 2, 7, 3}
	uintsCopy := append([]uint64(nil), uints...)
	_ = medianUint64(uints)
	if !reflect.DeepEqual(uints, uintsCopy) {
		t.Errorf("uint samples mutated: got %v, want %v", uints, uintsCopy)
	}
}

func TestMedianFloat64(t *testing.T) {
	tests := []struct {
		name    string
		samples []float64
		want    float64
	}{
		{"nil", nil, 0},
		{"one", []float64{4.25}, 4.25},
		{"odd", []float64{3, 1, 2}, 2},
		{"even averages middle pair", []float64{4, 1, 3, 2}, 2.5},
		{"two", []float64{1.5, 2.5}, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := medianFloat64(tt.samples)
			if math.Abs(got-tt.want) > 1e-12 {
				t.Errorf("medianFloat64(%v) = %v, want %v", tt.samples, got, tt.want)
			}
			if p50 := percentile(tt.samples, 50); got != p50 {
				t.Errorf("medianFloat64 = %v, percentile(50) = %v; want equal", got, p50)
			}
		})
	}
}

func TestMedianUint64(t *testing.T) {
	const gib = uint64(1) << 30
	tests := []struct {
		name    string
		samples []uint64
		want    uint64
	}{
		{"nil", nil, 0},
		{"empty", []uint64{}, 0},
		{"one", []uint64{9}, 9},
		{"odd", []uint64{30, 10, 20}, 20},
		{"even exact", []uint64{40, 10, 30, 20}, 25},
		// Integer division: the half is truncated, not rounded.
		{"even truncates", []uint64{4, 1, 3, 2}, 2},
		{"two truncates", []uint64{1, 2}, 1},
		{"zeros", []uint64{0, 0, 0}, 0},
		{"rss-scale values", []uint64{10 * gib, 8 * gib}, 9 * gib},
		{"near max does not overflow", []uint64{math.MaxUint64 - 1, math.MaxUint64 - 3}, math.MaxUint64 - 2},
		{"max pair", []uint64{math.MaxUint64, math.MaxUint64}, math.MaxUint64},
		{"max with small", []uint64{0, math.MaxUint64}, math.MaxUint64 / 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := medianUint64(tt.samples); got != tt.want {
				t.Errorf("medianUint64(%v) = %d, want %d", tt.samples, got, tt.want)
			}
		})
	}
}
