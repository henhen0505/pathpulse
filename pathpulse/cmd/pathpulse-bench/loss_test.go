package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

// lossBase is the outer-bracket movement every computeLoss case starts from:
// 100 started, 50 outcome, 10 retransmit, 160 processed, 100 inserts ok and
// 100 generator attempts (so fentryRuns is 100). Every loss item is zero except the denominator.
var lossBase = map[string]uint64{
	"bpf_connect_started_emitted": 100,
	"bpf_outcome_emitted":         50,
	"bpf_retransmit_emitted":      10,
	"go_events_processed":         160,
	"bpf_metadata_insert_ok":      100,
}

// lossMaps returns pre/post snapshots whose delta is lossBase plus extra.
// Every pre counter is 7 so a missing-key or decrease case can break it.
func lossMaps(extra map[string]uint64) (pre, post map[string]uint64) {
	pre, post = map[string]uint64{}, map[string]uint64{}
	for _, k := range []string{
		"bpf_connect_started_emitted", "bpf_outcome_emitted", "bpf_retransmit_emitted",
		"bpf_ring_reserve_failed", "bpf_outcome_dropped", "go_queue_overflow",
		"go_events_processed", "bpf_metadata_insert_ok", "bpf_metadata_insert_fail",
		"go_decode_errors", "go_ring_read_errors", "bpf_started_reserve_failed", "bpf_recursion_misses_retransmit",
	} {
		pre[k] = 7
		post[k] = 7 + lossBase[k] + extra[k]
	}
	return pre, post
}

func TestComputeLoss(t *testing.T) {
	tests := []struct {
		name        string
		outer       map[string]uint64 // added to lossBase in the outer bracket
		inner       map[string]uint64 // inner-bracket movement
		gen, pre    uint64
		wantNum     int64
		wantDen     int64
		wantResid   int64
		wantGap     int64
		wantFail    int64
		wantBacklog int64
		wantDecode  int64
		wantRingErr int64
	}{
		{name: "clean", gen: 100, wantDen: 160},
		{name: "ring reserve failed", outer: map[string]uint64{"bpf_ring_reserve_failed": 3}, gen: 100, wantNum: 3, wantDen: 163},
		{name: "outcome dropped", outer: map[string]uint64{"bpf_outcome_dropped": 2}, gen: 100, wantNum: 2, wantDen: 162},
		// A skipped retransmit run is an event never emitted: in both terms.
		{name: "retransmit recursion misses", outer: map[string]uint64{"bpf_recursion_misses_retransmit": 5}, gen: 100, wantNum: 5, wantDen: 165},
		{name: "queue overflow", outer: map[string]uint64{"go_queue_overflow": 4}, gen: 100, wantNum: 4, wantDen: 160, wantResid: -4},
		{name: "extra started", outer: map[string]uint64{"bpf_connect_started_emitted": 7}, gen: 100, wantDen: 167, wantResid: 7, wantGap: -7},
		{name: "started reserve failed is a fentry run", outer: map[string]uint64{"bpf_started_reserve_failed": 3}, gen: 103, wantDen: 160},
		{name: "started reserve failed moves the gap", outer: map[string]uint64{"bpf_started_reserve_failed": 3}, gen: 100, wantDen: 160, wantGap: -3},
		{name: "extra outcome", outer: map[string]uint64{"bpf_outcome_emitted": 1}, gen: 100, wantDen: 161, wantResid: 1},
		{name: "extra retransmit", outer: map[string]uint64{"bpf_retransmit_emitted": 2}, gen: 100, wantDen: 162, wantResid: 2},
		{name: "extra processed", outer: map[string]uint64{"go_events_processed": 5}, gen: 100, wantDen: 160, wantResid: -5},
		{name: "decode errors", outer: map[string]uint64{"go_decode_errors": 3}, gen: 100, wantDen: 160, wantResid: -3, wantDecode: 3},
		{name: "ring read errors", outer: map[string]uint64{"go_ring_read_errors": 2}, gen: 100, wantDen: 160, wantRingErr: 2},
		// The hook gap counts fentry runs, not inserts: insert counters move H, not it.
		{name: "insert fail", outer: map[string]uint64{"bpf_metadata_insert_fail": 6}, gen: 100, wantDen: 160, wantFail: 6},
		{name: "insert ok", outer: map[string]uint64{"bpf_metadata_insert_ok": 3}, gen: 100, wantDen: 160},
		{name: "generator ahead of hook", gen: 120, wantDen: 160, wantGap: 20},
		{name: "pre-connect errors close the gap", gen: 120, pre: 20, wantDen: 160},
		{name: "backlog grows", inner: map[string]uint64{
			"bpf_connect_started_emitted": 10, "bpf_outcome_emitted": 3, "bpf_retransmit_emitted": 1,
			"go_events_processed": 4, "go_queue_overflow": 1,
		}, gen: 100, wantDen: 160, wantBacklog: 9},
		{name: "backlog shrinks", inner: map[string]uint64{"go_events_processed": 5}, gen: 100, wantDen: 160, wantBacklog: -5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			outerPre, outerPost := lossMaps(tt.outer)
			innerPre, innerPost := map[string]uint64{}, map[string]uint64{}
			for k := range outerPre {
				innerPre[k] = 100
				innerPost[k] = 100 + tt.inner[k]
			}
			got, err := computeLoss(outerPre, outerPost, innerPre, innerPost, tt.gen, tt.pre)
			if err != nil {
				t.Fatalf("computeLoss: %v", err)
			}
			if got.EventLossNumerator != tt.wantNum || got.EventLossDenominator != tt.wantDen {
				t.Errorf("event loss = %d / %d, want %d / %d", got.EventLossNumerator, got.EventLossDenominator, tt.wantNum, tt.wantDen)
			}
			if want := float64(tt.wantNum) / float64(tt.wantDen); got.EventLossFraction != want {
				t.Errorf("fraction = %v, want %v", got.EventLossFraction, want)
			}
			if got.PipelineResidual != tt.wantResid {
				t.Errorf("PipelineResidual = %d, want %d", got.PipelineResidual, tt.wantResid)
			}
			if got.HookGap != tt.wantGap {
				t.Errorf("HookGap = %d, want %d", got.HookGap, tt.wantGap)
			}
			if got.MetadataInsertFailDelta != tt.wantFail {
				t.Errorf("MetadataInsertFailDelta = %d, want %d", got.MetadataInsertFailDelta, tt.wantFail)
			}
			if got.BacklogChangeEventsSteady != tt.wantBacklog {
				t.Errorf("BacklogChangeEventsSteady = %d, want %d", got.BacklogChangeEventsSteady, tt.wantBacklog)
			}
			if got.DecodeErrorsDelta != tt.wantDecode || got.RingReadErrorsDelta != tt.wantRingErr {
				t.Errorf("error deltas = (decode %d, ring read %d), want (%d, %d)", got.DecodeErrorsDelta, got.RingReadErrorsDelta, tt.wantDecode, tt.wantRingErr)
			}
		})
	}
}

func TestComputeLossErrors(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(outerPre, outerPost, innerPre, innerPost map[string]uint64)
		gen     uint64
		pre     uint64
		wantErr string
	}{
		{
			name: "zero denominator",
			mutate: func(_, post, _, _ map[string]uint64) {
				for k := range post {
					post[k] = 7
				}
			},
			gen: 100, wantErr: "denominator is zero",
		},
		{
			name:    "outer post missing key",
			mutate:  func(_, post, _, _ map[string]uint64) { delete(post, "bpf_metadata_insert_fail") },
			gen:     100,
			wantErr: "bpf_metadata_insert_fail",
		},
		{
			name:    "outer post missing started reserve failed",
			mutate:  func(_, post, _, _ map[string]uint64) { delete(post, "bpf_started_reserve_failed") },
			gen:     100,
			wantErr: "bpf_started_reserve_failed",
		},
		{
			name:    "outer post missing decode errors",
			mutate:  func(_, post, _, _ map[string]uint64) { delete(post, "go_decode_errors") },
			gen:     100,
			wantErr: "go_decode_errors",
		},
		{
			name:    "outer pre missing ring read errors",
			mutate:  func(pre, _, _, _ map[string]uint64) { delete(pre, "go_ring_read_errors") },
			gen:     100,
			wantErr: "go_ring_read_errors",
		},
		{
			name:    "outer pre missing key",
			mutate:  func(pre, _, _, _ map[string]uint64) { delete(pre, "go_queue_overflow") },
			gen:     100,
			wantErr: "go_queue_overflow",
		},
		{
			name:    "outer pre missing retransmit recursion misses",
			mutate:  func(pre, _, _, _ map[string]uint64) { delete(pre, "bpf_recursion_misses_retransmit") },
			gen:     100,
			wantErr: "bpf_recursion_misses_retransmit",
		},
		{
			name:    "inner post missing key",
			mutate:  func(_, _, _, post map[string]uint64) { delete(post, "go_events_processed") },
			gen:     100,
			wantErr: "inner bracket",
		},
		{
			name:    "outer decrease",
			mutate:  func(_, post, _, _ map[string]uint64) { post["bpf_outcome_dropped"] = 6 },
			gen:     100,
			wantErr: "went down",
		},
		{
			name: "inner decrease",
			mutate: func(_, _, pre, post map[string]uint64) {
				pre["bpf_outcome_emitted"], post["bpf_outcome_emitted"] = 9, 8
			},
			gen:     100,
			wantErr: "went down",
		},
		{
			name:    "pre-connect errors exceed attempts",
			mutate:  func(_, _, _, _ map[string]uint64) {},
			gen:     10,
			pre:     11,
			wantErr: "out of range",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			outerPre, outerPost := lossMaps(nil)
			innerPre, innerPost := map[string]uint64{}, map[string]uint64{}
			for k, v := range outerPre {
				innerPre[k], innerPost[k] = v, v
			}
			tt.mutate(outerPre, outerPost, innerPre, innerPost)
			_, err := computeLoss(outerPre, outerPost, innerPre, innerPost, tt.gen, tt.pre)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestIdleConnectRate(t *testing.T) {
	pre := map[string]uint64{"bpf_connect_started_emitted": 10}
	post := map[string]uint64{"bpf_connect_started_emitted": 20}
	got, err := idleConnectRate(pre, post, 5*time.Second)
	if err != nil || got != 2 {
		t.Errorf("idleConnectRate = %v, %v; want 2, nil", got, err)
	}
	if _, err := idleConnectRate(pre, post, 0); err == nil {
		t.Error("zero elapsed: want an error")
	}
	if _, err := idleConnectRate(pre, map[string]uint64{}, time.Second); err == nil {
		t.Error("missing key: want an error")
	}
	if _, err := idleConnectRate(post, pre, time.Second); err == nil {
		t.Error("decrease: want an error")
	}
}

// drainBody is a /metrics body holding every key waitDrain reads, all zero
// except overrides, with a 1 ms ring poll interval.
func drainBody(overrides map[string]uint64) map[string]uint64 {
	m := map[string]uint64{"ring_poll_interval_ms": 1}
	for _, k := range drainKeys {
		m[k] = 0
	}
	for k, v := range overrides {
		m[k] = v
	}
	return m
}

func TestWaitDrain(t *testing.T) {
	type step = map[string]uint64
	scripted := func(steps ...step) (func() (map[string]uint64, error), *int) {
		i := 0
		return func() (map[string]uint64, error) {
			if i >= len(steps) {
				return nil, fmt.Errorf("fetched %d times, script has %d", i+1, len(steps))
			}
			s := steps[i]
			i++
			return s, nil
		}, &i
	}
	type drainCase struct {
		name       string
		steps      []step
		wantFetch  int
		wantStable bool
		wantErr    string
	}
	tests := []drainCase{
		{name: "stable at once", steps: []step{drainBody(nil), drainBody(nil)}, wantFetch: 2, wantStable: true},
		{
			name: "stable after moving",
			steps: []step{
				drainBody(map[string]uint64{"go_events_processed": 1}),
				drainBody(map[string]uint64{"go_events_processed": 2}),
				drainBody(map[string]uint64{"go_events_processed": 3}),
				drainBody(map[string]uint64{"go_events_processed": 3}),
			},
			wantFetch: 4, wantStable: true,
		},
		{
			name: "interval at the limit",
			steps: []step{
				drainBody(map[string]uint64{"ring_poll_interval_ms": 5}),
				drainBody(map[string]uint64{"ring_poll_interval_ms": 5}),
			},
			wantFetch: 2, wantStable: true,
		},
		{
			name:    "interval over the limit",
			steps:   []step{drainBody(map[string]uint64{"ring_poll_interval_ms": 6})},
			wantErr: "ring_poll_interval_ms",
		},
		{name: "counter decrease", steps: []step{drainBody(map[string]uint64{"go_events_processed": 5}), drainBody(map[string]uint64{"go_events_processed": 4})}, wantErr: "went down"},
		{name: "missing interval", steps: []step{{"go_events_processed": 1}}, wantErr: "ring_poll_interval_ms"},
	}
	// Each drain key, moving once and then holding still, must delay the
	// stable verdict by one read; a missing one is an error.
	for _, k := range drainKeys {
		tests = append(tests,
			drainCase{
				name:      "moves then holds: " + k,
				steps:     []step{drainBody(nil), drainBody(map[string]uint64{k: 1}), drainBody(map[string]uint64{k: 1})},
				wantFetch: 3, wantStable: true,
			},
			drainCase{
				name: "missing: " + k,
				steps: func() []step {
					b := drainBody(nil)
					post := drainBody(nil)
					delete(post, k)
					return []step{b, post}
				}(),
				wantErr: k,
			})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fastSequence(t)
			fetch, n := scripted(tt.steps...)
			stable, err := waitDrain(context.Background(), fetch)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("waitDrain: %v", err)
			}
			if stable != tt.wantStable {
				t.Errorf("stable = %v, want %v", stable, tt.wantStable)
			}
			if *n != tt.wantFetch {
				t.Errorf("fetches = %d, want %d", *n, tt.wantFetch)
			}
		})
	}
}

func TestWaitDrainNeverStable(t *testing.T) {
	for _, k := range drainKeys {
		t.Run(k, func(t *testing.T) {
			fastSequence(t)
			var n uint64
			stable, err := waitDrain(context.Background(), func() (map[string]uint64, error) {
				n++
				return drainBody(map[string]uint64{k: n}), nil
			})
			if err != nil || stable {
				t.Errorf("waitDrain = %v, %v; want false, nil", stable, err)
			}
		})
	}
}

func TestWaitDrainFetchError(t *testing.T) {
	fastSequence(t)
	_, err := waitDrain(context.Background(), func() (map[string]uint64, error) { return nil, errors.New("boom") })
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("error = %v, want containing boom", err)
	}
}

func TestRingPollHelpers(t *testing.T) {
	if v, err := ringPollIntervalMS(map[string]uint64{"ring_poll_interval_ms": 50}); err != nil || v != 50 {
		t.Errorf("ringPollIntervalMS = %d, %v; want 50, nil", v, err)
	}
	if _, err := ringPollIntervalMS(map[string]uint64{}); err == nil {
		t.Error("missing interval: want an error")
	}
	pre := map[string]uint64{"go_ring_polls": 10}
	post := map[string]uint64{"go_ring_polls": 70}
	if got, err := ringPollRate(pre, post, 3*time.Second); err != nil || got != 20 {
		t.Errorf("ringPollRate = %v, %v; want 20, nil", got, err)
	}
	if _, err := ringPollRate(pre, post, 0); err == nil {
		t.Error("zero elapsed: want an error")
	}
	if _, err := ringPollRate(pre, map[string]uint64{}, time.Second); err == nil {
		t.Error("missing key: want an error")
	}
	if _, err := ringPollRate(post, pre, time.Second); err == nil {
		t.Error("decrease: want an error")
	}
}

func TestWaitDrainCanceled(t *testing.T) {
	fastSequence(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := waitDrain(ctx, func() (map[string]uint64, error) {
		return drainBody(nil), nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
}

func TestIsPreConnectError(t *testing.T) {
	opErr := func(inner error) error { return &net.OpError{Op: "dial", Net: "tcp4", Err: inner} }
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"socket EMFILE", opErr(os.NewSyscallError("socket", syscall.EMFILE)), true},
		{"socket ENOBUFS", opErr(os.NewSyscallError("socket", syscall.ENOBUFS)), true},
		{"connect refused", opErr(os.NewSyscallError("connect", syscall.ECONNREFUSED)), false},
		{"connect EMFILE", opErr(os.NewSyscallError("connect", syscall.EMFILE)), false},
		{"bare errno", opErr(syscall.EMFILE), false},
		{"plain error", errors.New("socket: too many open files"), false},
		{"timeout", opErr(context.DeadlineExceeded), false},
		{"nil", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isPreConnectError(tt.err); got != tt.want {
				t.Errorf("isPreConnectError(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

func TestLossFractionIsFinite(t *testing.T) {
	outerPre, outerPost := lossMaps(map[string]uint64{"bpf_ring_reserve_failed": 1})
	got, err := computeLoss(outerPre, outerPost, outerPre, outerPost, 100, 0)
	if err != nil {
		t.Fatalf("computeLoss: %v", err)
	}
	if math.IsNaN(got.EventLossFraction) || math.IsInf(got.EventLossFraction, 0) {
		t.Errorf("fraction = %v, want finite", got.EventLossFraction)
	}
}
