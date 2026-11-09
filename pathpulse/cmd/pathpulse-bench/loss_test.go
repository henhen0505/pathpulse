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
// 100 generator attempts. Every loss item is zero except the denominator.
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
	}{
		{name: "clean", gen: 100, wantDen: 160},
		{name: "ring reserve failed", outer: map[string]uint64{"bpf_ring_reserve_failed": 3}, gen: 100, wantNum: 3, wantDen: 163},
		{name: "outcome dropped", outer: map[string]uint64{"bpf_outcome_dropped": 2}, gen: 100, wantNum: 2, wantDen: 162},
		{name: "queue overflow", outer: map[string]uint64{"go_queue_overflow": 4}, gen: 100, wantNum: 4, wantDen: 160, wantResid: -4},
		{name: "extra started", outer: map[string]uint64{"bpf_connect_started_emitted": 7}, gen: 100, wantDen: 167, wantResid: 7},
		{name: "extra outcome", outer: map[string]uint64{"bpf_outcome_emitted": 1}, gen: 100, wantDen: 161, wantResid: 1},
		{name: "extra retransmit", outer: map[string]uint64{"bpf_retransmit_emitted": 2}, gen: 100, wantDen: 162, wantResid: 2},
		{name: "extra processed", outer: map[string]uint64{"go_events_processed": 5}, gen: 100, wantDen: 160, wantResid: -5},
		{name: "insert fail", outer: map[string]uint64{"bpf_metadata_insert_fail": 6}, gen: 100, wantDen: 160, wantGap: -6, wantFail: 6},
		{name: "insert ok", outer: map[string]uint64{"bpf_metadata_insert_ok": 3}, gen: 100, wantDen: 160, wantGap: -3},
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
			name:    "outer pre missing key",
			mutate:  func(pre, _, _, _ map[string]uint64) { delete(pre, "go_queue_overflow") },
			gen:     100,
			wantErr: "go_queue_overflow",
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

func TestWaitDrain(t *testing.T) {
	processed := func(vals ...uint64) func() (map[string]uint64, error) {
		i := 0
		return func() (map[string]uint64, error) {
			if i >= len(vals) {
				return nil, fmt.Errorf("fetched %d times, script has %d", i+1, len(vals))
			}
			v := vals[i]
			i++
			return map[string]uint64{"go_events_processed": v}, nil
		}
	}
	tests := []struct {
		name       string
		fetch      func() (map[string]uint64, error)
		wantStable bool
		wantErr    string
	}{
		{name: "stable at once", fetch: processed(5, 5), wantStable: true},
		{name: "stable after moving", fetch: processed(1, 2, 3, 3), wantStable: true},
		{
			name: "never stable",
			fetch: func() func() (map[string]uint64, error) {
				var n uint64
				return func() (map[string]uint64, error) {
					n++
					return map[string]uint64{"go_events_processed": n}, nil
				}
			}(),
		},
		{name: "counter decrease", fetch: processed(5, 4), wantErr: "went down"},
		{name: "missing key", fetch: func() (map[string]uint64, error) { return map[string]uint64{}, nil }, wantErr: "go_events_processed"},
		{name: "fetch error", fetch: func() (map[string]uint64, error) { return nil, errors.New("boom") }, wantErr: "boom"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fastSequence(t)
			stable, err := waitDrain(context.Background(), tt.fetch)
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
		})
	}
}

func TestWaitDrainCanceled(t *testing.T) {
	fastSequence(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := waitDrain(ctx, func() (map[string]uint64, error) {
		return map[string]uint64{"go_events_processed": 1}, nil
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
