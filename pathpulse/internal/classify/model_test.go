package classify

import (
	"fmt"
	"testing"
)

// runProtocol simulates the BPF hook protocol from ADR 0003: for each hook
// in sequence, apply its flag, classify the new state, and if the classifier
// says terminal, try to claim. Returns the emitted outcome, the number of
// successful claims, and the final state word.
func runProtocol(hooks []Hook, errno uint32) (emitted Outcome, claims int, final StateWord) {
	var state StateWord
	emitted = None
	for _, h := range hooks {
		state.ApplyHook(h)
		result := Classify(state, errno)
		if result != None {
			if state.TryClaim() {
				emitted = result
				claims++
				state.MarkDone()
			}
		}
	}
	final = state
	return
}

func permutations(hooks []Hook) [][]Hook {
	if len(hooks) <= 1 {
		cp := make([]Hook, len(hooks))
		copy(cp, hooks)
		return [][]Hook{cp}
	}
	var result [][]Hook
	for i := range hooks {
		rest := make([]Hook, 0, len(hooks)-1)
		rest = append(rest, hooks[:i]...)
		rest = append(rest, hooks[i+1:]...)
		for _, perm := range permutations(rest) {
			full := make([]Hook, 0, len(hooks))
			full = append(full, hooks[i])
			full = append(full, perm...)
			result = append(result, full)
		}
	}
	return result
}

func hooksStr(hooks []Hook) string {
	s := "["
	for i, h := range hooks {
		if i > 0 {
			s += ","
		}
		s += h.String()
	}
	return s + "]"
}

// ---------------------------------------------------------------------------
// Direct verification of each row in the classifier table (ADR 0003)
// ---------------------------------------------------------------------------

func TestClassifierTable(t *testing.T) {
	tests := []struct {
		name   string
		flags  StateWord
		errno  uint32
		expect Outcome
	}{
		{"no_fexit_bare", 0, 0, None},
		{"no_fexit_established", EstablishedReady, 0, None},
		{"no_fexit_close", CloseReady, 0, None},
		{"no_fexit_established_close", EstablishedReady | CloseReady, 0, None},
		{"fexit0_alone", FexitReady, 0, None},
		{"fexit0_close_errno_nonzero", FexitReady | CloseReady, 111, CloseError},
		{"fexit0_close_errno_zero", FexitReady | CloseReady, 0, UnknownCanceled},
		{"fexit0_established", FexitReady | EstablishedReady, 0, Established},
		{"fexit0_established_close", FexitReady | EstablishedReady | CloseReady, 0, Established},
		{"fexit_neg_alone", FexitReady | FexitNegative, 0, SetupError},
		{"fexit_neg_close", FexitReady | FexitNegative | CloseReady, 0, SetupError},
		{"fexit_neg_established", FexitReady | FexitNegative | EstablishedReady, 0, InternalInconsistency},
		{"fexit_pos_alone", FexitReady | FexitPositive, 0, InternalInconsistency},
		{"fexit_pos_established", FexitReady | FexitPositive | EstablishedReady, 0, InternalInconsistency},
		{"fexit_pos_close", FexitReady | FexitPositive | CloseReady, 0, InternalInconsistency},
		{"fexit_pos_established_close", FexitReady | FexitPositive | EstablishedReady | CloseReady, 0, InternalInconsistency},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Classify(tt.flags, tt.errno)
			if got != tt.expect {
				t.Errorf("Classify(0b%08b, %d) = %s, want %s",
					uint64(tt.flags), tt.errno, got, tt.expect)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// 1. All orderings of 2-hook sequences (reachable pairs)
// ---------------------------------------------------------------------------

func TestTwoHookOrderConvergence(t *testing.T) {
	tests := []struct {
		name   string
		hooks  []Hook
		errno  uint32
		expect Outcome
	}{
		{"fexit0+established", []Hook{HookFexit0, HookEstablished}, 0, Established},
		{"fexit0+close_errno_nonzero", []Hook{HookFexit0, HookClose}, 111, CloseError},
		{"fexit0+close_errno_zero", []Hook{HookFexit0, HookClose}, 0, UnknownCanceled},
		{"fexit_neg+close", []Hook{HookFexitNeg, HookClose}, 0, SetupError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, perm := range permutations(tt.hooks) {
				outcome, claims, _ := runProtocol(perm, tt.errno)
				if outcome != tt.expect {
					t.Errorf("order %s: got %s, want %s",
						hooksStr(perm), outcome, tt.expect)
				}
				if claims != 1 {
					t.Errorf("order %s: got %d claims, want 1",
						hooksStr(perm), claims)
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// 2. All orderings of 3-hook sequences (reachable triples, with duplicates)
// ---------------------------------------------------------------------------

func TestThreeHookOrderConvergence(t *testing.T) {
	tests := []struct {
		name   string
		hooks  []Hook
		errno  uint32
		expect Outcome
	}{
		{"fexit0+est+est", []Hook{HookFexit0, HookEstablished, HookEstablished}, 0, Established},
		{"fexit0+close+close_errno_nz", []Hook{HookFexit0, HookClose, HookClose}, 111, CloseError},
		{"fexit0+close+close_errno_0", []Hook{HookFexit0, HookClose, HookClose}, 0, UnknownCanceled},
		{"fexit_neg+close+close", []Hook{HookFexitNeg, HookClose, HookClose}, 0, SetupError},
		{"fexit0+fexit0+est", []Hook{HookFexit0, HookFexit0, HookEstablished}, 0, Established},
		{"fexit0+fexit0+close_nz", []Hook{HookFexit0, HookFexit0, HookClose}, 111, CloseError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, perm := range permutations(tt.hooks) {
				outcome, claims, _ := runProtocol(perm, tt.errno)
				if outcome != tt.expect {
					t.Errorf("order %s: got %s, want %s",
						hooksStr(perm), outcome, tt.expect)
				}
				if claims != 1 {
					t.Errorf("order %s: got %d claims, want 1",
						hooksStr(perm), claims)
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// 3. Specific scenarios called out in the task and ADR 0003
// ---------------------------------------------------------------------------

func TestSpecificScenarios(t *testing.T) {
	t.Run("fexit0_alone_not_terminal", func(t *testing.T) {
		outcome, claims, _ := runProtocol([]Hook{HookFexit0}, 0)
		if outcome != None {
			t.Errorf("got %s, want None", outcome)
		}
		if claims != 0 {
			t.Errorf("got %d claims, want 0", claims)
		}
	})

	t.Run("fexit_neg_alone_terminal", func(t *testing.T) {
		outcome, claims, _ := runProtocol([]Hook{HookFexitNeg}, 0)
		if outcome != SetupError {
			t.Errorf("got %s, want SetupError", outcome)
		}
		if claims != 1 {
			t.Errorf("got %d claims, want 1", claims)
		}
	})

	t.Run("fexit_pos_alone_terminal", func(t *testing.T) {
		outcome, claims, _ := runProtocol([]Hook{HookFexitPos}, 0)
		if outcome != InternalInconsistency {
			t.Errorf("got %s, want InternalInconsistency", outcome)
		}
		if claims != 1 {
			t.Errorf("got %d claims, want 1", claims)
		}
	})

	t.Run("fast_loopback_established_before_fexit0", func(t *testing.T) {
		outcome, claims, _ := runProtocol([]Hook{HookEstablished, HookFexit0}, 0)
		if outcome != Established {
			t.Errorf("got %s, want Established", outcome)
		}
		if claims != 1 {
			t.Errorf("got %d claims, want 1", claims)
		}
	})

	t.Run("fexit_neg_first_claims_before_established", func(t *testing.T) {
		outcome, claims, _ := runProtocol([]Hook{HookFexitNeg, HookEstablished}, 0)
		if outcome != SetupError {
			t.Errorf("got %s, want SetupError", outcome)
		}
		if claims != 1 {
			t.Errorf("got %d claims, want 1", claims)
		}
	})
}

// ---------------------------------------------------------------------------
// 4. At-most-one emission -- exhaustive over all 1/2/3-hook combinations
//    with replacement. Every sequence must satisfy:
//    terminal => exactly 1 claim; non-terminal => exactly 0 claims.
// ---------------------------------------------------------------------------

func TestAtMostOneClaimExhaustive(t *testing.T) {
	allHooks := []Hook{HookFexit0, HookFexitNeg, HookFexitPos, HookEstablished, HookClose}
	errnos := []uint32{0, 111}

	check := func(t *testing.T, hooks []Hook, errno uint32) {
		t.Helper()
		outcome, claims, _ := runProtocol(hooks, errno)
		if outcome != None && claims != 1 {
			t.Errorf("%s errno=%d: terminal (%s) but %d claims, want 1",
				hooksStr(hooks), errno, outcome, claims)
		}
		if outcome == None && claims != 0 {
			t.Errorf("%s errno=%d: non-terminal but %d claims, want 0",
				hooksStr(hooks), errno, claims)
		}
	}

	for _, errno := range errnos {
		t.Run(fmt.Sprintf("errno_%d", errno), func(t *testing.T) {
			// Singles (5)
			for _, a := range allHooks {
				check(t, []Hook{a}, errno)
			}
			// Pairs with replacement (25)
			for _, a := range allHooks {
				for _, b := range allHooks {
					check(t, []Hook{a, b}, errno)
				}
			}
			// Triples with replacement (125)
			for _, a := range allHooks {
				for _, b := range allHooks {
					for _, c := range allHooks {
						check(t, []Hook{a, b, c}, errno)
					}
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// 5. DELETE_CLAIMED: after outcome, deletion claim succeeds exactly once
// ---------------------------------------------------------------------------

func TestDeleteClaimedOnce(t *testing.T) {
	scenarios := []struct {
		name  string
		hooks []Hook
		errno uint32
	}{
		{"setup_error", []Hook{HookFexitNeg}, 0},
		{"close_error", []Hook{HookFexit0, HookClose}, 111},
		{"established", []Hook{HookFexit0, HookEstablished}, 0},
		{"internal_inconsistency", []Hook{HookFexitPos}, 0},
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			_, claims, state := runProtocol(sc.hooks, sc.errno)
			if claims != 1 {
				t.Fatalf("expected 1 claim, got %d", claims)
			}
			if !state.Has(OutcomeDone) {
				t.Fatal("expected OutcomeDone set")
			}
			if !state.TryDelete() {
				t.Error("first TryDelete should succeed")
			}
			if state.TryDelete() {
				t.Error("second TryDelete should fail")
			}
			if !state.Has(DeleteClaimed) {
				t.Error("DeleteClaimed flag should be set")
			}
		})
	}
}

// ---------------------------------------------------------------------------
// 6. No outcome without fexit: any combination of non-fexit hooks -> None
// ---------------------------------------------------------------------------

func TestNoOutcomeWithoutFexit(t *testing.T) {
	combos := [][]Hook{
		{},
		{HookEstablished},
		{HookClose},
		{HookEstablished, HookClose},
		{HookClose, HookEstablished},
		{HookEstablished, HookEstablished},
		{HookClose, HookClose},
		{HookEstablished, HookClose, HookEstablished},
		{HookClose, HookEstablished, HookClose},
	}
	for _, hooks := range combos {
		t.Run(hooksStr(hooks), func(t *testing.T) {
			for _, errno := range []uint32{0, 111} {
				outcome, claims, _ := runProtocol(hooks, errno)
				if outcome != None {
					t.Errorf("errno=%d: got %s, want None", errno, outcome)
				}
				if claims != 0 {
					t.Errorf("errno=%d: got %d claims, want 0", errno, claims)
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// 7. Duplicate hook calls do not change the outcome or produce a second claim
// ---------------------------------------------------------------------------

func TestDuplicateHookIdempotent(t *testing.T) {
	tests := []struct {
		name   string
		single []Hook
		double []Hook
		errno  uint32
	}{
		{"fexit0_x2", []Hook{HookFexit0}, []Hook{HookFexit0, HookFexit0}, 0},
		{"fexit_neg_x2", []Hook{HookFexitNeg}, []Hook{HookFexitNeg, HookFexitNeg}, 0},
		{"fexit_pos_x2", []Hook{HookFexitPos}, []Hook{HookFexitPos, HookFexitPos}, 0},
		{"fexit0_est_then_est", []Hook{HookFexit0, HookEstablished},
			[]Hook{HookFexit0, HookEstablished, HookEstablished}, 0},
		{"fexit0_close_then_close", []Hook{HookFexit0, HookClose},
			[]Hook{HookFexit0, HookClose, HookClose}, 111},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o1, c1, _ := runProtocol(tt.single, tt.errno)
			o2, c2, _ := runProtocol(tt.double, tt.errno)
			if o1 != o2 {
				t.Errorf("outcome changed: single=%s, double=%s", o1, o2)
			}
			if c1 != c2 {
				t.Errorf("claims changed: single=%d, double=%d", c1, c2)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Unreachable-state documentation: at-most-one holds even without convergence
// ---------------------------------------------------------------------------

func TestUnreachableNonConvergenceDocumented(t *testing.T) {
	// FexitNeg + Established cannot co-occur on a real socket. The two
	// orderings produce different outcomes -- acceptable because the state
	// is unreachable. At-most-one claim holds in both orderings.

	t.Run("fexit_neg_then_established", func(t *testing.T) {
		outcome, claims, _ := runProtocol([]Hook{HookFexitNeg, HookEstablished}, 0)
		if outcome != SetupError {
			t.Errorf("got %s, want SetupError", outcome)
		}
		if claims != 1 {
			t.Errorf("got %d claims, want 1", claims)
		}
	})

	t.Run("established_then_fexit_neg", func(t *testing.T) {
		outcome, claims, _ := runProtocol([]Hook{HookEstablished, HookFexitNeg}, 0)
		if outcome != InternalInconsistency {
			t.Errorf("got %s, want InternalInconsistency", outcome)
		}
		if claims != 1 {
			t.Errorf("got %d claims, want 1", claims)
		}
	})
}

// ---------------------------------------------------------------------------
// Flag-level unit tests
// ---------------------------------------------------------------------------

func TestStateWordHasAndSet(t *testing.T) {
	var s StateWord
	if s.Has(FexitReady) {
		t.Error("zero state should not have FexitReady")
	}
	s.ApplyHook(HookFexit0)
	if !s.Has(FexitReady) {
		t.Error("should have FexitReady after HookFexit0")
	}
	if s.Has(FexitNegative) {
		t.Error("HookFexit0 should not set FexitNegative")
	}
}

func TestApplyHookSetsCorrectFlags(t *testing.T) {
	tests := []struct {
		hook  Hook
		flags []StateWord
	}{
		{HookFexit0, []StateWord{FexitReady}},
		{HookFexitNeg, []StateWord{FexitReady, FexitNegative}},
		{HookFexitPos, []StateWord{FexitReady, FexitPositive}},
		{HookEstablished, []StateWord{EstablishedReady}},
		{HookClose, []StateWord{CloseReady}},
	}
	for _, tt := range tests {
		t.Run(tt.hook.String(), func(t *testing.T) {
			var s StateWord
			s.ApplyHook(tt.hook)
			for _, f := range tt.flags {
				if !s.Has(f) {
					t.Errorf("missing expected flag 0x%x after %s", uint64(f), tt.hook)
				}
			}
			for _, ctrl := range []StateWord{OutcomeClaimed, OutcomeDone, DeleteClaimed} {
				if s.Has(ctrl) {
					t.Errorf("unexpected control flag 0x%x after %s", uint64(ctrl), tt.hook)
				}
			}
		})
	}
}

func TestTryClaimProtocol(t *testing.T) {
	var s StateWord
	s.ApplyHook(HookFexitNeg)

	if !s.TryClaim() {
		t.Error("first TryClaim should succeed")
	}
	if s.TryClaim() {
		t.Error("second TryClaim should fail")
	}
	if s.TryClaim() {
		t.Error("third TryClaim should fail")
	}
}

func TestStringers(t *testing.T) {
	for o := None; o <= InternalInconsistency; o++ {
		if o.String() == "" {
			t.Errorf("Outcome(%d).String() is empty", o)
		}
	}
	for h := HookFexit0; h <= HookClose; h++ {
		if h.String() == "" {
			t.Errorf("Hook(%d).String() is empty", h)
		}
	}
}
