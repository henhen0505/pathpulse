package classify

// StateWord is a 64-bit atomic state word mirroring the BPF state_word from
// ADR 0003. All eight bits, including the fexit return-value polarity, are
// ORed into this same word on both sides (see connect.bpf.c's
// PATHPULSE_FLAG_* defines).
type StateWord uint64

const (
	FexitReady       StateWord = 1 << iota // fexit hook completed
	EstablishedReady                       // SYN_SENT -> ESTABLISHED observed
	CloseReady                             // pre-establishment TCP_CLOSE observed
	OutcomeClaimed                         // one hook has won emission rights
	OutcomeDone                            // emission or deliberate drop completed
	DeleteClaimed                          // prevents double map deletion
	FexitNegative                          // fexit returned negative
	FexitPositive                          // fexit returned positive
)

type Outcome int

const (
	None Outcome = iota
	Established
	SetupError
	CloseError
	UnknownCanceled
	InternalInconsistency
)

func (o Outcome) String() string {
	return [...]string{
		"None", "Established", "SetupError",
		"CloseError", "UnknownCanceled", "InternalInconsistency",
	}[o]
}

type Hook int

const (
	HookFexit0      Hook = iota // fexit returned 0 (initiation accepted)
	HookFexitNeg                // fexit returned negative (immediate setup error)
	HookFexitPos                // fexit returned positive (unexpected)
	HookEstablished             // SYN_SENT -> ESTABLISHED
	HookClose                   // pre-establishment TCP_CLOSE
)

func (h Hook) String() string {
	return [...]string{
		"Fexit0", "FexitNeg", "FexitPos", "Established", "Close",
	}[h]
}

func (s StateWord) Has(flag StateWord) bool {
	return s&flag != 0
}

func (s *StateWord) ApplyHook(hook Hook) StateWord {
	switch hook {
	case HookFexit0:
		*s |= FexitReady
	case HookFexitNeg:
		*s |= FexitReady | FexitNegative
	case HookFexitPos:
		*s |= FexitReady | FexitPositive
	case HookEstablished:
		*s |= EstablishedReady
	case HookClose:
		*s |= CloseReady
	}
	return *s
}

// Classify implements the ADR 0003 classifier table. It returns the terminal
// outcome for the given state, or None if more observations are needed.
// The errno parameter disambiguates close_error (errno > 0) from
// unknown_canceled (errno == 0) when both FexitReady and CloseReady are set.
func Classify(state StateWord, errno uint32) Outcome {
	if !state.Has(FexitReady) {
		return None
	}
	if state.Has(FexitPositive) {
		return InternalInconsistency
	}
	if state.Has(FexitNegative) {
		if state.Has(EstablishedReady) {
			return InternalInconsistency
		}
		return SetupError
	}
	if state.Has(EstablishedReady) {
		return Established
	}
	if state.Has(CloseReady) {
		if errno > 0 {
			return CloseError
		}
		return UnknownCanceled
	}
	return None
}

func (s *StateWord) TryClaim() bool {
	if s.Has(OutcomeClaimed) {
		return false
	}
	*s |= OutcomeClaimed
	return true
}

func (s *StateWord) MarkDone() {
	*s |= OutcomeDone
}

func (s *StateWord) TryDelete() bool {
	if s.Has(DeleteClaimed) {
		return false
	}
	*s |= DeleteClaimed
	return true
}
