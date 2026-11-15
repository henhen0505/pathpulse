package main

// overhead-report memory verdict. PROJECT_SCOPE.md budgets the agent at less
// than scopeMemoryMiB of RSS. The verdict is the largest VmHWM over every on
// arm of every block of the fixed and closed on-off reports, whatever the
// block's recomputed status: a failing block must not hide the worst
// high-water mark. Per-report memory (reportAnalysis.Memory) stays as a
// diagnostic over the used blocks.

import (
	"fmt"
)

// codeMemoryRecordMissing is an on arm that reached its window and recorded no
// VmHWM, or a verdict with no VmHWM at all.
const codeMemoryRecordMissing = "memory_record_missing"

// memoryFixedOnlyNote is recorded when no closed reports were given.
const memoryFixedOnlyNote = "fixed-load only"

// memoryArmRow is one on arm that recorded a VmHWM.
type memoryArmRow struct {
	Report     string `json:"report"`
	Block      int    `json:"block"`
	Status     string `json:"status"`
	VmHWMBytes uint64 `json:"vm_hwm_bytes"`
}

// memoryMissingRow is an on arm that reached its window without a VmHWM.
type memoryMissingRow struct {
	Report string `json:"report"`
	Block  int    `json:"block"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// memoryVerdict is the verdict's top-level memory section.
type memoryVerdict struct {
	VerdictCode   string             `json:"verdict_code"`
	VerdictText   string             `json:"verdict"`
	MaxVmHWMBytes uint64             `json:"max_vm_hwm_bytes"`
	BudgetBytes   uint64             `json:"budget_bytes"`
	Arms          []memoryArmRow     `json:"arms"`
	Missing       []memoryMissingRow `json:"arms_without_vm_hwm"`
	Notes         []string           `json:"notes"`
	Publishable   bool               `json:"publishable"`
	Unpublishable []string           `json:"unpublishable_reasons"`
	// UnpublishableCoded is Unpublishable as structured records, in the same order.
	UnpublishableCoded []codedReason `json:"unpublishable_coded"`
}

// memoryVerdictFor judges the on-off inputs, which are re-gated: each block
// carries its recomputed status. withinBudget is max VmHWM strictly below the
// budget.
func memoryVerdictFor(onoffs []roleInput) memoryVerdict {
	m := memoryVerdict{
		BudgetBytes: memoryTargetBytes,
		Arms:        []memoryArmRow{}, Missing: []memoryMissingRow{}, Notes: []string{}, Unpublishable: []string{}, UnpublishableCoded: []codedReason{},
	}
	closed := false
	for _, r := range onoffs {
		if r.Role == roleClosedOnOff {
			closed = true
		}
		for _, b := range r.In.Rep.Blocks {
			for _, a := range b.Arms {
				if !a.AgentPresent {
					continue
				}
				switch {
				case a.Agent != nil && a.Agent.VmHWMBytes > 0:
					m.Arms = append(m.Arms, memoryArmRow{r.Role, b.Index, b.Status, a.Agent.VmHWMBytes})
					m.MaxVmHWMBytes = max(m.MaxVmHWMBytes, a.Agent.VmHWMBytes)
				case a.System != nil && a.WindowSeconds > 0:
					detail := "vm_hwm_bytes is 0"
					if a.Agent == nil {
						detail = "no agent record"
					}
					m.Missing = append(m.Missing, memoryMissingRow{r.Role, b.Index, b.Status, detail})
				}
			}
		}
	}
	add := func(role, text string) {
		m.Unpublishable = append(m.Unpublishable, text)
		m.UnpublishableCoded = append(m.UnpublishableCoded, newCodedReason(role, text))
	}
	for _, x := range m.Missing {
		add(x.Report, fmt.Sprintf("%s: %s block %d (%s): on arm reached its window but recorded no VmHWM (%s)", codeMemoryRecordMissing, x.Report, x.Block, x.Status, x.Detail))
	}
	if len(m.Arms) == 0 {
		add(roleVerdict, codeMemoryRecordMissing+": no on arm recorded a VmHWM")
	}
	if !closed {
		m.Notes = append(m.Notes, memoryFixedOnlyNote)
	}
	if m.MaxVmHWMBytes < memoryTargetBytes {
		m.VerdictCode = verdictWithin
	} else {
		m.VerdictCode = verdictExceeds
	}
	m.VerdictText = fmt.Sprintf("max VmHWM %.2f MiB over %d on arms (all blocks, any status), budget less than %d MiB: %s", mib(m.MaxVmHWMBytes), len(m.Arms), scopeMemoryMiB, m.VerdictCode)
	m.Publishable = len(m.Unpublishable) == 0
	return m
}
