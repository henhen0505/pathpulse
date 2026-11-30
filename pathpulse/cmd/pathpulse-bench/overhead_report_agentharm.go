package main

// The saturation characterization. The claim rule lets counted harm
// (stale_outcome_lost, established_inferred, capacity insert_fail e2big, ring
// drops, dead entries that never claimed an outcome) stand in closed-load and
// excluded inputs, on one condition: it is published in the same document, with
// per-connection rates, for every block and every repeat. agentHarmFor builds
// that table for the verdict.
//
// Every on arm of every on-off input and every repeat of the loss run is a row,
// whatever its status, so a block the gates dropped still shows what the agent
// did in it. A row's kind is the one the rules judged it under, so what counted
// as harm there is what the row lists.

import "fmt"

// agentHarmRow is one on arm or loss repeat.
type agentHarmRow struct {
	Role   string `json:"role"`
	Where  string `json:"where"`
	Status string `json:"status"`
	Kind   string `json:"kind"`
	// Connections is F, the AF_INET connects the hook saw over the bracket; nil
	// when exact accounting could not be formed.
	Connections *int64 `json:"connections"`
	// Counted is the counted harm, Reported the events that are reported only.
	Counted  []agentMeasure `json:"counted_harm"`
	Reported []agentMeasure `json:"reported"`
	// PerConnection is each counted measure over Connections; absent without it.
	PerConnection map[string]float64 `json:"per_connection"`
	// BlockingCodes are the codes of the findings that block under Kind.
	BlockingCodes []string `json:"blocking_codes"`
}

// harmRow builds a row from a mapper result.
func harmRow(role, where, status string, g agentGateResult) agentHarmRow {
	row := agentHarmRow{
		Role: role, Where: where, Status: status, Kind: g.Kind, Connections: g.connections(),
		Counted: g.Counted, Reported: g.Reported, PerConnection: map[string]float64{}, BlockingCodes: []string{},
	}
	if row.Counted == nil {
		row.Counted = []agentMeasure{}
	}
	if row.Reported == nil {
		row.Reported = []agentMeasure{}
	}
	if row.Connections != nil && *row.Connections > 0 {
		for _, m := range g.Counted {
			row.PerConnection[m.Item] = float64(m.N) / float64(*row.Connections)
		}
	}
	codes, _ := g.findingsByCode()
	row.BlockingCodes = append(row.BlockingCodes, codes...)
	return row
}

// blockKindForHarm is the kind the re-gate judged block b under: a closed-load
// block is closed; a fixed-rate block that is valid on every count the agent
// rules did not add is the claim input; anything else is excluded.
func blockKindForHarm(b overheadBlock, load loadSpec, stealLimitPct float64) string {
	var kept []invalidReason
	for _, r := range b.InvalidReasons {
		switch r.Code {
		case codeAgentResidual, codeAgentImpossible, codeAgentHarmUnlisted, codeGroundTruthMismatch, codeAgentInputsMissing, codeHostTCPRepair:
			continue
		}
		kept = append(kept, r)
	}
	if status, _ := classifyReasons(kept, b.Arms, stealLimitPct); status != blockValid {
		return kindExcludedBlock
	}
	if load.Kind == loadClosed {
		return kindClosedBlock
	}
	return kindFixedBlock
}

// agentHarmFor lists the rows of the re-gated on-off inputs and the loss run.
func agentHarmFor(onoffs []roleInput, loss *lossRunInput) []agentHarmRow {
	rows := []agentHarmRow{}
	for _, r := range onoffs {
		load, err := parseLoadSpec(r.In.Rep.Load)
		if err != nil {
			continue // regating refused an unparsable load
		}
		for _, b := range r.In.Rep.Blocks {
			for i := range b.Arms {
				a := &b.Arms[i]
				if a.Agent == nil {
					continue
				}
				kind := blockKindForHarm(b, load, protocolStealLimitPct)
				g := agentGateReasons(kind, agentRecordForArm(a.Agent, a.GroundTruthCPU))
				rows = append(rows, harmRow(r.Role, fmt.Sprintf("block %d arm %s", b.Index, a.Label), b.Status, g))
			}
		}
	}
	if loss != nil {
		for _, p := range loss.Rep.Points {
			for _, run := range p.Runs {
				g := agentGateReasons(kindLossRun, agentRecordForRepeat(run))
				rows = append(rows, harmRow(roleLossRun, fmt.Sprintf("rate %d repeat %d", p.TargetRatePerSec, run.RunIndex), "repeat", g))
			}
		}
	}
	return rows
}
