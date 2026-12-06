package main

import "fmt"

// overheadSchemaVersion is the schema of the overhead and calibrate reports.
// Version 2 records invalid_reasons as objects (code, arm, cause, detail)
// instead of free-text strings. Version 3 adds the census settle
// (census_settle_ms) and the host clocksource, criu and AppArmor provenance.
// Version 4 counts skipped retransmit runs (recursion_misses_retransmit) as lost
// events in the event-loss fraction.
const overheadSchemaVersion = 4

// Reason causes: who is responsible for the arm or block being unusable.
const (
	causeAgent       = "agent"
	causeEnvironment = "environment"
	causeHarness     = "harness"
)

// Reason codes. Every reason an arm or block records carries one of these, so
// a failure can be traced to its cause by code rather than by message text.
const (
	codeSettleRead                  = "settle_read"
	codeSettleLimit                 = "settle_limit"
	codeTempDir                     = "temp_dir"
	codeFreeAddr                    = "free_addr"
	codeListener                    = "listener"
	codeLoadCreate                  = "load_create"
	codeWindowReadSystem            = "window_read_system"
	codeWindowReadSelf              = "window_read_self"
	codeWindowReadAgent             = "window_read_agent"
	codeTWEndRead                   = "tw_end_read"
	codeNotSaturated                = "not_saturated"
	codeDaemonStart                 = "daemon_start"
	codeDaemonIdentity              = "daemon_identity"
	codeAgentAppeared               = "agent_appeared"
	codeDrainError                  = "drain_error"
	codeDrainUnstable               = "drain_unstable"
	codePostMetrics                 = "post_metrics"
	codeVMStatusRead                = "vm_status_read"
	codeDaemonUncleanExit           = "daemon_unclean_exit"
	codeTreatmentCheckError         = "treatment_check_error"
	codeTreatmentCheckFailed        = "treatment_check_failed"
	codeLossCompute                 = "loss_compute"
	codeSystemCPU                   = "system_cpu"
	codeProcessCPU                  = "process_cpu"
	codeGeneratorCountsDecreased    = "generator_counts_decreased"
	codeGeneratorCountsInconsistent = "generator_counts_inconsistent"
	codeRateOffTarget               = "rate_off_target"
	codeDialErrors                  = "dial_errors"
	codeCPUUsPerSuccess             = "cpu_us_per_success"
	codeLoadNotDrained              = "load_not_drained"
	codeTWOverflow                  = "tw_overflow"
	// codeLossGateFailed is a loss-record check an on arm fails when the report
	// runs the loss gates over the recorded fields.
	codeLossGateFailed = "loss_gate_failed"
	// codeGateInputsMissing marks an arm that recorded no reason yet lacks a
	// field a block gate needs, so the gate could not be applied.
	codeGateInputsMissing = "gate_inputs_missing"

	// The agent rule mapper's codes (agent_gates.go). Each is also a registered
	// verdict reason of class agent_result.
	//
	// codeAgentResidual is R != 0: the exact conservation identity failed.
	codeAgentResidual = "agent_residual"
	// codeAgentImpossible is a counter or identity the design says cannot move.
	codeAgentImpossible = "agent_impossible"
	// codeAgentHarmUnlisted is a harm item that is not allowed in this input
	// kind: not on the pre-registered counted-harm list, or zero-gated in a
	// fixed-rate input.
	codeAgentHarmUnlisted = "agent_harm_unlisted"
	// codeGroundTruthMismatch is a generator ground-truth check that failed.
	codeGroundTruthMismatch = "ground_truth_mismatch"
	// codeAgentInputsMissing is a gate input that is absent or unusable.
	codeAgentInputsMissing = "agent_inputs_missing"
	// codeHostTCPRepair is a TCP_REPAIR connect on the bench host. The agent
	// leaves those untracked by design, and the protocol excludes CRIU and
	// TCP_REPAIR.
	codeHostTCPRepair = "host_tcp_repair"
)

// fixedReasonCauses maps each code whose cause does not depend on the arm.
var fixedReasonCauses = map[string]string{
	codeSettleRead:                  causeEnvironment,
	codeSettleLimit:                 causeEnvironment,
	codeTempDir:                     causeEnvironment,
	codeFreeAddr:                    causeEnvironment,
	codeListener:                    causeEnvironment,
	codeLoadCreate:                  causeEnvironment,
	codeWindowReadSystem:            causeEnvironment,
	codeWindowReadSelf:              causeEnvironment,
	codeTWEndRead:                   causeEnvironment,
	codeNotSaturated:                causeEnvironment,
	codeDaemonStart:                 causeAgent,
	codeDaemonIdentity:              causeAgent,
	codeWindowReadAgent:             causeAgent,
	codeAgentAppeared:               causeAgent,
	codeDrainError:                  causeAgent,
	codeDrainUnstable:               causeAgent,
	codePostMetrics:                 causeAgent,
	codeVMStatusRead:                causeAgent,
	codeDaemonUncleanExit:           causeAgent,
	codeTreatmentCheckError:         causeAgent,
	codeTreatmentCheckFailed:        causeAgent,
	codeLossCompute:                 causeAgent,
	codeLossGateFailed:              causeAgent,
	codeAgentResidual:               causeAgent,
	codeAgentImpossible:             causeAgent,
	codeAgentHarmUnlisted:           causeAgent,
	codeGroundTruthMismatch:         causeAgent,
	codeAgentInputsMissing:          causeAgent,
	codeHostTCPRepair:               causeAgent,
	codeSystemCPU:                   causeHarness,
	codeGateInputsMissing:           causeHarness,
	codeProcessCPU:                  causeHarness,
	codeGeneratorCountsDecreased:    causeHarness,
	codeGeneratorCountsInconsistent: causeHarness,
}

// sideDependentReasonCauses lists the codes that are the agent's fault when
// the arm has the agent and the environment's otherwise.
var sideDependentReasonCauses = map[string]bool{
	codeRateOffTarget:   true,
	codeDialErrors:      true,
	codeCPUUsPerSuccess: true,
	codeLoadNotDrained:  true,
	codeTWOverflow:      true,
}

// reasonCause returns who is responsible for a reason code. An unknown code is
// the harness's, so an unclassified failure is never treated as benign.
func reasonCause(code string, agentPresent bool) string {
	if sideDependentReasonCauses[code] {
		if agentPresent {
			return causeAgent
		}
		return causeEnvironment
	}
	if c, ok := fixedReasonCauses[code]; ok {
		return c
	}
	return causeHarness
}

// invalidReason is one reason an arm, and so its block, cannot be used.
type invalidReason struct {
	Code         string `json:"code"`
	Arm          string `json:"arm"`
	AgentPresent bool   `json:"agent_present"`
	Cause        string `json:"cause"`
	Detail       string `json:"detail"`
}

// newInvalidReason builds the reason for code against arm a.
func newInvalidReason(code string, a *armResult, format string, args ...any) invalidReason {
	return invalidReason{
		Code:         code,
		Arm:          a.Label,
		AgentPresent: a.AgentPresent,
		Cause:        reasonCause(code, a.AgentPresent),
		Detail:       fmt.Sprintf(format, args...),
	}
}

// String renders a reason for the block's human-readable summary.
func (r invalidReason) String() string {
	return fmt.Sprintf("arm %s: %s: %s", r.Arm, r.Code, r.Detail)
}
