package main

// The verdict reason registry. Every unpublishable reason in a verdict reads
// "<code>: <detail>", and every code is registered here with a class that says
// what kind of finding it is. A reason that does not parse as a registered code
// is an internal error, so a new, uncoded reason cannot slip into a verdict.
//
// Next to each reason string the verdict carries a structured record (code,
// class, role, detail) in the same order. The role names the input the reason
// came from, so a consumer can tell "too_few_valid_blocks" of a closed input
// from one of a fixed input without parsing the detail.

import (
	"fmt"
	"strings"
)

// Reason classes.
const (
	// classF reasons depend on the outcome: they fire because of how the numbers
	// came out, not because the run was defective.
	classF = "F"
	// classAnomaly reasons are results in a direction no cost of the agent can
	// produce. They are findings.
	classAnomaly = "anomaly"
	// classAgentResult reasons are about the agent's own loss and memory results.
	classAgentResult = "agent_result"
	// classE reasons can be replaced by a verdict that does not have them: they
	// say how the run was set up, not what it found.
	classE = "E"
	// classBlockFailure is an agent- or harness-caused failure in a block; the
	// verdict's block_failures lists each one.
	classBlockFailure = "block_failure"
	// classProtocol reasons are protocol violations and missing pre-registered
	// inputs.
	classProtocol = "protocol"
)

// roleVerdict is the role of a reason about the verdict as a whole rather than
// one input. The input roles are the role* constants.
const roleVerdict = "verdict"

// Reason codes first used by the verdict registry.
const (
	// codeAAExcludesZero is an A/A control whose CI excludes 0.
	codeAAExcludesZero = "aa_ci_excludes_zero"
	// codeOnArmGateFailed is a loss, treatment or drain gate an on arm of a used
	// block failed.
	codeOnArmGateFailed = "on_arm_gate_failed"
	// codeAllowDirty is --allow-dirty: the result is for local testing only.
	codeAllowDirty = "allow_dirty"
)

// reasonInfo is a registered code's class. FavorableOnly is set for the F codes
// that fire only on a favorable CPU verdict.
type reasonInfo struct {
	Class         string
	FavorableOnly bool
}

// verdictReasons registers every code a verdict's reason can carry. Loss codes
// are listed one by one: a prefix match would register a code nobody reviewed.
var verdictReasons = map[string]reasonInfo{
	// F. system_delta_below_agent_cpu fires on any verdict, favorable or not.
	reasonAAHalfWidth:        {classF, true},
	reasonSignFlip:           {classF, true},
	reasonSignFlipNA:         {classF, true},
	codeCrossoverDisagrees:   {classF, true},
	codeCrossoverUnavailable: {classF, true},
	reasonSystemBelowAgent:   {classF, false},

	reasonAnomalyNegativeCPU: {classAnomaly, false},
	reasonAnomalyPositiveTP:  {classAnomaly, false},

	// Agent results: the loss section, the memory section and the on-arm gates.
	codeLossRunMissing:      {classAgentResult, false},
	codeLossPointMissing:    {classAgentResult, false},
	codeLossPointAmbiguous:  {classAgentResult, false},
	codeLossUnexplained:     {classAgentResult, false},
	codeLossPointOffTarget:  {classAgentResult, false},
	codeLossRunRate:         {classAgentResult, false},
	codeLossRunDialErrors:   {classAgentResult, false},
	codeLossRunTWOverflow:   {classAgentResult, false},
	codeLossRunBPFStats:     {classAgentResult, false},
	codeLossToleranceNotSet: {classAgentResult, false},
	codeLossGateFailed:      {classAgentResult, false},
	codeMemoryRecordMissing: {classAgentResult, false},
	codeOnArmGateFailed:     {classAgentResult, false},
	// The agent rule mapper's codes: block reasons of an on arm and the loss
	// section's reasons (agent_gates.go).
	codeAgentResidual:       {classAgentResult, false},
	codeAgentImpossible:     {classAgentResult, false},
	codeAgentHarmUnlisted:   {classAgentResult, false},
	codeGroundTruthMismatch: {classAgentResult, false},
	codeAgentInputsMissing:  {classAgentResult, false},
	codeHostTCPRepair:       {classAgentResult, false},

	// E: a verdict that does not have these is possible without any new result.
	codeTooFewValidBlocks:        {classE, false},
	codeSysctlChanged:            {classE, false},
	codeTWBucketsBelowProtocol:   {classE, false},
	codeAAExcludesZero:           {classE, false},
	codeGateConstantsNotProtocol: {classE, false},
	codeCalibrationNoW:           {classE, false},

	codeAgentOrHarnessFailure: {classBlockFailure, false},

	// Protocol.
	codeLedgerMissing:             {classProtocol, false},
	codeLedgerPathNotDefault:      {classProtocol, false},
	codeLedgerMachineIDInvalid:    {classProtocol, false},
	codeRoleSpent:                 {classProtocol, false},
	codeRunWithoutEnd:             {classProtocol, false},
	codeOverlappingRuns:           {classProtocol, false},
	codeCalibrationOrder:          {classProtocol, false},
	codeBPFCostOrder:              {classProtocol, false},
	codeRoleNotReported:           {classProtocol, false},
	codeCalibrationMissing:        {classProtocol, false},
	codeBPFCostCalibrationMissing: {classProtocol, false},
	codeBPFCostCalibrationInvalid: {classProtocol, false},
	codeClosedWNotCalibrated:      {classProtocol, false},
	codeSeedExplicit:              {classProtocol, false},
	codeSeedMethodMismatch:        {classProtocol, false},
	codeSeedNotDerived:            {classProtocol, false},
	codeMachineIDInvalid:          {classProtocol, false},
	codeLoadNotScope:              {classProtocol, false},
	codeBudgetNotScope:            {classProtocol, false},
	codeBlockStatusImproved:       {classProtocol, false},
	codeAllowDirty:                {classProtocol, false},
	codeProtocolNotPinned:         {classProtocol, false},
	codeAnalyzerRevisionMismatch:  {classProtocol, false},
}

// reasonRoles are the roles a reason may carry.
var reasonRoles = map[string]bool{
	roleFixedOnOff: true, roleFixedAA: true, roleClosedOnOff: true, roleClosedAA: true,
	roleCalibration: true, roleLossRun: true, roleBPFCost: true, roleVerdict: true,
}

// parseReasonCode returns the code of a "<code>: <detail>" reason, or "" and
// false when it does not read that way.
func parseReasonCode(reason string) (code string, ok bool) {
	code, _, found := strings.Cut(reason, ":")
	if !found || code == "" || strings.ContainsAny(code, " \t") {
		return "", false
	}
	return code, true
}

// codedReason is one reason as a structured record. Detail is the text after
// "<code>: ".
type codedReason struct {
	Code   string `json:"code"`
	Class  string `json:"class"`
	Role   string `json:"role"`
	Detail string `json:"detail"`
}

// newCodedReason structures a reason string. An unparsable or unregistered code
// gets an empty class, which checkReasonList reports.
func newCodedReason(role, text string) codedReason {
	code, _ := parseReasonCode(text)
	detail := strings.TrimPrefix(strings.TrimPrefix(text, code+":"), " ")
	return codedReason{Code: code, Class: verdictReasons[code].Class, Role: role, Detail: detail}
}

// reasonList is a section's reasons: the strings, and the same reasons as
// structured records, index for index.
type reasonList struct {
	texts []string
	coded []codedReason
}

// add appends a reason; an empty text is no reason.
func (l *reasonList) add(role, text string) {
	if text == "" {
		return
	}
	l.texts = append(l.texts, text)
	l.coded = append(l.coded, newCodedReason(role, text))
}

// addAll appends every text under one role.
func (l *reasonList) addAll(role string, texts []string) {
	for _, t := range texts {
		l.add(role, t)
	}
}

// addList appends another list's reasons.
func (l *reasonList) addList(o reasonList) {
	l.texts = append(l.texts, o.texts...)
	l.coded = append(l.coded, o.coded...)
}

// strs returns the strings, never nil, for a JSON array.
func (l reasonList) strs() []string {
	if l.texts == nil {
		return []string{}
	}
	return l.texts
}

// codeds returns the structured records, never nil.
func (l reasonList) codeds() []codedReason {
	if l.coded == nil {
		return []codedReason{}
	}
	return l.coded
}

// codedFor structures texts that all came from one role.
func codedFor(role string, texts []string) []codedReason {
	out := make([]codedReason, 0, len(texts))
	for _, t := range texts {
		out = append(out, newCodedReason(role, t))
	}
	return out
}

// checkReasonList verifies one section: the structured records match the
// strings, every code is registered and every role is known. where names the
// section in the error.
func checkReasonList(where string, texts []string, coded []codedReason) error {
	if len(texts) != len(coded) {
		return fmt.Errorf("internal error: %s has %d reasons and %d structured records", where, len(texts), len(coded))
	}
	for i, t := range texts {
		code, ok := parseReasonCode(t)
		if !ok {
			return fmt.Errorf("internal error: %s reason %d does not read \"<code>: <detail>\": %q", where, i, t)
		}
		if _, known := verdictReasons[code]; !known {
			return fmt.Errorf("internal error: %s reason %d has the unregistered code %q: %q", where, i, code, t)
		}
		c := coded[i]
		if c.Code != code || c.Class != verdictReasons[code].Class {
			return fmt.Errorf("internal error: %s reason %d is structured as %+v, its text has code %q", where, i, c, code)
		}
		if !reasonRoles[c.Role] {
			return fmt.Errorf("internal error: %s reason %d (%s) has the unknown role %q", where, i, code, c.Role)
		}
	}
	return nil
}

// checkVerdictReasons runs checkReasonList over every section of a verdict.
func checkVerdictReasons(v overheadVerdict) error {
	if err := checkReasonList("verdict", v.Unpublishable, v.UnpublishableCoded); err != nil {
		return err
	}
	if err := checkReasonList("memory", v.Memory.Unpublishable, v.Memory.UnpublishableCoded); err != nil {
		return err
	}
	if err := checkReasonList("loss_at_fixed_load", v.Loss.Unpublishable, v.Loss.UnpublishableCoded); err != nil {
		return err
	}
	for _, h := range v.headlines() {
		if err := checkReasonList(h.Name, h.Unpublishable, h.UnpublishableCoded); err != nil {
			return err
		}
	}
	return nil
}

// blockFailure is an agent- or harness-caused reason in a block of an on-off or
// A/A input, as re-gated. Cause is the one this binary derives from the code.
type blockFailure struct {
	Role         string `json:"role"`
	Block        int    `json:"block"`
	Arm          string `json:"arm"`
	AgentPresent bool   `json:"agent_present"`
	Code         string `json:"code"`
	Cause        string `json:"cause"`
}
