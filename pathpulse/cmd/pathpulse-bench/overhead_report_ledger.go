package main

// overhead-report run-ledger checks. Every input names the run that wrote it
// (run_id) and the ledger that run was recorded in; the ledger, copied off the
// machine, is the only record of the runs that were NOT given. The checks make
// a result unpublishable when another run of the same role made progress, when
// a run of the role vanished without an end line, when two runs overlap, or
// when the calibration did not come first.
//
// Matching is on run_id plus the sha256 of the input's bytes, never on path.
// Order is line position in the ledger; timestamps are wall clock and are used
// only to find overlapping runs.
//
// Refusals: a ledger with no valid header or with corrupt lines, a ledger id
// that is not every input's, and an input that is not in the ledger as a
// complete run with its hash. Everything else is an unpublishable reason,
// worded "<code>: <detail>".

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// roleLedger is the ledger's role in the verdict.
const roleLedger = "ledger"

// roleLossRun is the role of a rate-sweep run with a loss tolerance set: the
// observer-on run behind the loss claim.
const roleLossRun = "loss-run"

// Unpublishable reason codes owned by this file.
const (
	codeLedgerMissing          = "ledger_missing"
	codeLedgerPathNotDefault   = "ledger_path_not_default"
	codeLedgerMachineIDInvalid = "ledger_machine_id_invalid"
	codeRoleSpent              = "role_spent"
	codeRunWithoutEnd          = "run_without_end"
	codeOverlappingRuns        = "overlapping_runs"
	codeCalibrationOrder       = "calibration_order"
	codeBPFCostOrder           = "bpf_cost_order"
	codeRoleNotReported        = "role_not_reported"
)

// maxListedLedgerFindings bounds how many findings of one kind are listed.
const maxListedLedgerFindings = 5

// ledgerLine is one parsed start or end line. Pos is its line position in the
// file; the header is position 0.
type ledgerLine struct {
	Pos  int
	Time time.Time
}

// ledgerLineInfo is what the overlap checks need of one line: when it was written
// and on which boot (the header has none).
type ledgerLineInfo struct {
	Time   time.Time
	BootID string
}

// ledgerRunRecord is one run: its start line and, when it has one, its end.
type ledgerRunRecord struct {
	Start     *ledgerStart
	StartLine ledgerLine
	End       *ledgerEnd
	EndLine   ledgerLine
}

// ledgerInput is a loaded run ledger.
type ledgerInput struct {
	Path string
	// Raw is the exact bytes parsed; the verdict hashes them.
	Raw    []byte
	Header ledgerHeader
	// Runs are in start-line order.
	Runs []*ledgerRunRecord
	// Lines describes the line at each position, header first.
	Lines []ledgerLineInfo
}

func (l ledgerInput) run(id string) *ledgerRunRecord {
	for _, r := range l.Runs {
		if r.Start.RunID == id {
			return r
		}
	}
	return nil
}

// loadLedgerInput reads and parses a ledger file.
func loadLedgerInput(path string) (ledgerInput, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ledgerInput{}, fmt.Errorf("read ledger %s: %w", path, err)
	}
	l, err := parseLedger(raw)
	if err != nil {
		return ledgerInput{}, fmt.Errorf("ledger %s: %w; refusing to use it", path, err)
	}
	l.Path = path
	return l, nil
}

// parseLedger parses raw as a ledger. The header must be valid (type, a 32-hex
// ledger id, a created_at time) but its machine id is judged by checkLedger, so
// an unavailable one is an unpublishable reason and not a parse failure.
func parseLedger(raw []byte) (ledgerInput, error) {
	l := ledgerInput{Raw: raw}
	if len(raw) == 0 {
		return l, fmt.Errorf("the file is empty: no header line")
	}
	for pos, line := range bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n")) {
		if pos == 0 {
			if err := json.Unmarshal(line, &l.Header); err != nil {
				return l, fmt.Errorf("first line is not a valid header: %w", err)
			}
			switch {
			case l.Header.Type != ledgerTypeHeader:
				return l, fmt.Errorf("first line has type %q, want %q", l.Header.Type, ledgerTypeHeader)
			case !ledgerIDPattern.MatchString(l.Header.LedgerID):
				return l, fmt.Errorf("header ledger_id %q is not 32 hex characters", l.Header.LedgerID)
			}
			t, err := time.Parse(time.RFC3339Nano, l.Header.CreatedAt)
			if err != nil {
				return l, fmt.Errorf("header created_at: %w", err)
			}
			l.Lines = append(l.Lines, ledgerLineInfo{Time: t})
			continue
		}
		var probe struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(line, &probe); err != nil {
			return l, fmt.Errorf("line %d is not valid JSON: %w", pos, err)
		}
		switch probe.Type {
		case ledgerTypeStart:
			var s ledgerStart
			if err := json.Unmarshal(line, &s); err != nil {
				return l, fmt.Errorf("line %d: %w", pos, err)
			}
			t, err := checkLedgerLine(l.Header, pos, s.RunID, s.LedgerID, s.Time)
			if err != nil {
				return l, err
			}
			if l.run(s.RunID) != nil {
				return l, fmt.Errorf("line %d: a second start line for run %s", pos, s.RunID)
			}
			l.Runs = append(l.Runs, &ledgerRunRecord{Start: &s, StartLine: ledgerLine{pos, t}})
			l.Lines = append(l.Lines, ledgerLineInfo{Time: t, BootID: s.BootID})
		case ledgerTypeEnd:
			var e ledgerEnd
			if err := json.Unmarshal(line, &e); err != nil {
				return l, fmt.Errorf("line %d: %w", pos, err)
			}
			t, err := checkLedgerLine(l.Header, pos, e.RunID, e.LedgerID, e.Time)
			if err != nil {
				return l, err
			}
			r := l.run(e.RunID)
			switch {
			case r == nil:
				return l, fmt.Errorf("line %d: an end line for run %s, which has no earlier start line", pos, e.RunID)
			case r.End != nil:
				return l, fmt.Errorf("line %d: a second end line for run %s", pos, e.RunID)
			}
			r.End, r.EndLine = &e, ledgerLine{pos, t}
			l.Lines = append(l.Lines, ledgerLineInfo{Time: t, BootID: e.BootID})
		default:
			return l, fmt.Errorf("line %d has type %q, want %q or %q", pos, probe.Type, ledgerTypeStart, ledgerTypeEnd)
		}
	}
	return l, nil
}

// checkLedgerLine validates the fields every start and end line shares.
func checkLedgerLine(h ledgerHeader, pos int, runID, ledgerID, ts string) (time.Time, error) {
	if runID == "" {
		return time.Time{}, fmt.Errorf("line %d has no run_id", pos)
	}
	if ledgerID != h.LedgerID {
		return time.Time{}, fmt.Errorf("line %d has ledger_id %q, the header's is %q", pos, ledgerID, h.LedgerID)
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return time.Time{}, fmt.Errorf("line %d time: %w", pos, err)
	}
	return t, nil
}

// ledgerSubject is one input to check against the ledger. Subcommand, Mode and
// Load, when set, are what the input's report says it ran; they must match the
// start line.
type ledgerSubject struct {
	Role      string
	Path      string
	Raw       []byte
	Ref       LedgerRef
	MachineID string

	Subcommand, Mode, Load string
	// Blocks and Seed, when set, are the requested block count and seed the
	// report records; the start line must say the same.
	Blocks *int
	Seed   *uint64
}

// ledgerSubjectFor describes an overhead (or calibrate) input.
func ledgerSubjectFor(role string, in overheadInput) ledgerSubject {
	s := ledgerSubject{
		Role: role, Path: in.Path, Raw: in.Raw, Ref: in.Rep.LedgerRef,
		MachineID:  in.Rep.Provenance.Host.MachineID,
		Subcommand: "overhead", Mode: in.Rep.OverheadMode, Load: in.Rep.Load,
	}
	if m := in.Rep.OverheadMode; m == overheadOnOff || m == overheadAA {
		blocks, seed := in.Rep.Requested, in.Rep.Seed
		s.Blocks, s.Seed = &blocks, &seed
	}
	return s
}

func isCalibrateStart(s *ledgerStart) bool {
	return s.Subcommand == "overhead" && s.Mode == overheadCalibrate
}

func isClosedOnOffStart(s *ledgerStart) bool {
	return s.Subcommand == "overhead" && s.Mode == overheadOnOff && strings.HasPrefix(s.Load, loadClosed+":")
}

// rateSweepRole is the claim role of a rate-sweep start line, or "" for any
// other run. A rate-sweep with a loss tolerance set is the loss run, and one
// marked as the cost calibration is that role, whatever their rates.
func rateSweepRole(s *ledgerStart) string {
	switch {
	case s.Subcommand != "rate-sweep":
		return ""
	case s.CostCalibration:
		return roleBPFCost
	case s.LossTolerance != nil:
		return roleLossRun
	}
	return ""
}

// ledgerRoleKey is a run's role: (subcommand, mode, load), or the rate-sweep
// claim role when it has one.
func ledgerRoleKey(s *ledgerStart) string {
	if role := rateSweepRole(s); role != "" {
		return role
	}
	return strings.Join([]string{s.Subcommand, s.Mode, s.Load}, "|")
}

// sameLedgerRole reports whether run s is in the role of subject start c. A
// calibrate run is in every other calibrate run's role whatever its worker
// list: a killed calibrate is a hidden run of any of them.
func sameLedgerRole(c, s *ledgerStart) bool {
	if isCalibrateStart(c) {
		return isCalibrateStart(s)
	}
	return ledgerRoleKey(c) == ledgerRoleKey(s)
}

// ledgerProgress reports whether an ended run recorded progress: a block, or
// for a rate-sweep a repeat (or point), completed.
func ledgerProgress(s *ledgerStart, e *ledgerEnd) bool {
	atLeastOne := func(n *int) bool { return n != nil && *n >= 1 }
	if s.Subcommand == "rate-sweep" {
		return atLeastOne(e.RunsCompleted) || atLeastOne(e.PointsCompleted)
	}
	return atLeastOne(e.BlocksCompleted)
}

func intPtrText(n *int) string {
	if n == nil {
		return "none"
	}
	return fmt.Sprint(*n)
}

// capped joins findings, listing at most maxListedLedgerFindings.
func capped(findings []string) string {
	if len(findings) <= maxListedLedgerFindings {
		return strings.Join(findings, "; ")
	}
	return fmt.Sprintf("%s; and %d more", strings.Join(findings[:maxListedLedgerFindings], "; "), len(findings)-maxListedLedgerFindings)
}

// ledgerFindings is the result of checking a ledger against the inputs.
type ledgerFindings struct {
	Refusals      []string
	Unpublishable []string
	// Roles is the role of each Unpublishable reason, index for index: the
	// subject's role when the finding is about one input, else roleVerdict.
	Roles []string
}

func (f *ledgerFindings) refuse(format string, args ...any) {
	f.Refusals = append(f.Refusals, fmt.Sprintf(format, args...))
}

// unpublishable records a finding about the ledger or the verdict as a whole.
func (f *ledgerFindings) unpublishable(code, format string, args ...any) {
	f.unpublishableFor(roleVerdict, code, format, args...)
}

// unpublishableFor records a finding about the input with the given role.
func (f *ledgerFindings) unpublishableFor(role, code, format string, args ...any) {
	f.Unpublishable = append(f.Unpublishable, code+": "+fmt.Sprintf(format, args...))
	f.Roles = append(f.Roles, role)
}

// ledgerRecord is the ledger's entry in the verdict: the hash of its bytes.
func ledgerRecord(l ledgerInput) inputRecord {
	sum := sha256.Sum256(l.Raw)
	return inputRecord{Role: roleLedger, Path: l.Path, SHA256: hex.EncodeToString(sum[:]), Bytes: len(l.Raw)}
}

// checkLedger runs every ledger check for subjects. The first subject's machine
// id is the one the others were already checked equal to.
func checkLedger(l ledgerInput, subjects []ledgerSubject) ledgerFindings {
	var f ledgerFindings
	if len(subjects) == 0 {
		return f
	}
	for _, s := range subjects {
		if s.Ref.LedgerID != l.Header.LedgerID {
			f.refuse("%s: recorded ledger_id %q differs from the ledger's %q: this is not the ledger the run wrote to", s.Path, s.Ref.LedgerID, l.Header.LedgerID)
		}
		if s.Ref.LedgerPath != defaultLedgerPath {
			f.unpublishableFor(s.Role, codeLedgerPathNotDefault, "%s recorded ledger_path %q, not the default %q: a run elsewhere leaves no trace in the machine's ledger", s.Path, s.Ref.LedgerPath, defaultLedgerPath)
		}
	}
	checkLedgerMachineIDs(&f, l, subjects[0].MachineID)

	matched := make(map[string]*ledgerRunRecord, len(subjects))
	byRun := map[string]string{}
	for _, s := range subjects {
		rec := matchLedgerRun(&f, l, s, byRun)
		if rec != nil {
			matched[s.Role] = rec
		}
	}
	for _, s := range subjects {
		if rec := matched[s.Role]; rec != nil {
			checkLedgerRole(&f, l, s, rec)
		}
	}
	checkRolesReported(&f, l, matched)
	checkLedgerOverlap(&f, l)
	checkCalibrationOrder(&f, l, subjects, matched)
	checkBPFCostOrder(&f, l)
	return f
}

// checkLedgerMachineIDs reports every machine id in the ledger that is
// unavailable, of the wrong shape, or not the inputs'.
func checkLedgerMachineIDs(f *ledgerFindings, l ledgerInput, want string) {
	var bad []string
	check := func(where, id string) {
		switch {
		case !machineIDPattern.MatchString(id):
			bad = append(bad, fmt.Sprintf("%s machine_id %q is unavailable or not %s", where, id, machineIDPattern))
		case id != want:
			bad = append(bad, fmt.Sprintf("%s machine_id %q differs from the inputs' %q", where, id, want))
		}
	}
	check("header", l.Header.MachineID)
	for _, r := range l.Runs {
		check(fmt.Sprintf("line %d (start of run %s)", r.StartLine.Pos, r.Start.RunID), r.Start.MachineID)
		if r.End != nil {
			check(fmt.Sprintf("line %d (end of run %s)", r.EndLine.Pos, r.Start.RunID), r.End.MachineID)
		}
	}
	if len(bad) > 0 {
		f.unpublishable(codeLedgerMachineIDInvalid, "%d machine id problem(s) in the ledger: %s", len(bad), capped(bad))
	}
}

// matchLedgerRun finds the subject's run in the ledger by run_id and checks it
// ended complete with the subject's hash. A miss is a refusal. byRun records
// which subject claimed which run, so one run cannot back two inputs.
func matchLedgerRun(f *ledgerFindings, l ledgerInput, s ledgerSubject, byRun map[string]string) *ledgerRunRecord {
	notFound := func(why string, args ...any) *ledgerRunRecord {
		f.refuse("%s: input not found in the ledger as a complete run: %s", s.Path, fmt.Sprintf(why, args...))
		return nil
	}
	rec := l.run(s.Ref.RunID)
	switch {
	case s.Ref.RunID == "":
		return notFound("the report records no run_id")
	case rec == nil:
		return notFound("no start line for run_id %s", s.Ref.RunID)
	case rec.End == nil:
		return notFound("run %s has a start line and no end line", s.Ref.RunID)
	case rec.End.Status != endComplete:
		return notFound("run %s ended %q, not %q", s.Ref.RunID, rec.End.Status, endComplete)
	}
	sum := sha256.Sum256(s.Raw)
	if got := hex.EncodeToString(sum[:]); rec.End.SHA256 != got {
		return notFound("run %s ended with sha256 %q, the input's bytes hash to %s", s.Ref.RunID, rec.End.SHA256, got)
	}
	if other, ok := byRun[s.Ref.RunID]; ok {
		return notFound("run %s is also the run of %s", s.Ref.RunID, other)
	}
	byRun[s.Ref.RunID] = s.Path
	st := rec.Start
	for _, c := range []struct{ name, got, want string }{
		{"subcommand", st.Subcommand, s.Subcommand}, {"mode", st.Mode, s.Mode}, {"load", st.Load, s.Load},
	} {
		if c.want != "" && c.got != c.want {
			return notFound("run %s started with %s %q, the report says %q", s.Ref.RunID, c.name, c.got, c.want)
		}
	}
	if s.Blocks != nil && (st.Blocks == nil || *st.Blocks != *s.Blocks) {
		return notFound("run %s started with blocks %s, the report requested %d", s.Ref.RunID, intPtrText(st.Blocks), *s.Blocks)
	}
	if s.Seed != nil && (st.Seed == nil || *st.Seed != *s.Seed) {
		got := "none"
		if st.Seed != nil {
			got = fmt.Sprint(*st.Seed)
		}
		return notFound("run %s started with seed %s, the report's seed is %d", s.Ref.RunID, got, *s.Seed)
	}
	return rec
}

// checkLedgerRole applies the spent and hidden-run rules to subject s, whose
// own run is rec, over every run on the ledger. A calibrate run is exempt from
// both: it runs off arms only, so a rerun cannot select on the agent's effect
// and a killed one hides nothing. Calibrate runs still count for overlap.
func checkLedgerRole(f *ledgerFindings, l ledgerInput, s ledgerSubject, rec *ledgerRunRecord) {
	role := ledgerRoleKey(rec.Start)
	for _, o := range l.Runs {
		if o == rec || !sameLedgerRole(rec.Start, o.Start) || isCalibrateStart(o.Start) {
			continue
		}
		switch {
		case o.End == nil:
			f.unpublishableFor(s.Role, codeRunWithoutEnd, "%s (%s): run %s of the same role started at line %d and never ended; a run that was killed or lost is a hidden run", s.Path, role, o.Start.RunID, o.StartLine.Pos)
		case ledgerProgress(o.Start, o.End):
			f.unpublishableFor(s.Role, codeRoleSpent, "%s (%s): the role was already spent by run %s (line %d, ended %q after recording progress); reruns of a role that recorded a block are not allowed", s.Path, role, o.Start.RunID, o.StartLine.Pos, o.End.Status)
		}
	}
}

// reportedRole is the optional claim role family of a run: the closed-load
// on-off and A/A runs, the loss run and the cost calibration, or "" for any
// other run (calibrate, reconcile and the like). The family ignores the worker
// count: a run at another W is as much a result as the given one. The fixed-load
// on-off and A/A roles are required inputs, so a second progress-bearing run of
// one is a spent role (role_spent), never an unreported one.
func reportedRole(s *ledgerStart) string {
	if role := rateSweepRole(s); role != "" {
		return role
	}
	if s.Subcommand != "overhead" {
		return ""
	}
	closed := strings.HasPrefix(s.Load, loadClosed+":")
	switch {
	case s.Mode == overheadOnOff && closed:
		return roleClosedOnOff
	case s.Mode == overheadAA && closed:
		return roleClosedAA
	}
	return ""
}

// checkRolesReported flags a run of a claim role that ended with progress and
// is not one of the verdict's inputs: its result exists and the verdict leaves
// it out, so the reported results could have been picked. A run in the role of
// a given input is the spent-role finding's, not repeated here.
func checkRolesReported(f *ledgerFindings, l ledgerInput, matched map[string]*ledgerRunRecord) {
	given := map[string]bool{}
	givenRole := map[string]bool{}
	for _, rec := range matched {
		given[rec.Start.RunID] = true
		givenRole[ledgerRoleKey(rec.Start)] = true
	}
	var found []string
	for _, r := range l.Runs {
		role := reportedRole(r.Start)
		if role == "" || given[r.Start.RunID] || givenRole[ledgerRoleKey(r.Start)] {
			continue
		}
		// A start with no end line is reportable too: it may have died after
		// recording a result, and the role is spent either way.
		ended := "no end line"
		if r.End != nil {
			if !ledgerProgress(r.Start, r.End) {
				continue
			}
			ended = fmt.Sprintf("ended %q", r.End.Status)
		}
		found = append(found, fmt.Sprintf("run %s (%s, load %q, line %d, %s)", r.Start.RunID, role, r.Start.Load, r.StartLine.Pos, ended))
	}
	if len(found) > 0 {
		f.unpublishable(codeRoleNotReported, "%d run(s) of a claim role recorded progress and are not among the verdict's inputs: %s", len(found), capped(found))
	}
}

// ledgerForever is the end of a run's interval when nothing shows it stopped.
var ledgerForever = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)

// ledgerInterval is a run's [start, end] on the wall clock. A run with no end
// line is open until the first later line written on a different boot, which
// proves it died, and forever if there is none.
type ledgerInterval struct {
	run        *ledgerRunRecord
	start, end time.Time
	// endPos is the line position after the run's last line: its end line, or for
	// an unended run the first later line of another boot (len(Lines) if none).
	endPos int
}

// ledgerOpenUntil is the position of the first line after run r's start that was
// written on another boot, or len(Lines).
func ledgerOpenUntil(l ledgerInput, r *ledgerRunRecord) int {
	for pos := r.StartLine.Pos + 1; pos < len(l.Lines); pos++ {
		if l.Lines[pos].BootID != r.Start.BootID {
			return pos
		}
	}
	return len(l.Lines)
}

func ledgerIntervals(f *ledgerFindings, l ledgerInput) []ledgerInterval {
	var out []ledgerInterval
	for _, r := range l.Runs {
		iv := ledgerInterval{run: r, start: r.StartLine.Time}
		if r.End != nil {
			iv.end, iv.endPos = r.EndLine.Time, r.EndLine.Pos
		} else {
			iv.endPos = ledgerOpenUntil(l, r)
			iv.end = ledgerForever
			if iv.endPos < len(l.Lines) {
				iv.end = l.Lines[iv.endPos].Time
			}
		}
		if iv.end.Before(iv.start) {
			f.refuse("run %s ends at %s, before it starts at %s: the ledger clock stepped back, so run overlap cannot be judged", r.Start.RunID, iv.end.Format(time.RFC3339Nano), iv.start.Format(time.RFC3339Nano))
			continue
		}
		out = append(out, iv)
	}
	return out
}

// checkLedgerOverlap flags any two runs that overlap: a concurrent run
// contaminates the CPU numbers. Two tests, either of which counts:
//   - line position: a start line positioned inside another run's lines (after
//     its start and before its end, or after an unended run on the same boot).
//     The ledger is append-only, so position is real-time order and needs no
//     clock;
//   - wall clock: the intervals overlap. Touching endpoints do not overlap.
func checkLedgerOverlap(f *ledgerFindings, l ledgerInput) {
	ivs := ledgerIntervals(f, l)
	span := func(iv ledgerInterval) string {
		if iv.run.End == nil {
			return fmt.Sprintf("from line %d, no end line", iv.run.StartLine.Pos)
		}
		return fmt.Sprintf("lines %d to %d", iv.run.StartLine.Pos, iv.run.EndLine.Pos)
	}
	var found []string
	for i := range ivs {
		for j := i + 1; j < len(ivs); j++ {
			a, b := ivs[i], ivs[j]
			byLine := (b.run.StartLine.Pos > a.run.StartLine.Pos && b.run.StartLine.Pos < a.endPos) ||
				(a.run.StartLine.Pos > b.run.StartLine.Pos && a.run.StartLine.Pos < b.endPos)
			byClock := a.start.Before(b.end) && b.start.Before(a.end)
			if !byLine && !byClock {
				continue
			}
			found = append(found, fmt.Sprintf("run %s (%s) and run %s (%s)", a.run.Start.RunID, span(a), b.run.Start.RunID, span(b)))
		}
	}
	if len(found) > 0 {
		f.unpublishable(codeOverlappingRuns, "%d overlapping pair(s) of runs on the ledger: %s", len(found), capped(found))
	}
}

// checkCalibrationOrder applies the calibration's ordering rules, by line
// position: it ended before every closed on-off run started, no closed on-off
// run of any role started before it ended, and it is the last complete
// calibrate run before the first closed on-off start.
func checkCalibrationOrder(f *ledgerFindings, l ledgerInput, subjects []ledgerSubject, matched map[string]*ledgerRunRecord) {
	cal := matched[roleCalibration]
	if cal == nil {
		return
	}
	hasClosed := false
	for _, s := range subjects {
		if s.Role == roleClosedOnOff {
			hasClosed = true
		}
	}
	if !hasClosed {
		return
	}
	calEnd := cal.EndLine.Pos
	var first *ledgerRunRecord
	for _, r := range l.Runs {
		if !isClosedOnOffStart(r.Start) {
			continue
		}
		if first == nil {
			first = r
		}
		if r.StartLine.Pos < calEnd {
			input := ""
			for _, s := range subjects {
				if s.Role == roleClosedOnOff && s.Ref.RunID == r.Start.RunID {
					input = " (a closed on-off input)"
				}
			}
			f.unpublishable(codeCalibrationOrder, "closed on-off run %s%s started at line %d, before the calibration (run %s) ended at line %d: the closed W cannot have been fixed before the closed data", r.Start.RunID, input, r.StartLine.Pos, cal.Start.RunID, calEnd)
		}
	}
	if first == nil {
		return
	}
	for _, r := range l.Runs {
		if r == cal || !isCalibrateStart(r.Start) || r.End == nil || r.End.Status != endComplete {
			continue
		}
		if r.EndLine.Pos > calEnd && r.EndLine.Pos < first.StartLine.Pos {
			f.unpublishable(codeCalibrationOrder, "complete calibrate run %s ended at line %d, after the given calibration (run %s, line %d) and before the first closed on-off start at line %d: the calibration must be the last one before the closed runs", r.Start.RunID, r.EndLine.Pos, cal.Start.RunID, calEnd, first.StartLine.Pos)
		}
	}
}

// bpfCostOrderProblems applies the cost calibration's ordering rule, by line
// position: it starts only after the instance's fixed on-off and A/A runs have
// ended, with a complete run of each before it and none ending after it. The
// calibration cannot then be picked or abandoned after seeing the on-off
// result. A calibration run that recorded nothing is not a claim run and is not
// held to it.
func bpfCostOrderProblems(l ledgerInput) []string {
	var out []string
	for _, c := range l.Runs {
		if rateSweepRole(c.Start) != roleBPFCost || (c.End != nil && !ledgerProgress(c.Start, c.End)) {
			continue
		}
		for _, role := range []string{roleFixedOnOff, roleFixedAA} {
			complete := false
			for _, o := range l.Runs {
				if claimRoleOf(o.Start, false) != role || o.End == nil {
					continue
				}
				switch {
				case o.End.Status == endComplete && o.EndLine.Pos < c.StartLine.Pos:
					complete = true
				case ledgerProgress(o.Start, o.End) && o.EndLine.Pos > c.StartLine.Pos:
					out = append(out, fmt.Sprintf("%s run %s ended at line %d, after the cost calibration (run %s) started at line %d: the calibration must come after every run of the fixed on-off and A/A roles", role, o.Start.RunID, o.EndLine.Pos, c.Start.RunID, c.StartLine.Pos))
				}
			}
			if !complete {
				out = append(out, fmt.Sprintf("the cost calibration (run %s) started at line %d with no complete %s run before it: the calibration must come after the fixed on-off and A/A runs", c.Start.RunID, c.StartLine.Pos, role))
			}
		}
	}
	return out
}

// checkBPFCostOrder reports each ordering problem as a protocol finding of the
// cost calibration's role.
func checkBPFCostOrder(f *ledgerFindings, l ledgerInput) {
	for _, p := range bpfCostOrderProblems(l) {
		f.unpublishableFor(roleBPFCost, codeBPFCostOrder, "%s", p)
	}
}
