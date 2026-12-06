package main

// Run ledger: an append-only JSONL file that every overhead and rate-sweep
// run writes to, so a run cannot be repeated until it looks good with the bad
// ones quietly dropped. The first line is a header with a random ledger id and
// the machine the ledger was made on. A run appends a start line before its
// first arm or point and an end line after its report is written; a run that
// is killed leaves a start with no end, which is intended. Each line is one
// write on an O_APPEND descriptor followed by fsync, so two runs appending at
// once never interleave within a line.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// defaultLedgerPath is fixed and absolute, so a run started from another
// directory still lands in the same ledger.
const defaultLedgerPath = "/var/lib/pathpulse-bench/ledger.jsonl"

// commandLedgerPath is where the overhead and rate-sweep commands ledger their
// runs. There is no flag for it: a run elsewhere would leave no trace in the
// machine's ledger. It is a variable only so command-level tests can point a
// run at a temporary file; nothing but tests assigns it.
var commandLedgerPath = defaultLedgerPath

// Ledger line types.
const (
	ledgerTypeHeader = "ledger"
	ledgerTypeStart  = "start"
	ledgerTypeEnd    = "end"
)

// End statuses. partial means a failure partial report was written; error
// means no usable report file was written.
const (
	endComplete = "complete"
	endPartial  = "partial"
	endError    = "error"
)

// maxLedgerHeaderBytes bounds how much of an existing file is read looking for
// the header line.
const maxLedgerHeaderBytes = 4096

var ledgerIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ledgerWrite is the one write call per line; tests replace it to fail writes.
var ledgerWrite = func(f *os.File, b []byte) (int, error) { return f.Write(b) }

type ledgerHeader struct {
	Type      string `json:"type"`
	LedgerID  string `json:"ledger_id"`
	MachineID string `json:"machine_id"`
	CreatedAt string `json:"created_at"`
}

// LedgerRef is embedded in every ledgered report's header.
type LedgerRef struct {
	LedgerPath string `json:"ledger_path,omitempty"`
	LedgerID   string `json:"ledger_id,omitempty"`
	RunID      string `json:"run_id,omitempty"`
}

// ledgerStart is the start line. Callers fill the run description; beginLedgerRun
// fills type, run_id, ledger_id and time.
type ledgerStart struct {
	Type          string  `json:"type"`
	RunID         string  `json:"run_id"`
	LedgerID      string  `json:"ledger_id"`
	Subcommand    string  `json:"subcommand"`
	Mode          string  `json:"mode"`
	Load          string  `json:"load,omitempty"`
	Rates         []int   `json:"rates,omitempty"`
	Seed          *uint64 `json:"seed,omitempty"`
	SeedSource    string  `json:"seed_source,omitempty"`
	Blocks        *int    `json:"blocks,omitempty"`
	LossTolerance *int64  `json:"loss_tolerance,omitempty"`
	// CostCalibration marks a rate-sweep as the BPF cost calibration run.
	CostCalibration bool   `json:"cost_calibration,omitempty"`
	Out             string `json:"out"`
	BootID          string `json:"boot_id"`
	MachineID       string `json:"machine_id"`
	BenchRevision   string `json:"bench_revision"`
	Time            string `json:"time"`
}

type ledgerEnd struct {
	Type            string `json:"type"`
	RunID           string `json:"run_id"`
	LedgerID        string `json:"ledger_id"`
	MachineID       string `json:"machine_id"`
	BootID          string `json:"boot_id"`
	Status          string `json:"status"`
	Time            string `json:"time"`
	ReportPath      string `json:"report_path,omitempty"`
	SHA256          string `json:"sha256,omitempty"`
	Bytes           int64  `json:"bytes,omitempty"`
	BlocksCompleted *int   `json:"blocks_completed,omitempty"`
	PassesCompleted *int   `json:"passes_completed,omitempty"`
	PointsCompleted *int   `json:"points_completed,omitempty"`
	RunsCompleted   *int   `json:"runs_completed,omitempty"`
	Error           string `json:"error,omitempty"`
}

// ledger is an open ledger file.
type ledger struct {
	f      *os.File
	path   string
	header ledgerHeader
}

func randomHex32() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func idAvailable(s string) bool {
	return s != "" && !strings.HasPrefix(s, "unavailable")
}

// requireMachineID refuses an unavailable machine id: the ledger's scope is the
// machine, so a run that cannot name its machine cannot be ledgered (see
// resolveSeed, which refuses an unavailable boot id the same way).
func requireMachineID(machineID string) error {
	if !idAvailable(machineID) {
		return fmt.Errorf("cannot ledger the run: machine id is %s; the run ledger is scoped to the machine, so a run needs /etc/machine-id", orEmpty(machineID))
	}
	return nil
}

// ledgerCounts is what a run had completed when its end line was written. A
// field is nil where the run kind does not count it. Blocks and Passes are the
// units of the start line's blocks; Runs is every repeat or arm run finished,
// including those of an unfinished point or pass.
type ledgerCounts struct {
	Blocks, Passes, Points, Runs *int
}

func utcNow() string { return time.Now().UTC().Format(time.RFC3339Nano) }

// openLedger opens the ledger at path for appending, creating the directory
// and the file (with its header) when they are missing. An existing ledger is
// refused when its header is missing or corrupt, or when its machine id
// differs from machineID. An unavailable machineID, or a header with one, is
// refused.
func openLedger(path, machineID string) (*ledger, error) {
	if err := requireMachineID(machineID); err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("ledger path %q: %w", path, err)
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return nil, fmt.Errorf("create ledger directory: %w", err)
	}
	// A second process that loses the O_EXCL race can see the file before the
	// winner's header write lands; retry briefly on an empty file.
	for attempt := 0; ; attempt++ {
		f, err := os.OpenFile(abs, os.O_RDWR|os.O_APPEND|os.O_CREATE|os.O_EXCL, 0o644)
		if err == nil {
			l, cerr := createLedger(f, abs, machineID)
			if cerr != nil {
				_ = f.Close()
				_ = os.Remove(abs)
				return nil, cerr
			}
			return l, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("create ledger %s: %w", abs, err)
		}
		l, oerr := openExistingLedger(abs, machineID)
		if errors.Is(oerr, errLedgerEmpty) && attempt < 40 {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		return l, oerr
	}
}

func createLedger(f *os.File, abs, machineID string) (*ledger, error) {
	id, err := randomHex32()
	if err != nil {
		return nil, fmt.Errorf("ledger id: %w", err)
	}
	l := &ledger{f: f, path: abs, header: ledgerHeader{Type: ledgerTypeHeader, LedgerID: id, MachineID: machineID, CreatedAt: utcNow()}}
	if err := l.append(l.header); err != nil {
		return nil, fmt.Errorf("write ledger header to %s: %w", abs, err)
	}
	// Make the new directory entry durable; not every filesystem supports
	// fsync on a directory, and the header itself is already synced.
	if d, err := os.Open(filepath.Dir(abs)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return l, nil
}

var errLedgerEmpty = errors.New("ledger file is empty")

func openExistingLedger(abs, machineID string) (*ledger, error) {
	f, err := os.OpenFile(abs, os.O_RDWR|os.O_APPEND, 0)
	if err != nil {
		return nil, fmt.Errorf("open ledger %s: %w", abs, err)
	}
	hdr, err := readLedgerHeader(f)
	if err != nil {
		_ = f.Close()
		if errors.Is(err, errLedgerEmpty) {
			return nil, err
		}
		return nil, fmt.Errorf("ledger %s: %w; refusing to use it", abs, err)
	}
	if machineID != hdr.MachineID {
		_ = f.Close()
		return nil, fmt.Errorf("ledger %s was created on machine %s, this machine is %s; refusing a ledger copied from another machine", abs, hdr.MachineID, machineID)
	}
	return &ledger{f: f, path: abs, header: hdr}, nil
}

// readLedgerHeader parses and validates the first line of f.
func readLedgerHeader(f *os.File) (ledgerHeader, error) {
	buf, err := io.ReadAll(io.NewSectionReader(f, 0, maxLedgerHeaderBytes))
	if err != nil {
		return ledgerHeader{}, fmt.Errorf("read header: %w", err)
	}
	if len(buf) == 0 {
		return ledgerHeader{}, errLedgerEmpty
	}
	nl := bytes.IndexByte(buf, '\n')
	if nl < 0 {
		return ledgerHeader{}, errors.New("first line is not a complete header")
	}
	var h ledgerHeader
	if err := json.Unmarshal(buf[:nl], &h); err != nil {
		return ledgerHeader{}, fmt.Errorf("first line is not a valid header: %w", err)
	}
	switch {
	case h.Type != ledgerTypeHeader:
		return ledgerHeader{}, fmt.Errorf("first line has type %q, want %q", h.Type, ledgerTypeHeader)
	case !ledgerIDPattern.MatchString(h.LedgerID):
		return ledgerHeader{}, errors.New("header ledger_id is not 32 hex characters")
	case !idAvailable(h.MachineID):
		return ledgerHeader{}, fmt.Errorf("header machine_id is %s", orEmpty(h.MachineID))
	}
	if _, err := time.Parse(time.RFC3339Nano, h.CreatedAt); err != nil {
		return ledgerHeader{}, fmt.Errorf("header created_at: %w", err)
	}
	return h, nil
}

// append writes v as one line in one write call, then fsyncs.
func (l *ledger) append(v any) error {
	line, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal ledger line: %w", err)
	}
	line = append(line, '\n')
	n, err := ledgerWrite(l.f, line)
	if err != nil {
		return fmt.Errorf("write %s: %w", l.path, err)
	}
	if n != len(line) {
		return fmt.Errorf("write %s: short write (%d of %d bytes)", l.path, n, len(line))
	}
	if err := l.f.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", l.path, err)
	}
	return nil
}

// ledgerRun is one run's handle on the ledger.
type ledgerRun struct {
	l         *ledger
	runID     string
	bootID    string
	machineID string
}

// beginLedgerRun opens the ledger and writes the run's start line. Any
// failure means the run must not start.
func beginLedgerRun(path string, s ledgerStart) (*ledgerRun, error) {
	if path == "" {
		return nil, errors.New("no ledger path: the run ledger cannot be disabled")
	}
	if err := requireMachineID(s.MachineID); err != nil {
		return nil, err
	}
	if s.Out != "" {
		abs, err := filepath.Abs(s.Out)
		if err != nil {
			return nil, fmt.Errorf("--out %q: %w", s.Out, err)
		}
		s.Out = abs
	}
	l, err := openLedger(path, s.MachineID)
	if err != nil {
		return nil, fmt.Errorf("run ledger unavailable, not starting: %w", err)
	}
	runID, err := randomHex32()
	if err != nil {
		_ = l.f.Close()
		return nil, fmt.Errorf("run id: %w", err)
	}
	s.Type, s.RunID, s.LedgerID, s.Time = ledgerTypeStart, runID, l.header.LedgerID, utcNow()
	if err := l.append(s); err != nil {
		_ = l.f.Close()
		return nil, fmt.Errorf("run ledger unavailable, not starting: write start line: %w", err)
	}
	return &ledgerRun{l: l, runID: runID, bootID: s.BootID, machineID: s.MachineID}, nil
}

// ref is what the run's report records about its ledger.
func (r *ledgerRun) ref() LedgerRef {
	return LedgerRef{LedgerPath: r.l.path, LedgerID: r.l.header.LedgerID, RunID: r.runID}
}

// finish appends the end line and closes the ledger. path is the report file
// actually written ("" for none); it is hashed as it now sits on disk.
func (r *ledgerRun) finish(status, path string, n ledgerCounts, cause error) error {
	e := ledgerEnd{
		Type: ledgerTypeEnd, RunID: r.runID, LedgerID: r.l.header.LedgerID,
		MachineID: r.machineID, BootID: r.bootID,
		Status: status, Time: utcNow(), BlocksCompleted: n.Blocks, PassesCompleted: n.Passes,
		PointsCompleted: n.Points, RunsCompleted: n.Runs,
	}
	var herr error
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			herr = fmt.Errorf("hash %s for the ledger: %w", path, err)
			e.Status = endError
		} else {
			sum := sha256.Sum256(data)
			e.ReportPath, e.SHA256, e.Bytes = path, hex.EncodeToString(sum[:]), int64(len(data))
		}
	}
	if cause != nil {
		e.Error = cause.Error()
	}
	if herr != nil {
		e.Error = strings.TrimPrefix(e.Error+"; "+herr.Error(), "; ")
	}
	aerr := r.l.append(e)
	if aerr != nil {
		aerr = fmt.Errorf("ledger end line: %w", aerr)
	}
	cerr := r.l.f.Close()
	return errors.Join(herr, aerr, cerr)
}

// complete writes the final report and the complete end line. A failed
// report write is recorded as an error end.
func (r *ledgerRun) complete(out string, v any, n ledgerCounts) error {
	if out == "" {
		return r.finish(endComplete, "", n, nil)
	}
	if err := writeFinal(out, v); err != nil {
		return errors.Join(err, r.finish(endError, "", n, err))
	}
	return r.finish(endComplete, out, n, nil)
}

// fail writes the failure partial (when there is an output path) and the end
// line, and returns cause, joined with any write error.
func (r *ledgerRun) fail(out string, v any, cause error, n ledgerCounts) error {
	status, path := endError, ""
	var werr error
	if out != "" {
		if werr = writePartial(out, v); werr == nil {
			status, path = endPartial, partialPath(out)
		}
	}
	lerr := r.finish(status, path, n, cause)
	if werr == nil && lerr == nil {
		return cause
	}
	return errors.Join(cause, werr, lerr)
}

// abort ends the run after a failure that wrote no new report file.
func (r *ledgerRun) abort(cause error, n ledgerCounts) error {
	if lerr := r.finish(endError, "", n, cause); lerr != nil {
		return errors.Join(cause, lerr)
	}
	return cause
}

func intPtr(n int) *int { return &n }
