package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// reportHeader is embedded in every report. Complete is true only on a
// finished sweep; a report without it, or with it false, is a partial.
type reportHeader struct {
	LedgerRef
	Complete   bool       `json:"complete"`
	FailedAt   *failedAt  `json:"failed_at,omitempty"`
	Error      string     `json:"error,omitempty"`
	Provenance provenance `json:"provenance"`
	// FailCode says why a run ended without a complete report (interrupted,
	// precheck_failed or run_error), and FailSignal names the signal of an
	// interrupt. FailAbsent is the agent-absent check taken on the failure path.
	// The rate sweep, whose daemon is external, records its own health read.
	FailCode   string        `json:"fail_code,omitempty"`
	FailSignal string        `json:"fail_signal,omitempty"`
	FailAbsent *absentResult `json:"fail_absent_check,omitempty"`
}

// recordFail classifies cause against the root context under ctx and records
// the result in the header.
func (h *reportHeader) recordFail(ctx context.Context, cause error) {
	h.FailCode, h.FailSignal = failCodeFor(ctx, cause)
}

// failedAt names the sweep position that failed.
type failedAt struct {
	Mode        string `json:"mode"`
	Rate        *int   `json:"rate,omitempty"`
	Cardinality *int   `json:"cardinality,omitempty"`
	RepeatIndex int    `json:"repeat_index"`
}

func partialPath(out string) string { return out + ".partial" }

// refuseExistingOutput fails if out or out.partial already exists, so a stale
// complete report can never sit next to a new partial (or the reverse). A
// stat error other than not-exist also fails: the check cannot be trusted.
func refuseExistingOutput(out string) error {
	for _, path := range []string{out, partialPath(out)} {
		_, err := os.Stat(path)
		if err == nil {
			return fmt.Errorf("%s already exists; pass a new --out or remove it", path)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("check %s: %w", path, err)
		}
	}
	return nil
}

// writeJSONAtomic writes v to path through a temp file in the same
// directory and a rename, so a reader never sees a half-written file.
func writeJSONAtomic(path string, v any) (err error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal report: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", path, err)
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		return fmt.Errorf("write %s: %w", tmp.Name(), err)
	}
	if err = tmp.Chmod(0o644); err != nil {
		return fmt.Errorf("chmod %s: %w", tmp.Name(), err)
	}
	if err = tmp.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", tmp.Name(), err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmp.Name(), err)
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("rename to %s: %w", path, err)
	}
	return nil
}

// writePartial checkpoints v to <out>.partial.
func writePartial(out string, v any) error {
	return writeJSONAtomic(partialPath(out), v)
}

// writeFinal writes the complete report to out, then removes <out>.partial,
// including a stale one from an earlier run. out existing means complete.
func writeFinal(out string, v any) error {
	if err := writeJSONAtomic(out, v); err != nil {
		return err
	}
	if err := os.Remove(partialPath(out)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", partialPath(out), err)
	}
	return nil
}

// failPartial writes the failure partial and returns cause, joined with the
// write error if the write failed.
func failPartial(out string, v any, cause error) error {
	if werr := writePartial(out, v); werr != nil {
		return errors.Join(cause, werr)
	}
	return cause
}

// report is a loaded report file: its mode and the raw JSON.
type report struct {
	Mode string
	Raw  []byte
}

// loadReport reads a report and refuses any without "complete": true.
func loadReport(path string) (report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return report{}, fmt.Errorf("read report: %w", err)
	}
	var head struct {
		Mode     string `json:"mode"`
		Complete *bool  `json:"complete"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return report{}, fmt.Errorf("decode report %s: %w", path, err)
	}
	if head.Complete == nil {
		return report{}, fmt.Errorf("report %s has no complete field; treating it as not complete", path)
	}
	if !*head.Complete {
		return report{}, fmt.Errorf("report %s is not complete", path)
	}
	return report{Mode: head.Mode, Raw: data}, nil
}

// probeSchemaVersion reads schema_version from a report's raw bytes before
// any full decode and refuses a missing value or one below min, naming the
// file. Every report-consuming subcommand uses it so an old report fails
// with a clear message instead of a half-populated analysis.
func probeSchemaVersion(path string, raw []byte, min int) error {
	var head struct {
		SchemaVersion *int `json:"schema_version"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return fmt.Errorf("decode report %s: %w", path, err)
	}
	if head.SchemaVersion == nil {
		return fmt.Errorf("%s: schema_version is missing; this tool reads schema_version %d or later, rerun the collection", path, min)
	}
	if *head.SchemaVersion < min {
		return fmt.Errorf("%s: schema_version %d is below %d; this report predates the current protocol, rerun the collection", path, *head.SchemaVersion, min)
	}
	return nil
}
