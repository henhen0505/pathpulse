package doctor

import (
	"bytes"
	"strings"
	"testing"
)

func TestReportReady(t *testing.T) {
	report := Report{Checks: []Check{
		{Name: "one", Passed: true},
		{Name: "two", Passed: true},
	}}
	if !report.Ready() {
		t.Fatal("Ready() = false, want true")
	}

	report.Checks = append(report.Checks, Check{Name: "three", Passed: false})
	if report.Ready() {
		t.Fatal("Ready() = true with a failed check")
	}
}

func TestReportRenderIncludesFailureHint(t *testing.T) {
	report := Report{Checks: []Check{{
		Name:   "load/attach",
		Detail: "operation not permitted",
		Hint:   "rerun with sudo",
		Passed: false,
	}}}

	var output bytes.Buffer
	if err := report.Render(&output); err != nil {
		t.Fatalf("Render() error = %v", err)
	}
	for _, want := range []string{"FAIL load/attach", "hint: rerun with sudo", "NOT READY"} {
		if !strings.Contains(output.String(), want) {
			t.Fatalf("output %q does not contain %q", output.String(), want)
		}
	}
}

func TestSkippedCheckIsNotAFailure(t *testing.T) {
	report := Report{Checks: []Check{
		{Name: "one", Passed: true},
		{Name: "load/attach", Skipped: true, Detail: "skipped"},
	}}
	if !report.Ready() {
		t.Fatal("Ready() = false with only a skipped check")
	}
	var out bytes.Buffer
	if err := report.Render(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "SKIP") || strings.Contains(out.String(), "PASS load/attach") {
		t.Fatalf("render = %q, want SKIP for the skipped check", out.String())
	}
}
