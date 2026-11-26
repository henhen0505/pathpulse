//go:build integration && linux

package integration_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pathbpf "pathpulse/internal/bpf"
	"pathpulse/internal/doctor"
)

// TestDoctorSourceChecks runs what `pathpulse doctor` runs, as root and with no
// daemon on the socket path, so the programs are loaded and checked: the
// retransmit program matches what BTF selects, the cookie helper works from
// fentry, and every program's recursion misses are readable.
func TestDoctorSourceChecks(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("integration tests must run as root")
	}
	report := doctor.Run(filepath.Join(t.TempDir(), "no-daemon.sock"))
	var out bytes.Buffer
	if err := report.Render(&out); err != nil {
		t.Fatalf("render: %v", err)
	}
	t.Logf("doctor output:\n%s", out.String())

	variant, err := pathbpf.KernelRetransmitVariant()
	if err != nil {
		t.Fatalf("kernel retransmit variant: %v", err)
	}
	byName := make(map[string]doctor.Check, len(report.Checks))
	for _, c := range report.Checks {
		byName[c.Name] = c
	}
	for _, want := range []struct {
		name, detail string
	}{
		{"retransmit selection", "BTF selects program " + variant},
		{"load/attach", ""},
		{"retransmit program", "loaded " + variant},
		{"socket cookie", "nonzero cookie"},
		{"recursion misses", ""},
	} {
		c, ok := byName[want.name]
		switch {
		case !ok:
			t.Errorf("doctor has no %q check", want.name)
		case !c.Passed:
			t.Errorf("%q failed: %s (hint: %s)", want.name, c.Detail, c.Hint)
		case !strings.Contains(c.Detail, want.detail):
			t.Errorf("%q detail %q, want it to contain %q", want.name, c.Detail, want.detail)
		}
	}
	misses := byName["recursion misses"].Detail
	for _, prog := range []string{"connect_entry=", "connect_exit=", "state_change=", "state_change_b=", "retransmit="} {
		if !strings.Contains(misses, prog) {
			t.Errorf("recursion misses %q lack %s", misses, prog)
		}
	}
	if !report.Ready() {
		t.Error("doctor reports the host not ready")
	}
}
