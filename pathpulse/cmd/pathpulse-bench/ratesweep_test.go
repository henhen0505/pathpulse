package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseCSVInts(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    []int
		wantErr string
	}{
		{name: "single", in: "100", want: []int{100}},
		{name: "several", in: "100,250,500", want: []int{100, 250, 500}},
		{name: "whitespace trimmed", in: " 100 , 250\t", want: []int{100, 250}},
		{name: "empty fields skipped", in: "100,,250,", want: []int{100, 250}},
		{name: "explicit plus sign", in: "+7", want: []int{7}},
		// No range check: zero and negative values parse; callers decide.
		{name: "zero and negative accepted", in: "0,-5", want: []int{0, -5}},
		{name: "empty string", in: "", wantErr: "empty list"},
		{name: "only separators", in: " , ,", wantErr: "empty list"},
		{name: "not a number", in: "100,abc", wantErr: `invalid integer "abc"`},
		{name: "float", in: "1.5", wantErr: `invalid integer "1.5"`},
		{name: "overflow", in: "99999999999999999999", wantErr: "invalid integer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseCSVInts(tt.in)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("parseCSVInts(%q) error = %v, want containing %q", tt.in, err, tt.wantErr)
				}
				if got != nil {
					t.Errorf("parseCSVInts(%q) = %v alongside an error, want nil", tt.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseCSVInts(%q): %v", tt.in, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parseCSVInts(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestIntsToCSV(t *testing.T) {
	tests := []struct {
		in   []int
		want string
	}{
		{nil, ""},
		{[]int{5}, "5"},
		{[]int{100, 250}, "100,250"},
		{[]int{-1, 0, 1}, "-1,0,1"},
	}
	for _, tt := range tests {
		if got := intsToCSV(tt.in); got != tt.want {
			t.Errorf("intsToCSV(%v) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// The flag defaults are built with intsToCSV and read back with
// parseCSVInts, so the pair must round-trip.
func TestCSVRoundTripDefaults(t *testing.T) {
	for name, values := range map[string][]int{
		"defaultRates":         defaultRates,
		"quickRates":           quickRates,
		"defaultCardinalities": defaultCardinalities,
	} {
		got, err := parseCSVInts(intsToCSV(values))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !reflect.DeepEqual(got, values) {
			t.Errorf("%s round trip = %v, want %v", name, got, values)
		}
	}
}

func TestFlagWasSet(t *testing.T) {
	newFlags := func() *flag.FlagSet {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.String("rates", "100,250", "")
		fs.Int("repeats", 3, "")
		fs.Bool("quick", false, "")
		fs.Duration("steady", 30*time.Second, "")
		return fs
	}

	tests := []struct {
		name string
		args []string
		set  map[string]bool
	}{
		{"nothing passed", nil, map[string]bool{"rates": false, "repeats": false, "quick": false, "steady": false}},
		// Passing the default value explicitly still counts as set, so
		// --quick will not override it.
		{"explicit default value", []string{"-repeats", "3"}, map[string]bool{"repeats": true, "rates": false}},
		{"double dash with equals", []string{"--rates=100"}, map[string]bool{"rates": true, "repeats": false}},
		{"bool flag", []string{"-quick"}, map[string]bool{"quick": true, "rates": false}},
		{"several", []string{"-quick", "-steady", "5s", "-rates", "1"}, map[string]bool{"quick": true, "steady": true, "rates": true, "repeats": false}},
		{"unknown name", []string{"-quick"}, map[string]bool{"no-such-flag": false}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := newFlags()
			if err := fs.Parse(tt.args); err != nil {
				t.Fatalf("parse %v: %v", tt.args, err)
			}
			for name, want := range tt.set {
				if got := flagWasSet(fs, name); got != want {
					t.Errorf("flagWasSet(%q) after %v = %v, want %v", name, tt.args, got, want)
				}
			}
		})
	}

	t.Run("before parse", func(t *testing.T) {
		if flagWasSet(newFlags(), "rates") {
			t.Error("flagWasSet before Parse = true, want false")
		}
	})
}

// Argument errors must be returned before any network or /proc access.
func TestRunArgumentErrors(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"no mode", nil, "usage: pathpulse-bench <rate-sweep|cardinality-sweep|reconcile|ground-truth|overhead|overhead-report|overhead-summary>"},
		{"unknown mode", []string{"bogus"}, `unknown mode "bogus"`},
		{"rate-sweep without agent pid", []string{"rate-sweep"}, "--agent-pid is required"},
		{"rate-sweep negative agent pid", []string{"rate-sweep", "--agent-pid", "-3"}, "--agent-pid is required"},
		{"rate-sweep bad rates", []string{"rate-sweep", "--agent-pid", "1", "--rates", "abc"}, "--rates"},
		{"rate-sweep empty rates", []string{"rate-sweep", "--agent-pid", "1", "--rates", ","}, "empty list"},
		{"rate-sweep bad duration", []string{"rate-sweep", "--agent-pid", "1", "--steady", "soon"}, "usage: pathpulse-bench rate-sweep"},
		{"cardinality-sweep without agent pid", []string{"cardinality-sweep"}, "--agent-pid is required"},
		{"cardinality-sweep bad levels", []string{"cardinality-sweep", "--agent-pid", "1", "--cardinalities", "x"}, "--cardinalities"},
		{"rate-sweep zero rate", []string{"rate-sweep", "--agent-pid", "1", "--rates", "0"}, "--rates: value 0 must be greater than 0"},
		{"rate-sweep negative rate", []string{"rate-sweep", "--agent-pid", "1", "--rates", "100,-5"}, "--rates: value -5 must be greater than 0"},
		{"rate-sweep zero repeats", []string{"rate-sweep", "--agent-pid", "1", "--repeats", "0"}, "--repeats"},
		{"rate-sweep negative warmup", []string{"rate-sweep", "--agent-pid", "1", "--warmup", "-1s"}, "--warmup"},
		{"rate-sweep warmup below floor", []string{"rate-sweep", "--agent-pid", "1", "--warmup", "500ms"}, "--warmup"},
		{"rate-sweep steady below floor", []string{"rate-sweep", "--agent-pid", "1", "--steady", "2s"}, "--steady"},
		{"rate-sweep negative cooldown", []string{"rate-sweep", "--agent-pid", "1", "--cooldown", "-1s"}, "--cooldown"},
		{"rate-sweep negative loss tolerance", []string{"rate-sweep", "--agent-pid", "1", "--loss-tolerance", "-1"}, "--loss-tolerance"},
		{"rate-sweep quick does not mask short steady", []string{"rate-sweep", "--agent-pid", "1", "--quick", "--steady", "1s"}, "--steady"},
		{"rate-sweep quick does not mask zero repeats", []string{"rate-sweep", "--agent-pid", "1", "--quick", "--repeats", "0"}, "--repeats"},
		{"rate-sweep quick does not mask bad rates", []string{"rate-sweep", "--agent-pid", "1", "--quick", "--rates", "-1"}, "--rates"},
		{"cardinality-sweep negative level", []string{"cardinality-sweep", "--agent-pid", "1", "--cardinalities", "-5"}, "--cardinalities: value -5"},
		{"cardinality-sweep zero then negative", []string{"cardinality-sweep", "--agent-pid", "1", "--cardinalities", "0,-5"}, "--cardinalities: value 0"},
		{"cardinality-sweep negative rate", []string{"cardinality-sweep", "--agent-pid", "1", "--rate", "-1"}, "--rate"},
		{"cardinality-sweep base port zero", []string{"cardinality-sweep", "--agent-pid", "1", "--base-port", "0"}, "--base-port"},
		{"cardinality-sweep base port too high", []string{"cardinality-sweep", "--agent-pid", "1", "--base-port", "65536"}, "--base-port"},
		{"cardinality-sweep zero num-ips", []string{"cardinality-sweep", "--agent-pid", "1", "--num-ips", "0"}, "--num-ips"},
		{"cardinality-sweep num-ips 256", []string{"cardinality-sweep", "--agent-pid", "1", "--num-ips", "256"}, "--num-ips"},
		{"cardinality-sweep negative hold", []string{"cardinality-sweep", "--agent-pid", "1", "--hold", "-1s"}, "--hold"},
		{"cardinality-sweep quick does not mask bad port", []string{"cardinality-sweep", "--agent-pid", "1", "--quick", "--base-port", "70000"}, "--base-port"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := run(context.Background(), tt.args)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("run(%v) error = %v, want containing %q", tt.args, err, tt.wantErr)
			}
		})
	}
}

func TestRunRateSweepCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	cfg := rateSweepConfig{
		AgentPID:    1234,
		MetricsAddr: "http://127.0.0.1:1",
		Target:      "127.0.0.1:1",
		Rates:       []int{100, 250},
		Repeats:     3,
		Warmup:      time.Hour,
		Steady:      time.Hour,
		Cooldown:    time.Hour,
		Quick:       true,
		ClkTck:      100,
		LedgerPath:  filepath.Join(t.TempDir(), "ledger.jsonl"),
		Provenance:  provenance{Host: hostInfo{MachineID: "test-machine"}},
	}
	report, err := runRateSweep(ctx, cfg)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("runRateSweep error = %v, want context.Canceled", err)
	}
	if len(report.Points) != 0 {
		t.Errorf("report has %d points after cancellation, want 0", len(report.Points))
	}
	if report.Mode != "rate-sweep" || report.AgentPID != 1234 || report.Target != cfg.Target || !report.Quick || report.ClkTck != 100 {
		t.Errorf("report header = %+v, want it to echo the config", report)
	}
	if report.AssumptionNote != soleInitiatorAssumption {
		t.Errorf("AssumptionNote = %q, want the sole-initiator note", report.AssumptionNote)
	}
}

func TestRatesAscending(t *testing.T) {
	tests := []struct {
		rates []int
		want  bool
	}{
		{nil, true},
		{[]int{100}, true},
		{[]int{100, 250, 500}, true},
		{[]int{100, 100}, true},
		{[]int{500, 100}, false},
		{[]int{100, 500, 250}, false},
	}
	for _, tt := range tests {
		if got := ratesAscending(tt.rates); got != tt.want {
			t.Errorf("ratesAscending(%v) = %v, want %v", tt.rates, got, tt.want)
		}
	}
}
