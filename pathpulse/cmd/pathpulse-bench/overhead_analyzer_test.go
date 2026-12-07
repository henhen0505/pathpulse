package main

import (
	"os"
	"runtime/debug"
	"strings"
	"testing"
)

// TestMain stands in a stamped build for the analyzer: a test binary carries no
// vcs stamp, so without it every verdict would be refused as dirty. It is the
// clean build the fixtures' bench and daemon binaries already are.
func TestMain(m *testing.M) {
	analyzerBuildInfo = fakeAnalyzerBuild("abc123", "false")
	os.Exit(m.Run())
}

func fakeAnalyzerBuild(revision, modified string) func() (*debug.BuildInfo, bool) {
	return func() (*debug.BuildInfo, bool) {
		bi := &debug.BuildInfo{GoVersion: "go1.27.1"}
		if revision != "" {
			bi.Settings = append(bi.Settings, debug.BuildSetting{Key: "vcs.revision", Value: revision})
		}
		if modified != "" {
			bi.Settings = append(bi.Settings, debug.BuildSetting{Key: "vcs.modified", Value: modified})
		}
		return bi, true
	}
}

// setAnalyzer replaces the analyzer's build for the rest of the test.
func setAnalyzer(t *testing.T, f func() (*debug.BuildInfo, bool)) {
	t.Helper()
	old := analyzerBuildInfo
	analyzerBuildInfo = f
	t.Cleanup(func() { analyzerBuildInfo = old })
}

func TestAnalyzerBuildIsRecorded(t *testing.T) {
	v := ohrVerdictFor(t, ohrOnDeltas, ohrAADeltas)
	a := v.AnalyzerBinary
	if a.VCS.Revision != "abc123" || a.VCS.Modified != "false" || a.GoVersion != "go1.27.1" || a.Race != raceFalse {
		t.Errorf("analyzer_binary = %+v", a)
	}
	if !v.Publishable {
		t.Errorf("a clean analyzer at the inputs' revision is unpublishable: %v", v.Unpublishable)
	}
	if !strings.Contains(v.summary(), "Analyzer: overhead-report build revision abc123, modified false, go1.27.1") {
		t.Error("the summary does not show the analyzer build")
	}
}

// A modified or unknown analyzer is dirty: refused, or with --allow-dirty
// waived and never publishable.
func TestAnalyzerDirtyIsRefusedOrWaived(t *testing.T) {
	for _, c := range []struct {
		name string
		f    func() (*debug.BuildInfo, bool)
		want string
	}{
		{"modified", fakeAnalyzerBuild("abc123", "true"), `vcs.modified is "true"`},
		{"no vcs stamp", fakeAnalyzerBuild("", ""), "vcs revision is unknown"},
		{"no build info", func() (*debug.BuildInfo, bool) { return nil, false }, "build info unavailable"},
	} {
		t.Run(c.name, func(t *testing.T) {
			setAnalyzer(t, c.f)
			on, aa := ohrFixedPair(t, nil, nil)
			if _, err := ohrBuild(t, on, aa, nil, nil, nil, 3, false); err == nil || !strings.Contains(err.Error(), "overhead-report: analyzer binary") || !strings.Contains(err.Error(), c.want) {
				t.Errorf("error = %v, want an analyzer refusal containing %q", err, c.want)
			}
			v, err := ohrBuild(t, on, aa, nil, nil, nil, 3, true)
			if err != nil {
				t.Fatal(err)
			}
			if v.Publishable || !hasReason(v.DirtyFindings, "overhead-report: analyzer binary") || !hasReason(v.Unpublishable, "--allow-dirty") {
				t.Errorf("allow-dirty: publishable %v, findings %v, reasons %v", v.Publishable, v.DirtyFindings, v.Unpublishable)
			}
		})
	}
}

// An analyzer built from another revision than the inputs' bench binary is
// unpublishable, not refused: it is a clean build of something else.
func TestAnalyzerRevisionMismatchIsUnpublishable(t *testing.T) {
	setAnalyzer(t, fakeAnalyzerBuild("def456", "false"))
	v := ohrVerdictFor(t, ohrOnDeltas, ohrAADeltas)
	ohrWantReason(t, v.Unpublishable, codeAnalyzerRevisionMismatch)
	if v.Publishable || !hasReason(v.Unpublishable, "def456") || !hasReason(v.Unpublishable, "abc123") {
		t.Errorf("publishable %v reasons %v", v.Publishable, v.Unpublishable)
	}
	if hasReason(v.Unpublishable, "dirty") {
		t.Errorf("a clean build is not dirty: %v", v.Unpublishable)
	}
}

// The summary takes only verdicts from one clean analyzer build, its own.
func TestSummaryAnalyzerRefusals(t *testing.T) {
	for _, c := range []struct {
		name string
		mut  func(f *sumFixture)
		want string
	}{
		{"modified", func(f *sumFixture) { f.ins[2].V.AnalyzerBinary.VCS.Modified = "true" }, `vcs.modified is "true"`},
		{"unknown revision", func(f *sumFixture) { f.ins[2].V.AnalyzerBinary.VCS.Revision = "unknown" }, "vcs revision is unknown"},
		{"absent", func(f *sumFixture) { f.ins[0].V.AnalyzerBinary = binaryInfo{} }, "vcs revision is unknown"},
		{"build info unavailable", func(f *sumFixture) { f.ins[1].V.AnalyzerBinary.Unavailable = "no build info" }, "build info unavailable"},
		{"differs across verdicts", func(f *sumFixture) { f.ins[instIdx(1, 1)].V.AnalyzerBinary.GoVersion = "go1.0" }, "analyzer_binary differs from"},
		{"differs from the summary's own", func(f *sumFixture) {
			for i := range f.ins {
				f.ins[i].V.AnalyzerBinary.VCS.Revision = "zzz999"
			}
		}, "differs from this overhead-summary build"},
	} {
		f := newSumFixture(t, false)
		c.mut(f)
		wantRefusal(t, c.name, f.refusals(), c.want)
		if _, err := f.build(); err == nil {
			t.Errorf("%s: summarized", c.name)
		}
	}
	f := newSumFixture(t, false)
	if rs := f.refusals(); len(rs) != 0 {
		t.Fatalf("clean fixture refused: %q", rs)
	}
	s, err := f.build()
	if err != nil {
		t.Fatal(err)
	}
	if s.AnalyzerBinary.VCS.Revision != "abc123" || !strings.Contains(s.summary(), "Analyzer: overhead-summary build revision abc123") {
		t.Errorf("the summary does not record its own build: %+v", s.AnalyzerBinary)
	}
	// The summary's own build is dirty: it differs from every clean verdict.
	setAnalyzer(t, fakeAnalyzerBuild("abc123", "true"))
	wantRefusal(t, "own dirty", f.refusals(), "differs from this overhead-summary build")
}

// The adjusted upper bound is re-derived from the two numbers it is made of.
func TestSummaryAdjustedBoundArithmetic(t *testing.T) {
	for _, c := range []struct {
		name string
		mut  func(c *headlineResult)
		want string
	}{
		{"adjusted lowered", func(c *headlineResult) { c.AdjustedCIHigh = ptr(*c.AdjustedCIHigh - 0.2) }, "is not ci_high"},
		{"adjusted raised", func(c *headlineResult) { c.AdjustedCIHigh = ptr(*c.AdjustedCIHigh + 0.2) }, "is not ci_high"},
		{"ci_high edited", func(c *headlineResult) { c.CIHigh = ptr(*c.CIHigh - 0.5) }, "is not ci_high"},
		{"ci_high differs from the headline", func(c *headlineResult) {
			c.CIHigh = ptr(*c.CIHigh - 0.5)
			c.AdjustedCIHigh = ptr(*c.CIHigh + *c.RateShortfallAdjustmentPct)
		}, "differs from the on-off headline"},
		{"negative adjustment", func(c *headlineResult) {
			c.RateShortfallAdjustmentPct = ptr(-0.25)
			c.AdjustedCIHigh = ptr(*c.CIHigh - 0.25)
		}, "is negative"},
		{"adjustment absent", func(c *headlineResult) { c.RateShortfallAdjustmentPct = nil }, "rate_shortfall_adjustment_pct"},
		{"ci_high absent", func(c *headlineResult) { c.CIHigh = nil }, "ci_high"},
	} {
		f := newSumFixture(t, false)
		c.mut(&f.ins[1].V.CPUDelta)
		wantRefusal(t, c.name, f.refusals(), c.want)
		if _, err := f.build(); err == nil {
			t.Errorf("%s: summarized", c.name)
		}
	}
	// A nil adjustment is a refusal, not a panic, even when the rest is intact.
	f := newSumFixture(t, false)
	f.ins[0].V.CPUDelta.RateShortfallAdjustmentPct = nil
	if _, err := f.build(); err == nil {
		t.Error("a verdict without the rate adjustment was summarized")
	}
}

// A publishable verdict that lists unpublishable reasons, or whose throughput
// section says otherwise, contradicts itself.
func TestSummaryPublishableConsistency(t *testing.T) {
	f := newSumFixture(t, true)
	f.ins[0].V.Throughput.Publishable = false
	wantRefusal(t, "throughput section", f.refusals(), "throughput false")

	f = newSumFixture(t, false)
	f.ins[1].V.Unpublishable = []string{"x: something"}
	wantRefusal(t, "top-level list", f.refusals(), "publishable is true but the verdict lists 1 unpublishable reasons")
}

// The secondary estimate is not rate-adjusted, so the summary prints the mean
// adjustment next to it.
func TestSummaryShowsMeanRateAdjustment(t *testing.T) {
	// Setup A's adjustments are 0.1, then 0.2 for any middle instances, then
	// 0.3: their mean is 0.2.
	f := newSumFixture(t, false)
	last := protocolInstancesPerSetup - 1
	f.setCPU(0, 0.5, 0.1, 0.9, 1.0)
	for k := 1; k < last; k++ {
		f.setCPU(k, 0.6, 0.1, 1.1, 1.3)
	}
	f.setCPU(last, 0.4, 0.0, 0.8, 1.1)
	s, err := f.build()
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Setups[0].SecondaryMeanRateAdjustmentPct; got < 0.2-1e-9 || got > 0.2+1e-9 {
		t.Errorf("mean rate adjustment = %v, want 0.2", got)
	}
	if !strings.Contains(s.summary(), "not rate-adjusted: the instances' mean rate shortfall adjustment is 0.2000") {
		t.Errorf("the summary does not show the mean adjustment:\n%s", s.summary())
	}
}
