package main

// The analyzing binary. overhead-report and overhead-summary re-derive every
// gate and bound from the recorded inputs, so a result is only as trustworthy
// as the binary that did it: a modified tree could carry an edited constant.
// Both commands record their own build in their output, and overhead-summary
// refuses verdicts whose analyzer is not one clean, known build.

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
)

// Unpublishable reason code owned by this file.
const codeAnalyzerRevisionMismatch = "analyzer_revision_mismatch"

// analyzerBuildInfo reads this binary's build info. It is a variable only so
// tests can stand in for a stamped build, which a test binary never is.
var analyzerBuildInfo = debug.ReadBuildInfo

// analyzerBinary is the build identity of the running binary, in the form the
// collectors record for the bench and the daemon.
func analyzerBinary() binaryInfo {
	bi, ok := analyzerBuildInfo()
	if !ok || bi == nil {
		return binaryInfo{
			VCS:         vcsInfo{Revision: "unknown", Modified: "unknown"},
			GoVersion:   runtime.Version(),
			Race:        raceUnknown,
			Unavailable: "build info is not available",
		}
	}
	return binaryFromBuildInfo(bi)
}

// analyzerProblems lists how an analyzer build is not a clean, known one. An
// unreadable build, an unknown revision and a modified tree all count.
func analyzerProblems(b binaryInfo) []string {
	out := binaryProblems("analyzer binary", b)
	if b.Unavailable != "" {
		out = append(out, "analyzer binary: build info unavailable ("+b.Unavailable+")")
	}
	return out
}

// analyzerMismatchReason is the unpublishable reason for an analyzer built from
// a different revision than the inputs' bench binary. An unknown analyzer
// revision is a dirty finding already, so it is not repeated here.
func analyzerMismatchReason(analyzer binaryInfo, benchRevision string) string {
	if r := analyzer.VCS.Revision; r == "" || r == "unknown" || r == benchRevision {
		return ""
	}
	return fmt.Sprintf("%s: the analyzer was built from revision %q, the inputs' bench binary from %q", codeAnalyzerRevisionMismatch, analyzer.VCS.Revision, benchRevision)
}

// analyzerLabel is a short description of an analyzer build for messages.
func analyzerLabel(b binaryInfo) string {
	return strings.TrimSpace(fmt.Sprintf("revision %s, modified %s, %s", b.VCS.Revision, b.VCS.Modified, b.GoVersion))
}
