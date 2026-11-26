// Command pathpulse-bench is PathPulse's load-generator/benchmark harness.
// It is test/benchmark tooling, not a shipped release artifact. It dials
// TCP connections at controlled rates and reads the daemon's /proc entries
// and HTTP endpoints. rate-sweep, cardinality-sweep and reconcile run
// against an already-running `pathpulse run` daemon; run them with sudo so
// the daemon's build info and BPF map memory can be read. overhead starts
// and stops its own daemon and always needs root.
//
// Seven modes:
//
//	pathpulse-bench rate-sweep       [flags]
//	pathpulse-bench cardinality-sweep [flags]
//	pathpulse-bench reconcile         [flags]
//	pathpulse-bench ground-truth      [flags]   (closed-load live-stream join; the pre-fix negative control)
//	pathpulse-bench overhead          [flags]   (starts its own daemon; needs root)
//	pathpulse-bench overhead-report   [flags]   (analyzes overhead reports; no root)
//	pathpulse-bench overhead-summary  [flags]   (combines per-instance verdicts per kernel setup; no root)
package main

import (
	"context"
	"fmt"
	"os"
	"syscall"
)

func main() {
	ctx, cancel := notifyRoot(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "pathpulse-bench: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	const usage = "usage: pathpulse-bench <rate-sweep|cardinality-sweep|reconcile|ground-truth|overhead|overhead-report|overhead-summary> [flags]"
	if len(args) == 0 {
		return fmt.Errorf(usage)
	}

	switch args[0] {
	case "rate-sweep":
		return runRateSweepCmd(ctx, args[1:])
	case "overhead-report":
		return runOverheadReportCmd(args[1:])
	case "overhead-summary":
		return runOverheadSummaryCmd(args[1:])
	case "overhead":
		return runOverheadCmd(ctx, args[1:])
	case "reconcile":
		return runReconcileCmd(ctx, args[1:])
	case "ground-truth":
		return runGroundTruthCmd(ctx, args[1:])
	case "cardinality-sweep":
		return runCardinalitySweepCmd(ctx, args[1:])
	default:
		return fmt.Errorf("unknown mode %q; %s", args[0], usage)
	}
}
