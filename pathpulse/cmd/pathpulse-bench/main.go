// Command pathpulse-bench is PathPulse's load-generator/benchmark harness.
// It is test/benchmark tooling, not a shipped release artifact: it dials
// TCP connections at controlled rates against an already-running
// `pathpulse run` daemon (started separately, per this project's existing
// pattern for privileged runs) and reads that daemon's own /proc entries
// and HTTP endpoints as an unprivileged observer. It never needs root
// itself.
//
// Three modes:
//
//	pathpulse-bench rate-sweep       [flags]
//	pathpulse-bench cardinality-sweep [flags]
//	pathpulse-bench reconcile         [flags]
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "pathpulse-bench: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	const usage = "usage: pathpulse-bench <rate-sweep|cardinality-sweep|reconcile> [flags]"
	if len(args) == 0 {
		return fmt.Errorf(usage)
	}

	switch args[0] {
	case "rate-sweep":
		return runRateSweepCmd(ctx, args[1:])
	case "reconcile":
		return runReconcileCmd(ctx, args[1:])
	case "cardinality-sweep":
		return runCardinalitySweepCmd(ctx, args[1:])
	default:
		return fmt.Errorf("unknown mode %q; %s", args[0], usage)
	}
}
