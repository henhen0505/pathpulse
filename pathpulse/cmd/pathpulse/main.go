package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"pathpulse/internal/doctor"
)

// defaultSocketPath is shared by the daemon (run_linux.go, which binds it)
// and the thin clients (live.go/top.go, which dial it).
const defaultSocketPath = "/run/pathpulse/pathpulse.sock"

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := execute(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "pathpulse: %v\n", err)
		os.Exit(1)
	}
}

func execute(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: pathpulse <doctor|run|live|top|version>")
	}

	switch args[0] {
	case "doctor":
		const doctorUsage = "usage: pathpulse doctor [--socket path]"
		flags := flag.NewFlagSet("doctor", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		socketPath := flags.String("socket", defaultSocketPath, "pathpulse run's Unix socket path")
		if err := flags.Parse(args[1:]); err != nil {
			return fmt.Errorf("%s: %w", doctorUsage, err)
		}
		if flags.NArg() != 0 {
			return errors.New(doctorUsage)
		}
		report := doctor.Run(*socketPath)
		if err := report.Render(stdout); err != nil {
			return err
		}
		if !report.Ready() {
			return errors.New("host is not ready for PathPulse M1")
		}
		return nil
	case "run":
		return run(ctx, args[1:], stdout)
	case "live":
		return live(ctx, args[1:], stdout)
	case "top":
		return top(ctx, args[1:], stdout)
	case "version":
		return version(stdout)
	default:
		return fmt.Errorf("unknown command %q; usage: pathpulse <doctor|run|live|top|version>", args[0])
	}
}
