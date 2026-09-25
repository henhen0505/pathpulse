package main

import (
	"fmt"
	"io"

	pathbpf "pathpulse/internal/bpf"
)

// Version is overridable at build time, e.g. -ldflags "-X main.Version=v0.3.0".
var Version = "dev"

func version(stdout io.Writer) error {
	_, err := fmt.Fprintf(stdout, "pathpulse %s (event schema v%d)\n", Version, pathbpf.SchemaVersionV2)
	return err
}
