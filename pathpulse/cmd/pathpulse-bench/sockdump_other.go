//go:build !linux

package main

import (
	"context"
	"errors"
)

// dumpFullTCPCookies is linux-only: it reads the kernel's inet_diag.
func dumpFullTCPCookies(context.Context) (map[uint64]struct{}, error) {
	return nil, errors.New("inet_diag dump requires linux")
}
