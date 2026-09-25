// Command dial-helper is a minimal test fixture for
// TestRetransmitAttribution: it dials the address given as its one CLI
// argument once and exits. Its purpose is identity, not behavior -- the
// kernel derives comm from the exec'd filename, so building this once and
// exec'ing it under two different filenames gives two dials a distinct,
// unambiguous opener identity without needing two separate binaries.
package main

import (
	"net"
	"os"
	"time"
)

func main() {
	conn, err := net.DialTimeout("tcp4", os.Args[1], 15*time.Second)
	if err == nil {
		_ = conn.Close()
	}
	os.Exit(0)
}
