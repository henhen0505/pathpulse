// Command dial-helper is a minimal test fixture for
// TestRetransmitAttribution: given an address and a duration, it dials the
// address over and over (one connection at a time, closing each) until it
// is killed or the duration runs out. Its purpose is identity, not
// behavior -- the kernel derives comm from the exec'd filename, so building
// this once and exec'ing it under two different filenames gives two
// openers a distinct, unambiguous identity without needing two separate
// binaries.
//
// It dials repeatedly rather than once because the fault lab drops packets
// only on the client's egress: a single connection retransmits only if its
// SYN or FIN happens to be dropped, which under 50% loss is roughly a 75%
// chance per opener. Repeated dials make "this opener produced a
// retransmit" a near certainty within a few seconds. The duration is a
// backstop so an orphaned helper (e.g. the test binary was SIGKILLed before
// its cleanup ran) cannot dial forever; the test normally kills it first.
package main

import (
	"fmt"
	"net"
	"os"
	"time"
)

const (
	perDialTimeout = 5 * time.Second
	// dialPause rate-limits the loop (~20 dials/s at most) so a dial that
	// fails instantly, e.g. once the lab's namespace is gone, cannot spin.
	dialPause = 50 * time.Millisecond
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: dial-helper HOST:PORT MAX_DURATION")
		os.Exit(2)
	}
	addr := os.Args[1]
	maxDuration, err := time.ParseDuration(os.Args[2])
	if err != nil || maxDuration <= 0 {
		fmt.Fprintf(os.Stderr, "dial-helper: invalid MAX_DURATION %q\n", os.Args[2])
		os.Exit(2)
	}

	stopAt := time.Now().Add(maxDuration)
	for time.Now().Before(stopAt) {
		conn, err := net.DialTimeout("tcp4", addr, perDialTimeout)
		if err == nil {
			_ = conn.Close()
		}
		time.Sleep(dialPause)
	}
}
