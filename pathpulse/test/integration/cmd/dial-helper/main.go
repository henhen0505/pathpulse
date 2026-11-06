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
	"strconv"
	"time"
)

const (
	perDialTimeout = 5 * time.Second
	// dialPause rate-limits the loop (~20 dials/s at most) so a dial that
	// fails instantly, e.g. once the lab's namespace is gone, cannot spin.
	dialPause = 50 * time.Millisecond
)

func main() {
	if len(os.Args) != 3 && len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: dial-helper HOST:PORT MAX_DURATION [MAX_DIALS]")
		os.Exit(2)
	}
	addr := os.Args[1]
	maxDuration, err := time.ParseDuration(os.Args[2])
	if err != nil || maxDuration <= 0 {
		fmt.Fprintf(os.Stderr, "dial-helper: invalid MAX_DURATION %q\n", os.Args[2])
		os.Exit(2)
	}

	// With MAX_DIALS the helper dials back to back with no pause, prints
	// "ready" once the first dial has finished, and exits after that many
	// dials. Without it the behavior is the paced loop described above.
	maxDials := 0
	if len(os.Args) == 4 {
		maxDials, err = strconv.Atoi(os.Args[3])
		if err != nil || maxDials <= 0 {
			fmt.Fprintf(os.Stderr, "dial-helper: invalid MAX_DIALS %q\n", os.Args[3])
			os.Exit(2)
		}
	}

	stopAt := time.Now().Add(maxDuration)
	for dials := 0; time.Now().Before(stopAt); {
		conn, err := net.DialTimeout("tcp4", addr, perDialTimeout)
		if err == nil {
			_ = conn.Close()
		}
		dials++
		if maxDials == 0 {
			time.Sleep(dialPause)
			continue
		}
		if dials == 1 {
			fmt.Println("ready")
		}
		if dials >= maxDials {
			return
		}
	}
}
