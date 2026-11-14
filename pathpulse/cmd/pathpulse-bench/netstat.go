package main

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	netstatPath          = "/proc/net/netstat"
	counterTWOverflow    = "TCPTimeWaitOverflow"
	netstatTCPExtSection = "TcpExt:"
)

// parseNetstatCounter returns one TcpExt counter from /proc/net/netstat. The
// file holds a header line of names and a value line per protocol, both
// starting "TcpExt:"; the counter is matched by name, never by position,
// because the set of columns differs between kernels.
func parseNetstatCounter(content, name string) (uint64, error) {
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		names := strings.Fields(line)
		if len(names) == 0 || names[0] != netstatTCPExtSection {
			continue
		}
		if i+1 >= len(lines) {
			return 0, fmt.Errorf("%s header has no value line", netstatTCPExtSection)
		}
		vals := strings.Fields(lines[i+1])
		if len(vals) == 0 || vals[0] != netstatTCPExtSection {
			return 0, fmt.Errorf("%s header is not followed by a %s value line", netstatTCPExtSection, netstatTCPExtSection)
		}
		if len(vals) != len(names) {
			return 0, fmt.Errorf("%s has %d names but %d values", netstatTCPExtSection, len(names)-1, len(vals)-1)
		}
		for j := 1; j < len(names); j++ {
			if names[j] != name {
				continue
			}
			v, err := strconv.ParseUint(vals[j], 10, 64)
			if err != nil {
				return 0, fmt.Errorf("parse %s %q: %w", name, vals[j], err)
			}
			return v, nil
		}
		return 0, fmt.Errorf("no %s counter in %s", name, netstatPath)
	}
	return 0, fmt.Errorf("no %s section in %s", netstatTCPExtSection, netstatPath)
}

func readNetstatCounter(readFile func(string) ([]byte, error), name string) (uint64, error) {
	data, err := readFile(netstatPath)
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", netstatPath, err)
	}
	return parseNetstatCounter(string(data), name)
}

// netstatDelta is end minus start; a counter that went backwards (a reset or
// a wrap) has no meaningful delta.
func netstatDelta(start, end uint64) (uint64, error) {
	if end < start {
		return 0, fmt.Errorf("counter went backwards (%d to %d)", start, end)
	}
	return end - start, nil
}
