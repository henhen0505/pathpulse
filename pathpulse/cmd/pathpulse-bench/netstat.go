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

// TcpExt counters recorded next to the overflow count: TWRecycled is a
// TIME_WAIT socket reused by a new connect, TWKilled one reaped early.
const (
	counterTWRecycled = "TWRecycled"
	counterTWKilled   = "TWKilled"
)

// twReading is one TcpExt counter read.
type twReading struct {
	v   uint64
	err error
}

// twCounters is one reading of the three TIME_WAIT counters.
type twCounters struct {
	overflow, recycled, killed twReading
}

// readTWCounters reads /proc/net/netstat once and parses the three counters
// from it. A counter that cannot be read carries its own error.
func readTWCounters(readFile func(string) ([]byte, error)) twCounters {
	data, err := readFile(netstatPath)
	if err != nil {
		r := twReading{err: fmt.Errorf("read %s: %w", netstatPath, err)}
		return twCounters{overflow: r, recycled: r, killed: r}
	}
	read := func(name string) twReading {
		v, err := parseNetstatCounter(string(data), name)
		return twReading{v: v, err: err}
	}
	return twCounters{overflow: read(counterTWOverflow), recycled: read(counterTWRecycled), killed: read(counterTWKilled)}
}

// twDeltas is the change of the three TIME_WAIT counters over a span. A counter
// that could not be read, or went backwards, is nil with the reason in its
// note; the notes are diagnostics. The overflow delta is gated for a fixed load
// (see fixedGates); the other two are never gated.
type twDeltas struct {
	TWOverflowDelta *uint64 `json:"tcp_tw_overflow_delta"`
	TWOverflowNote  string  `json:"tcp_tw_overflow_note,omitempty"`
	TWRecycledDelta *uint64 `json:"tcp_tw_recycled_delta"`
	TWRecycledNote  string  `json:"tcp_tw_recycled_note,omitempty"`
	TWKilledDelta   *uint64 `json:"tcp_tw_killed_delta"`
	TWKilledNote    string  `json:"tcp_tw_killed_note,omitempty"`
}

// recordTWDeltas sets the deltas from the start reading and a read now.
func (d *twDeltas) recordTWDeltas(readFile func(string) ([]byte, error), start twCounters) {
	end := readTWCounters(readFile)
	d.TWOverflowDelta, d.TWOverflowNote = twDelta(start.overflow, end.overflow)
	d.TWRecycledDelta, d.TWRecycledNote = twDelta(start.recycled, end.recycled)
	d.TWKilledDelta, d.TWKilledNote = twDelta(start.killed, end.killed)
}

func twDelta(start, end twReading) (*uint64, string) {
	if start.err != nil {
		return nil, unavailableErr(start.err)
	}
	if end.err != nil {
		return nil, unavailableErr(end.err)
	}
	d, err := netstatDelta(start.v, end.v)
	if err != nil {
		return nil, unavailableErr(err)
	}
	return &d, ""
}
