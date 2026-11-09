package main

import (
	"fmt"
	"net"
)

// normalizeTarget resolves s to a numeric IPv4 "ip:port". The daemon keys
// edges by numeric address, so "localhost:9000" would never match its
// "127.0.0.1" edge; the resolved form is used both for dialing and for
// matching.
func normalizeTarget(s string) (string, error) {
	addr, err := net.ResolveTCPAddr("tcp4", s)
	if err != nil {
		return "", fmt.Errorf("--target %q: %w (IPv4 ip:port or hostname:port only)", s, err)
	}
	if addr.IP == nil || addr.IP.IsUnspecified() {
		return "", fmt.Errorf("--target %q: no destination address", s)
	}
	if addr.Port <= 0 {
		return "", fmt.Errorf("--target %q: port must be 1..65535", s)
	}
	return addr.String(), nil
}
