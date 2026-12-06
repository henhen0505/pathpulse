package main

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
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

// rejectDaemonTarget refuses a target equal to the daemon's own HTTP address
// (both normalized): the bench's polling connects would then be
// indistinguishable from its generator's.
func rejectDaemonTarget(target, metricsAddr string) error {
	u, err := url.Parse(metricsAddr)
	if err != nil || u.Host == "" {
		return fmt.Errorf("--http %q: cannot read the daemon address", metricsAddr)
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "80")
	}
	daemon, err := normalizeTarget(host)
	if err != nil {
		return fmt.Errorf("--http %q: %w", metricsAddr, err)
	}
	if target == daemon {
		return fmt.Errorf("--target %s is the daemon's HTTP address; the bench's own polling connects would count as generator dials", target)
	}
	return nil
}

// daemonEndpoint is the daemon's HTTP address as the "ip:port" the agent sees
// the bench connect to, or "" when the base URL's host is not an IPv4 literal.
func daemonEndpoint(metricsAddr string) string {
	u, err := url.Parse(metricsAddr)
	if err != nil || u.Host == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "80"
	}
	ap, err := netip.ParseAddrPort(net.JoinHostPort(u.Hostname(), port))
	if err != nil || !ap.Addr().Is4() {
		return ""
	}
	return ap.String()
}
