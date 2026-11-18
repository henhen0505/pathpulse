//go:build linux

package doctor

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

// sourceProbe is the part of *bpf.Source the post-load checks use.
type sourceProbe interface {
	RetransmitVariant() string
	ReadStats() (map[string]uint64, error)
	ReadRecursionMisses() (map[string]uint64, error)
}

// retransmitSelectionCheck reports which retransmit program this kernel's BTF
// selects. It needs no privileges and no loaded program.
func retransmitSelectionCheck(variant func() (string, error)) Check {
	v, err := variant()
	if err != nil {
		return Check{
			Name:   "retransmit selection",
			Detail: err.Error(),
			Hint:   "the kernel's btf_trace_tcp_retransmit_skb has an unrecognized shape; PathPulse supports 3 or 4 parameters",
		}
	}
	return Check{Name: "retransmit selection", Detail: "BTF selects program " + v, Passed: true}
}

// sourceChecks runs against a freshly loaded source: the program the loader
// picked matches what BTF selects, the socket cookie helper works end to end
// (a real loopback connect produces an entry with a cookie), and the
// per-program recursion misses are readable.
func sourceChecks(src sourceProbe, kernelVariant func() (string, error)) []Check {
	checks := []Check{loadedRetransmitCheck(src, kernelVariant)}
	checks = append(checks, cookieHelperCheck(src))
	checks = append(checks, recursionMissCheck(src))
	return checks
}

func loadedRetransmitCheck(src sourceProbe, kernelVariant func() (string, error)) Check {
	loaded := src.RetransmitVariant()
	want, err := kernelVariant()
	switch {
	case err != nil:
		return Check{Name: "retransmit program", Detail: err.Error(), Hint: "could not re-read the kernel BTF"}
	case loaded != want:
		return Check{
			Name:   "retransmit program",
			Detail: fmt.Sprintf("loaded %s but BTF selects %s", loaded, want),
			Hint:   "this is a PathPulse bug; report it with the kernel version",
		}
	}
	return Check{Name: "retransmit program", Detail: "loaded " + loaded, Passed: true}
}

// cookieHelperCheck makes one loopback connect and requires the fentry hook to
// have inserted an entry without a zero cookie.
func cookieHelperCheck(src sourceProbe) Check {
	const name = "socket cookie"
	fail := func(detail string) Check {
		return Check{Name: name, Detail: detail, Hint: "bpf_get_socket_cookie did not work from the fentry hook on this kernel"}
	}
	pre, err := src.ReadStats()
	if err != nil {
		return fail(err.Error())
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return fail(fmt.Sprintf("loopback listener: %v", err))
	}
	defer l.Close()
	accepted := make(chan struct{})
	go func() {
		defer close(accepted)
		if c, err := l.Accept(); err == nil {
			_ = c.Close()
		}
	}()
	c, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		return fail(fmt.Sprintf("loopback connect: %v", err))
	}
	_ = c.Close()
	<-accepted

	post, err := src.ReadStats()
	if err != nil {
		return fail(err.Error())
	}
	delta := func(k string) uint64 { return post[k] - pre[k] }
	if delta("cookie_zero") != 0 {
		return fail(fmt.Sprintf("the helper returned 0 for %d connects", delta("cookie_zero")))
	}
	if delta("fentry_entered") == 0 || delta("metadata_insert_ok") == 0 {
		return fail("a loopback connect created no tracked entry")
	}
	return Check{Name: name, Detail: "a loopback connect got a nonzero cookie", Passed: true}
}

// recursionMissCheck lists every program's recursion misses. They are
// informational: a fresh load normally reads 0 everywhere. state_change_b is
// the second of the two identical close handlers.
func recursionMissCheck(src sourceProbe) Check {
	misses, err := src.ReadRecursionMisses()
	if err != nil {
		return Check{Name: "recursion misses", Detail: err.Error(), Hint: "per-program statistics are unreadable on this kernel"}
	}
	names := make([]string, 0, len(misses))
	for k := range misses {
		names = append(names, k)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, k := range names {
		parts = append(parts, fmt.Sprintf("%s=%d", strings.TrimPrefix(k, "recursion_misses_"), misses[k]))
	}
	return Check{Name: "recursion misses", Detail: strings.Join(parts, " "), Passed: true}
}
