//go:build linux

package doctor

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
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
// (a real loopback connect gets a cookie, is owned by its hooks, emits an
// outcome and is deleted), and the per-program recursion misses are readable.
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

// cookieSettle bounds how long cookieHelperCheck waits for the closing hooks
// of its loopback connect: the entry is deleted when the client socket
// reaches CLOSE, which can lag the Close call.
var cookieSettle = 2 * time.Second

// cookieHelperCheck makes one loopback connect and close on the freshly loaded
// map and requires the whole path to work: the fentry hook inserted an entry
// with a nonzero cookie, the state hook found it owned by the socket, emitted
// the outcome and deleted it. A fresh map holds no stale entries, so any
// mismatch counter moving means the skc_cookie read in the hooks does not
// match the cookie the helper returned on this kernel.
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

	var post map[string]uint64
	delta := func(k string) uint64 { return post[k] - pre[k] }
	deadline := time.Now().Add(cookieSettle)
	for {
		post, err = src.ReadStats()
		if err != nil {
			return fail(err.Error())
		}
		if delta("outcome_emitted") >= 1 && delta("metadata_delete_ok") >= 1 {
			break
		}
		if !time.Now().Before(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if delta("cookie_zero") != 0 {
		return fail(fmt.Sprintf("the helper returned 0 for %d connects", delta("cookie_zero")))
	}
	if delta("fentry_entered") == 0 || delta("metadata_insert_ok") == 0 {
		return fail("a loopback connect created no tracked entry")
	}
	mismatches := delta("stale_mismatch_fexit") + delta("stale_mismatch_state_change") +
		delta("stale_mismatch_retransmit") + delta("fexit_stale_same_socket")
	if mismatches != 0 {
		return Check{
			Name: name,
			Detail: fmt.Sprintf("the hooks saw a different owner for the entry of a fresh loopback connect "+
				"(stale_mismatch_fexit=%d stale_mismatch_state_change=%d stale_mismatch_retransmit=%d fexit_stale_same_socket=%d)",
				delta("stale_mismatch_fexit"), delta("stale_mismatch_state_change"),
				delta("stale_mismatch_retransmit"), delta("fexit_stale_same_socket")),
			Hint: "socket ownership matching is broken on this kernel, so every outcome would be lost; this is a PathPulse bug, report it with the kernel version",
		}
	}
	if delta("outcome_emitted") < 1 || delta("metadata_delete_ok") < 1 {
		return Check{
			Name: name,
			Detail: fmt.Sprintf("a loopback connect and close emitted %d outcomes and deleted %d entries, want at least 1 of each",
				delta("outcome_emitted"), delta("metadata_delete_ok")),
			Hint: "the hooks did not complete a connection's life cycle on this kernel; outcomes would be lost",
		}
	}
	return Check{Name: name, Detail: "a loopback connect got a nonzero cookie, was owned by its hooks, emitted its outcome and was deleted", Passed: true}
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
