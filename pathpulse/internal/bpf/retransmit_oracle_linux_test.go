//go:build linux

package bpf

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// retransmitVariantByRelease is the retransmit program each tested kernel
// must load, keyed by the exact uname -r. The tracepoint gained its third
// argument (int err) in upstream v6.17, so the major version says nothing;
// only the kernel's own tracepoint format file does. The stock linux-aws 7.0
// kernel is added once its exact release is known.
var retransmitVariantByRelease = map[string]string{
	"6.6.87.2-microsoft-standard-WSL2": retransmitV6, // linux-msft-wsl-6.6.87.2: 2-arg TP_PROTO
	"6.8.0-149-generic":                retransmitV6, // upstream v6.8: 2-arg
	"7.0.0-43-generic":                 retransmitV7, // upstream v7.0: 3-arg
}

var retransmitFormatPaths = []string{
	"/sys/kernel/tracing/events/tcp/tcp_retransmit_skb/format",
	"/sys/kernel/debug/tracing/events/tcp/tcp_retransmit_skb/format",
}

// variantFromTraceFormat reads a tracepoint format file: an "int err" field
// means the 3-argument tracepoint (v7), its absence the 2-argument one (v6).
func variantFromTraceFormat(format string) string {
	for _, line := range strings.Split(format, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "field:int err;") {
			return retransmitV7
		}
	}
	return retransmitV6
}

// expectedRetransmitVariant returns the table's variant for release, then
// cross-checks it against the kernel's format file when that is readable.
// readable is false when no format file could be read.
func expectedRetransmitVariant(release string, readFormat func() (string, error)) (want string, readable bool, err error) {
	want, ok := retransmitVariantByRelease[release]
	if !ok {
		return "", false, fmt.Errorf("kernel %q is not in the retransmit variant table: "+
			"add it only after checking its tcp_retransmit_skb tracepoint format file", release)
	}
	format, rerr := readFormat()
	if rerr != nil {
		return want, false, nil
	}
	if got := variantFromTraceFormat(format); got != want {
		return "", true, fmt.Errorf("kernel %q: the table says %s but the tracepoint format file says %s", release, want, got)
	}
	return want, true, nil
}

func readRetransmitFormat() (string, error) {
	var errs []string
	for _, p := range retransmitFormatPaths {
		b, err := os.ReadFile(p)
		if err == nil {
			return string(b), nil
		}
		errs = append(errs, err.Error())
	}
	return "", fmt.Errorf("no readable format file: %s", strings.Join(errs, "; "))
}

const retransmitFormatV6 = `name: tcp_retransmit_skb
ID: 1234
format:
	field:unsigned short common_type;	offset:0;	size:2;	signed:0;

	field:const void * skbaddr;	offset:8;	size:8;	signed:0;
	field:const void * skaddr;	offset:16;	size:8;	signed:0;
	field:int state;	offset:24;	size:4;	signed:1;
	field:__u16 sport;	offset:28;	size:2;	signed:0;

print fmt: "skbaddr=%p"
`

const retransmitFormatV7 = `name: tcp_retransmit_skb
ID: 1234
format:
	field:unsigned short common_type;	offset:0;	size:2;	signed:0;

	field:const void * skbaddr;	offset:8;	size:8;	signed:0;
	field:const void * skaddr;	offset:16;	size:8;	signed:0;
	field:int state;	offset:24;	size:4;	signed:1;
	field:__u16 sport;	offset:28;	size:2;	signed:0;
	field:int err;	offset:60;	size:4;	signed:1;

print fmt: "skbaddr=%p err=%d"
`

func TestVariantFromTraceFormat(t *testing.T) {
	if got := variantFromTraceFormat(retransmitFormatV6); got != retransmitV6 {
		t.Errorf("2-arg format: %s, want %s", got, retransmitV6)
	}
	if got := variantFromTraceFormat(retransmitFormatV7); got != retransmitV7 {
		t.Errorf("3-arg format: %s, want %s", got, retransmitV7)
	}
}

func TestExpectedRetransmitVariant(t *testing.T) {
	format := func(s string) func() (string, error) { return func() (string, error) { return s, nil } }
	unreadable := func() (string, error) { return "", fmt.Errorf("denied") }

	for release, want := range retransmitVariantByRelease {
		f := format(retransmitFormatV6)
		if want == retransmitV7 {
			f = format(retransmitFormatV7)
		}
		got, readable, err := expectedRetransmitVariant(release, f)
		if err != nil || got != want || !readable {
			t.Errorf("%s: got %q readable=%v err=%v, want %q", release, got, readable, err, want)
		}
	}

	if _, _, err := expectedRetransmitVariant("9.9.9-unknown", format(retransmitFormatV6)); err == nil {
		t.Error("an unknown release was accepted")
	}
	if _, _, err := expectedRetransmitVariant("6.8.0-149-generic", format(retransmitFormatV7)); err == nil {
		t.Error("a table and format disagreement was accepted")
	}
	got, readable, err := expectedRetransmitVariant("7.0.0-43-generic", unreadable)
	if err != nil || readable || got != retransmitV7 {
		t.Errorf("unreadable format: got %q readable=%v err=%v, want the table's v7", got, readable, err)
	}
}
