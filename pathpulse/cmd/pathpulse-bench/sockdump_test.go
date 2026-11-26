package main

import (
	"encoding/binary"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// diagRow builds one inet_diag_msg row inside a netlink message.
func diagRow(family, state byte, cookie uint64) []byte {
	le := binary.NativeEndian
	b := make([]byte, nlmsgHdrLen+diagMsgLen)
	le.PutUint32(b[0:], uint32(len(b)))
	le.PutUint16(b[4:], sockDiagByFamily)
	p := b[nlmsgHdrLen:]
	p[0], p[1] = family, state
	le.PutUint32(p[diagCookieOffset:], uint32(cookie))
	le.PutUint32(p[diagCookieOffset+4:], uint32(cookie>>32))
	return b
}

func ctrl(typ uint16, payload []byte) []byte {
	le := binary.NativeEndian
	b := make([]byte, nlmsgHdrLen+len(payload))
	le.PutUint32(b[0:], uint32(len(b)))
	le.PutUint16(b[4:], typ)
	copy(b[nlmsgHdrLen:], payload)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func TestBuildDiagRequest(t *testing.T) {
	b := buildDiagRequest(7)
	le := binary.NativeEndian
	if len(b) != nlmsgHdrLen+diagReqV2Len || le.Uint32(b[0:]) != uint32(len(b)) {
		t.Fatalf("length %d, header says %d", len(b), le.Uint32(b[0:]))
	}
	if le.Uint16(b[4:]) != sockDiagByFamily || le.Uint16(b[6:]) != nlmFRequest|nlmFDump || le.Uint32(b[8:]) != 7 {
		t.Errorf("header type/flags/seq = %d/%#x/%d", le.Uint16(b[4:]), le.Uint16(b[6:]), le.Uint32(b[8:]))
	}
	req := b[nlmsgHdrLen:]
	if req[0] != afINET || req[1] != ipprotoTCP {
		t.Errorf("family/protocol = %d/%d", req[0], req[1])
	}
	mask := le.Uint32(req[4:])
	for state := range 14 {
		want := state != 0 && state != tcpStateTimeWait && state != tcpStateNewSynRecv && state <= 12
		if got := mask&(1<<state) != 0; got != want {
			t.Errorf("state %d requested = %v, want %v", state, got, want)
		}
	}
	// Established, SYN_SENT and CLOSE_WAIT are in; TIME_WAIT is out.
	for _, s := range []int{1, 2, 8, 10} {
		if mask&(1<<s) == 0 {
			t.Errorf("state %d not requested", s)
		}
	}
	if le.Uint32(req[8+40:]) != ^uint32(0) || le.Uint32(req[8+44:]) != ^uint32(0) {
		t.Error("cookie is not INET_DIAG_NOCOOKIE")
	}
}

func TestParseDiagReply(t *testing.T) {
	got := map[uint64]struct{}{}
	var buf []byte
	buf = append(buf, diagRow(afINET, 1, 0x0000000200000001)...) // ESTABLISHED, cookie spans both halves
	buf = append(buf, diagRow(afINET, 2, 42)...)                 // SYN_SENT
	buf = append(buf, diagRow(afINET, tcpStateTimeWait, 99)...)  // TIME_WAIT carries the dead socket's cookie
	buf = append(buf, diagRow(afINET, tcpStateNewSynRecv, 98)...)
	buf = append(buf, diagRow(afINET, 1, 0)...)          // no cookie
	buf = append(buf, diagRow(afINET, 1, ^uint64(0))...) // INET_DIAG_NOCOOKIE
	buf = append(buf, ctrl(nlmsgDone, []byte{0, 0, 0, 0})...)
	done, err := parseDiagReply(buf, got)
	if err != nil || !done {
		t.Fatalf("done %v err %v", done, err)
	}
	if len(got) != 2 {
		t.Errorf("cookies = %v, want the ESTABLISHED and SYN_SENT ones only", got)
	}
	if _, ok := got[0x0000000200000001]; !ok {
		t.Error("the 64-bit cookie (high half 2, low half 1) was not reassembled")
	}
	if _, ok := got[99]; ok {
		t.Error("a TIME_WAIT row's cookie was taken")
	}
}

func TestParseDiagReplyContinuesAcrossReads(t *testing.T) {
	got := map[uint64]struct{}{}
	done, err := parseDiagReply(diagRow(afINET, 1, 5), got)
	if err != nil || done {
		t.Fatalf("first read: done %v err %v", done, err)
	}
	done, err = parseDiagReply(append(diagRow(afINET, 1, 6), ctrl(nlmsgDone, []byte{0, 0, 0, 0})...), got)
	if err != nil || !done || len(got) != 2 {
		t.Errorf("second read: done %v err %v cookies %v", done, err, got)
	}
}

func TestParseDiagReplyErrors(t *testing.T) {
	le := binary.NativeEndian
	errno := make([]byte, 4)
	eperm := int32(-1)
	le.PutUint32(errno, uint32(eperm)) // -EPERM
	tests := []struct {
		name string
		buf  []byte
		want string
	}{
		{"netlink error", ctrl(nlmsgError, errno), "errno 1"},
		{"short error", ctrl(nlmsgError, []byte{1}), "short"},
		{"truncated row", func() []byte { b := diagRow(afINET, 1, 1); le.PutUint32(b[0:], uint32(len(b)-8)); return b[:len(b)-8] }(), "inet_diag row"},
		{"length beyond buffer", func() []byte { b := diagRow(afINET, 1, 1); le.PutUint32(b[0:], 9999); return b }(), "bytes left"},
		{"wrong family", diagRow(10, 1, 1), "family 10"},
		{"unknown type", ctrl(77, nil), "type 77"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseDiagReply(tt.buf, map[uint64]struct{}{})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want containing %q", err, tt.want)
			}
		})
	}
	// An ack (error 0) and a no-op are not errors.
	if _, err := parseDiagReply(append(ctrl(nlmsgError, []byte{0, 0, 0, 0}), ctrl(nlmsgNoop, nil)...), map[uint64]struct{}{}); err != nil {
		t.Errorf("ack/noop: %v", err)
	}
}

// TestCensusFlagMatchesBPF keeps censusFlagOutcomeClaimed in step with the C
// source it mirrors.
func TestCensusFlagMatchesBPF(t *testing.T) {
	src, err := os.ReadFile("../../internal/bpf/connect.bpf.c")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`#define\s+PATHPULSE_FLAG_OUTCOME_CLAIMED\s+\(1ULL\s*<<\s*(\d+)\)`).FindSubmatch(src)
	if m == nil {
		t.Fatal("PATHPULSE_FLAG_OUTCOME_CLAIMED not found in connect.bpf.c")
	}
	bit, _ := strconv.Atoi(string(m[1]))
	if censusFlagOutcomeClaimed != 1<<bit {
		t.Errorf("censusFlagOutcomeClaimed = %#x, connect.bpf.c has bit %d", censusFlagOutcomeClaimed, bit)
	}
}
