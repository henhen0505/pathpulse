package main

// inet_diag request building and reply parsing (NETLINK_SOCK_DIAG,
// SOCK_DIAG_BY_FAMILY). Kept free of syscalls so it is testable anywhere;
// sockdump_linux.go does the I/O.
//
// Layouts (linux/netlink.h, linux/inet_diag.h; netlink uses host byte order):
//
//	nlmsghdr          16 bytes: len u32, type u16, flags u16, seq u32, pid u32
//	inet_diag_req_v2  56 bytes: family u8, protocol u8, ext u8, pad u8,
//	                  states u32, then inet_diag_sockid (48 bytes)
//	inet_diag_sockid  48 bytes: sport u16, dport u16, src [16], dst [16],
//	                  if u32, cookie [2]u32
//	inet_diag_msg     72 bytes: family u8, state u8, timer u8, retrans u8,
//	                  inet_diag_sockid, expires u32, rqueue u32, wqueue u32,
//	                  uid u32, inode u32
//
// idiag_cookie[0] is the low half and [1] the high half of the socket cookie.

import (
	"encoding/binary"
	"fmt"
)

const (
	nlmsgHdrLen        = 16
	nlmsgNoop          = 1
	nlmsgError         = 2
	nlmsgDone          = 3
	nlmFRequest        = 0x1
	nlmFDump           = 0x300
	sockDiagByFamily   = 20
	diagReqV2Len       = 56
	diagMsgLen         = 72
	diagCookieOffset   = 4 + 2 + 2 + 16 + 16 + 4 // inside inet_diag_msg
	afINET             = 2
	ipprotoTCP         = 6
	tcpStateTimeWait   = 6
	tcpStateNewSynRecv = 12
	diagNoCookie       = ^uint64(0)
)

// fullSocketStates is the idiag_states mask: every TCP state except the unused
// 0, TIME_WAIT (6) and NEW_SYN_RECV (12), the two states whose rows are not
// full sockets.
const fullSocketStates uint32 = (1<<13 - 1) &^ 1 &^ (1 << tcpStateTimeWait) &^ (1 << tcpStateNewSynRecv)

// buildDiagRequest is the dump request for AF_INET full TCP sockets.
func buildDiagRequest(seq uint32) []byte {
	b := make([]byte, nlmsgHdrLen+diagReqV2Len)
	le := binary.NativeEndian
	le.PutUint32(b[0:], uint32(len(b)))
	le.PutUint16(b[4:], sockDiagByFamily)
	le.PutUint16(b[6:], nlmFRequest|nlmFDump)
	le.PutUint32(b[8:], seq)
	req := b[nlmsgHdrLen:]
	req[0], req[1] = afINET, ipprotoTCP
	le.PutUint32(req[4:], fullSocketStates)
	// The cookie is ignored by a dump; INET_DIAG_NOCOOKIE is its "none".
	le.PutUint32(req[8+40:], ^uint32(0))
	le.PutUint32(req[8+44:], ^uint32(0))
	return b
}

// parseDiagReply adds the cookie of every full-socket row in buf to into. It
// returns true at NLMSG_DONE. A netlink error message, a truncated message
// or a row of the wrong family is an error. TIME_WAIT and request rows are
// skipped, whatever the mask asked for.
func parseDiagReply(buf []byte, into map[uint64]struct{}) (done bool, err error) {
	le := binary.NativeEndian
	for len(buf) >= nlmsgHdrLen {
		n := int(le.Uint32(buf[0:]))
		typ := le.Uint16(buf[4:])
		if n < nlmsgHdrLen || n > len(buf) {
			return false, fmt.Errorf("netlink message length %d with %d bytes left", n, len(buf))
		}
		payload := buf[nlmsgHdrLen:n]
		switch typ {
		case nlmsgDone:
			return true, nil
		case nlmsgNoop:
		case nlmsgError:
			if len(payload) < 4 {
				return false, fmt.Errorf("short netlink error message")
			}
			if code := int32(le.Uint32(payload)); code != 0 {
				return false, fmt.Errorf("inet_diag dump refused: errno %d", -code)
			}
		case sockDiagByFamily:
			if len(payload) < diagMsgLen {
				return false, fmt.Errorf("inet_diag row of %d bytes, want %d", len(payload), diagMsgLen)
			}
			if payload[0] != afINET {
				return false, fmt.Errorf("inet_diag row of family %d in an AF_INET dump", payload[0])
			}
			if st := payload[1]; st != tcpStateTimeWait && st != tcpStateNewSynRecv {
				c := uint64(le.Uint32(payload[diagCookieOffset:])) | uint64(le.Uint32(payload[diagCookieOffset+4:]))<<32
				if c != 0 && c != diagNoCookie {
					into[c] = struct{}{}
				}
			}
		default:
			return false, fmt.Errorf("unexpected netlink message type %d", typ)
		}
		next := (n + 3) &^ 3
		if next > len(buf) {
			next = len(buf)
		}
		buf = buf[next:]
	}
	return false, nil
}
