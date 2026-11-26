//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

const (
	diagRecvBuf     = 1 << 16
	diagRecvTimeout = 5 // seconds, per receive
)

// dumpFullTCPCookies asks the kernel, over NETLINK_SOCK_DIAG, for every full
// AF_INET TCP socket in this network namespace and returns their cookies.
func dumpFullTCPCookies(ctx context.Context) (map[uint64]struct{}, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_INET_DIAG)
	if err != nil {
		return nil, fmt.Errorf("inet_diag socket: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	tv := unix.Timeval{Sec: diagRecvTimeout}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return nil, fmt.Errorf("inet_diag receive timeout: %w", err)
	}
	if err := unix.Sendto(fd, buildDiagRequest(1), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("inet_diag request: %w", err)
	}
	cookies := make(map[uint64]struct{})
	buf := make([]byte, diagRecvBuf)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return nil, fmt.Errorf("inet_diag receive: %w", err)
		}
		done, err := parseDiagReply(buf[:n], cookies)
		if err != nil {
			return nil, err
		}
		if done {
			return cookies, nil
		}
	}
}
