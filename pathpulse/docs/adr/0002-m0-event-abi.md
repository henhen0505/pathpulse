# ADR 0002: Fixed 64-byte M0 event ABI

- Status: accepted
- Date: 2026-09-06

## Decision

M0 emits one 64-byte `event_v1` record at `fentry/tcp_connect` for locally
initiated IPv4 TCP sockets. The event is called `connect_started`.

| Offset | Size | Field | Encoding |
|---:|---:|---|---|
| 0 | 2 | schema version | native endian, value 1 |
| 2 | 1 | event kind | value 1 (`connect_started`) |
| 3 | 1 | address family | value 2 (IPv4) |
| 4 | 4 | reserved | zero |
| 8 | 8 | observed timestamp | native endian, monotonic ns |
| 16 | 8 | cgroup ID | native endian |
| 24 | 4 | TGID | native endian |
| 28 | 4 | TID | native endian |
| 32 | 4 | UID | native endian |
| 36 | 4 | source address | network-order bytes |
| 40 | 4 | destination address | network-order bytes |
| 44 | 2 | source port | network order |
| 46 | 2 | destination port | network order |
| 48 | 16 | command | NUL-terminated when shorter than 16 bytes |

The C compiler asserts the size and important offsets. Go decodes a fixture
built by explicit offsets instead of serializing its own mirror struct.

## Semantic boundary

`tcp_connect` is an internal kernel function reached after some earlier setup.
The event proves neither syscall completion nor handshake success, and it misses
attempts that fail before this function. M1 adds outcome correlation using
`tcp_v4_connect` entry/exit plus TCP state observations.

## Loss contract

Ring-buffer reservation is nonblocking and can fail. The BPF program increments
a per-CPU reservation-failure counter. A submitted record may still be lost if
the user-space agent dies before reading it. No exactly-once claim is made.

