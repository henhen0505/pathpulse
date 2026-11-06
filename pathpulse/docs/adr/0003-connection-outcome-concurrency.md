# ADR 0003: At-most-one connection outcome under concurrent hooks

- Status: accepted for M1 implementation
- Date: 2026-09-06

## Decision

M1 will correlate `tcp_v4_connect` entry/exit with IPv4 TCP state observations
using a bounded, preallocated `BPF_MAP_TYPE_HASH` keyed by the in-kernel socket
pointer. The pointer never crosses the event ABI.

Each value has one naturally aligned 64-bit monotonic state word. Hooks publish
immutable snapshots first and then atomically OR their ready flag into that
word. Outcome emission uses `OUTCOME_CLAIMED`, `OUTCOME_DONE`, and
`OUTCOME_DROPPED`; cleanup uses a separate `DELETE_CLAIMED` flag. The object is
never dereferenced after its map entry is deleted.

The defensible guarantee is:

> For each metadata entry that survives until a terminal observation, at most
> one connection-outcome record is committed to the kernel ring buffer. If
> reservation fails, the outcome is deliberately dropped once, counted, and
> never retried.

This is not exactly-once delivery. Ring reservation can fail, the map can reject
an insertion at capacity, and the agent can exit after submission but before
consumption.

## Why a normal hash map

At capacity, a normal hash rejects the new entry and lets PathPulse count the
precise loss. An LRU hash may silently evict an older live entry. A later lookup
miss cannot prove eviction because pre-agent sockets, inbound sockets, and
shutdown races also miss.

Insertion uses `BPF_NOEXIST`. `EEXIST` is counted as a stale-entry collision and
does not overwrite the existing entry. The kernel only enters `tcp_v4_connect`
for a socket in `TCP_CLOSE` (`net/ipv4/af_inet.c`), so no live attempt can still
be tracked for that pointer: an existing entry is stale, left by an earlier use of that pointer
whose cleanup hook did not run. Because an entry is never expired, the hook
that creates entries (fentry on `tcp_v4_connect`) must attach last, after every
hook that completes or deletes them, and detach first.

Paths that can still leave a stale entry, with no expiry to heal it:

- A skipped fexit (the connect never completes the hook) or a skipped
  `TCP_CLOSE` cleanup, for example from BPF recursion protection when the same
  program is already active on that CPU (an interrupt nesting inside it, or,
  under full preemption, another task preempted inside it). Observed only under
  full preemption with heavy contention while trampoline updates ran; the same
  load without updates gave 0. See the runbook, section 5. The per-program
  recursion-miss counters in `/metrics` show only the skips that recursion
  caused.
- From source reading, not observed: a trampoline update by another tool or a
  second daemon can make in-flight calls skip fexit.
- An inbound (accepted) socket that reuses a stale pointer inherits the stale
  identity and moves no counter (untested).

## Return-value semantics

The fexit value is the return from `tcp_v4_connect`, not `connect(2)`:

- zero means IPv4 TCP initiation was accepted/started;
- a negative value is an immediate setup error;
- `EINPROGRESS` for a nonblocking socket is synthesized later by
  `__inet_stream_connect`, so this fexit normally does not observe it;
- only a transition to `TCP_ESTABLISHED` proves handshake success;
- a pre-establishment close with `sk_err == 0` remains
  `unknown_or_canceled`, not a claimed network failure.

## Classifier

`X` is fexit seen, `N` is a negative fexit, `P` is an unexpected positive
fexit, `E` is established seen, and `C` is close seen.

| X | N | P | E | C | Result |
|---:|---:|---:|---:|---:|---|
| 0 | 0 | 0 | any | any | wait for fexit |
| 1 | 0 | 0 | 0 | 0 | initiation accepted; wait |
| 1 | 0 | 0 | 0 | 1 | close error, or unknown/canceled if errno is zero |
| 1 | 0 | 0 | 1 | any | established |
| 1 | 1 | 0 | 0 | any | immediate setup error |
| 1 | 1 | 0 | 1 | any | internal inconsistency |
| 1 | 0 | 1 | any | any | internal inconsistency |

Fast loopback can report establishment before fexit; it waits for fexit and then
converges on the same classification. Immediate/unexpected-return entries are
deleted after the outcome is committed or deliberately dropped. Established
metadata remains until final close so later retransmissions retain opener
attribution.

## Required evidence

- A pure model permutes fexit, established, close, and duplicate driver calls.
- The exact BPF object is inspected for a 64-bit atomic operation and load-tested
  on the compatibility kernel.
- Privileged tests cover loopback, refusal, nonblocking connect, cancellation,
  deterministic blackhole timeout, ring pressure, and a deliberately tiny map.
- Tracepoints are treated as internal implementation interfaces, not stable ABI;
  `doctor` validates every hook used by the embedded object.

