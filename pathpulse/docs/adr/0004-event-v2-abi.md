# ADR 0004: 80-byte event_v2 wire format and metadata map value

- Status: accepted
- Date: 2026-09-10

## Decision

M1 introduces an 80-byte `event_v2` record carrying connection outcome,
TCP state transitions, establishment duration, errno, and retransmission
counts. The 64-byte `event_v1` is retired from emission but its decoder
remains for version-dispatch rejection.

## Event kinds

| Value | Name | Meaning |
|---:|---|---|
| 1 | `connect_started` | `fentry/tcp_v4_connect` fired; IPv4 TCP initiation observed |
| 2 | `connect_outcome` | Terminal connection state reached; exactly one per tracked socket |
| 3 | `retransmit` | `tcp_retransmit_skb` fired for a tracked socket |

## Outcome values (populated only for `connect_outcome`)

| Value | Name | Meaning |
|---:|---|---|
| 0 | `none` | Not an outcome event |
| 1 | `established` | TCP handshake completed (`SYN_SENT` → `ESTABLISHED`) |
| 2 | `setup_error` | Immediate negative return from `tcp_v4_connect` |
| 3 | `close_error` | Pre-establishment close with `sk_err > 0` |
| 4 | `unknown_canceled` | Pre-establishment close with `sk_err == 0` |
| 5 | `internal_inconsistency` | An unreachable state per the ADR 0003 classifier table: an unexpected positive `tcp_v4_connect` return, or a negative return observed together with establishment. Claimed and cleaned up like any other terminal outcome so a violated assumption cannot leak a metadata entry; a nonzero count in production means the classifier's assumptions about kernel behavior were wrong. |

## Wire layout

All scalar metadata fields are native endian. Addresses and ports are
network byte order. Every u64 is 8-byte aligned; every u32 is 4-byte
aligned.

| Offset | Size | Field | Notes |
|---:|---:|---|---|
| 0 | 2 | `schema_version` | native endian, value 2 |
| 2 | 1 | `event_kind` | 1, 2, or 3 |
| 3 | 1 | `family` | 2 = `AF_INET` |
| 4 | 1 | `outcome` | 0–5; nonzero only for `connect_outcome` |
| 5 | 1 | `old_state` | TCP state before transition; 0 when N/A |
| 6 | 1 | `new_state` | TCP state after transition; 0 when N/A |
| 7 | 1 | `_pad0` | must be zero |
| 8 | 8 | `observed_at_ns` | monotonic clock, native endian |
| 16 | 8 | `connect_start_ns` | monotonic clock from metadata; 0 for `connect_started` |
| 24 | 8 | `cgroup_id` | native endian |
| 32 | 4 | `tgid` | native endian |
| 36 | 4 | `tid` | native endian |
| 40 | 4 | `uid` | native endian |
| 44 | 4 | `positive_errno` | errno for failures; 0 otherwise |
| 48 | 4 | `source_addr` | network order bytes |
| 52 | 4 | `destination_addr` | network order bytes |
| 56 | 2 | `source_port` | network order |
| 58 | 2 | `destination_port` | network order |
| 60 | 4 | `retransmit_count` | cumulative from metadata; native endian |
| 64 | 16 | `command` | NUL-terminated when shorter than 16 bytes |

The first four bytes preserve the same header layout as v1 (`schema_version`
at offset 0, `event_kind` at offset 2, `family` at offset 3), enabling a
version-dispatch decoder that reads bytes 0–1 to select v1 or v2.

C static asserts: `sizeof(struct event_v2) == 80`,
`offsetof(event_v2, observed_at_ns) == 8`,
`offsetof(event_v2, connect_start_ns) == 16`,
`offsetof(event_v2, command) == 64`.

## Field population by event kind

| Field | `connect_started` | `connect_outcome` | `retransmit` |
|---|---|---|---|
| `outcome` | 0 (`none`) | 1–5 | 0 (`none`) |
| `old_state` / `new_state` | 0 / 0 | populated if from state tracepoint; 0/0 if from fexit | populated from tracepoint |
| `connect_start_ns` | 0 | metadata start timestamp | metadata start timestamp |
| `positive_errno` | 0 | negated fexit return or `sk_err` | 0 |
| `retransmit_count` | 0 | pre-outcome count from metadata | cumulative from metadata |

Establishment duration is `observed_at_ns - connect_start_ns` for
`connect_outcome` events where `outcome == established`.

## Metadata map value

`BPF_MAP_TYPE_HASH`, keyed by `u64` (in-kernel `struct sock *` cast),
max 65536 entries, `BPF_NOEXIST` on insert.

```c
struct sock_metadata {
    __u64 state_word;        /* atomic flags: see ADR 0003 */
    __u64 connect_start_ns;  /* monotonic timestamp at fentry */
    __u64 cgroup_id;
    __u32 tgid;
    __u32 tid;
    __u32 uid;
    __s32 fexit_ret;         /* raw tcp_v4_connect / -sk_err return value */
    __be32 source_addr;
    __be32 destination_addr;
    __be16 source_port;
    __be16 destination_port;
    __u32 retransmit_count;  /* incremented atomically by retransmit hook */
    __u8  command[16];
};
```

Total: 72 bytes. The `state_word` must be 8-byte aligned (offset 0 within
the struct). The pointer key is never emitted in any event.

## State word flags (from ADR 0003)

| Bit | Name | Set by |
|---:|---|---|
| 0 | `FEXIT_READY` | fexit hook, after writing `fexit_ret` |
| 1 | `ESTABLISHED_READY` | state tracepoint on `SYN_SENT → ESTABLISHED` |
| 2 | `CLOSE_READY` | state tracepoint on transition to `TCP_CLOSE` |
| 3 | `OUTCOME_CLAIMED` | whichever hook runs the classifier and wins |
| 4 | `OUTCOME_DONE` | set after ring submission (or drop) completes |
| 5 | `DELETE_CLAIMED` | cleanup: prevents double map deletion |

Hooks OR their ready flag atomically. The classifier runs after each OR
and checks whether the combination is terminal per the ADR 0003 table. The
first hook to successfully OR `OUTCOME_CLAIMED` (via atomic OR returning
the old value without the bit set) wins emission rights.

## Stats counters

Per-CPU array, expanded from M0:

| Index | Name | Meaning |
|---:|---|---|
| 0 | `connect_started_emitted` | `connect_started` events submitted to ring |
| 1 | `ring_reserve_failed` | any ring reservation failure |
| 2 | `metadata_insert_ok` | successful metadata map inserts |
| 3 | `metadata_insert_fail` | metadata map insert rejected (at capacity or `EEXIST`) |
| 4 | `metadata_miss` | lookup by socket pointer returned NULL |
| 5 | `outcome_emitted` | `connect_outcome` events submitted to ring |
| 6 | `outcome_dropped` | outcome ready but ring reservation failed |
| 7 | `retransmit_emitted` | `retransmit` events submitted to ring |

## Orphan `connect_started` events

If metadata insertion fails at capacity, a `connect_started` event is still
emitted but no `connect_outcome` will follow. The Go aggregation layer must
track attempts (`connect_started` count) and outcomes separately. The
`metadata_insert_fail` counter explains the discrepancy.

## Retransmit strategy

Post-establishment retransmits are the primary use case. They arrive as
separate `retransmit` events (kind=3) carrying opener attribution from
metadata. The `connect_outcome` event's `retransmit_count` carries
pre-outcome retransmits only. If retransmit attribution proves unreliable,
the `retransmit` event kind and its tracepoint hook go behind an
experimental flag per the roadmap's standing instruction.

## Hook change from M0

M0 used `fentry/tcp_connect`. M1 switches to `fentry/tcp_v4_connect` and
adds `fexit/tcp_v4_connect`. The old single-hook program is replaced.
`pathpulse doctor` must update its BTF target check accordingly.

## Consequences

- The Go decoder dispatches on `schema_version` (bytes 0–1). Unknown
  versions are rejected with a counted error.
- `bpf2go` generates the Go mirror of `event_v2`; golden-fixture tests
  validate the layout at both the C and Go levels.
- `Source` must manage four links (fentry, fexit, two tracepoints) instead
  of one. Partial attach failure rolls back.
- The metadata map introduces a new failure mode (capacity exhaustion) that
  must be visible in both kernel stats and the Go agent's self-metrics.
