# ADR 0004: 80-byte event_v2 wire format and metadata map value

- Status: accepted; metadata value, stats table and `old_state` semantics
  amended by ADR 0008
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
| 5 | 1 | `old_state` | TCP state before transition; 0 when N/A. See "`old_state` for inferred outcomes" |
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
max 65536 entries, `BPF_NOEXIST` on insert (a stale entry is discarded and the insert
retried once; ADR 0008).

```c
struct sock_metadata {
    __u64 state_word;        /* atomic flags: see ADR 0003 */
    __u64 connect_start_ns;  /* monotonic timestamp at fentry */
    __u64 cgroup_id;
    __u64 cookie;            /* socket cookie from fentry; never 0 (ADR 0008) */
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

Total: 80 bytes (72 before ADR 0008 added `cookie`, at offset 24). The
`state_word` must be 8-byte aligned (offset 0 within the struct). The map is
in-kernel and rebuilt at every daemon start, so the size change needs no
migration. `static_assert(sizeof(struct sock_metadata) == 80)`. The pointer key is never emitted in any event.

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

Per-CPU array, 35 entries. Indices 0-7 are the M1 set and never move; 8-34 were
appended by ADR 0008. All increments are atomic. The Go names are in
`internal/bpf/stats_linux.go` and must match `enum pathpulse_stat`.

| Index | Name | Meaning |
|---:|---|---|
| 0 | `connect_started_emitted` | `connect_started` events submitted to ring |
| 1 | `ring_reserve_failed` | total of 22 and 23 |
| 2 | `metadata_insert_ok` | successful metadata map inserts |
| 3 | `metadata_insert_fail` | fentry runs that left no fresh entry; total of 17, 18, 19 |
| 4 | `metadata_miss` | lookup returned NULL in fexit or retransmit; total of 20 and 21 |
| 5 | `outcome_emitted` | `connect_outcome` events submitted to ring |
| 6 | `outcome_dropped` | outcome ready but ring reservation failed |
| 7 | `retransmit_emitted` | `retransmit` events submitted to ring |
| 8 | `stale_replaced` | fentry (or a repair connect) found an entry under its key and evicted it; counted only when the eviction won the delete claim |
| 9 | `stale_replaced_same_socket` | of 8, the old entry had the same cookie |
| 10 | `stale_mismatch_fexit` | fexit: entry cookie is not the socket's; discarded |
| 11 | `stale_mismatch_state_change` | state change: cookie mismatch; discarded |
| 12 | `stale_mismatch_retransmit` | retransmit: cookie mismatch; discarded |
| 13 | `stale_outcome_lost` | an entry was discarded before it claimed an outcome |
| 14 | `fexit_stale_same_socket` | fexit found a same-socket leftover (thread, flags or destination check) and won the delete claim |
| 15 | `fexit_skip_evidence` | an entry was discarded without ever having `FEXIT_READY` |
| 16 | `established_inferred` | `ESTABLISHED_READY` set from a later transition because the handshake one was skipped |
| 17 | `insert_fail_e2big` | insert failed: map full |
| 18 | `insert_fail_lock` | insert failed: bucket lock not taken (`-EBUSY`, `-EDEADLK`, `-ETIMEDOUT`) |
| 19 | `insert_fail_other` | any other insert failure, and a zero cookie |
| 20 | `metadata_miss_fexit` | lookup miss in fexit (its fentry was skipped or the socket predates the agent); not counted for a socket in repair mode |
| 21 | `metadata_miss_retransmit` | lookup miss in retransmit (inbound or pre-agent sockets; harmless) |
| 22 | `started_reserve_failed` | `connect_started` ring reservation failed |
| 23 | `retransmit_reserve_failed` | `retransmit` ring reservation failed |
| 24 | `metadata_delete_ok` | successful deletes, all from `discard()` |
| 25 | `metadata_delete_fail` | a delete returned an error; the entry keeps `DELETE_CLAIMED` |
| 26 | `delete_contended` | `discard()` found `DELETE_CLAIMED` already set |
| 27 | `entry_recycled_during_read` | the cookie changed while an event was being filled; event discarded |
| 28 | `connect_v4mapped_skipped` | fentry on a v4-mapped AF_INET6 socket (not tracked) |
| 29 | `retransmit_failed_ignored` | Three-argument retransmit tracepoint (upstream v6.17 and later) with nonzero `err`; no event |
| 30 | `cookie_zero` | `bpf_get_socket_cookie` returned 0; nothing inserted |
| 31 | `fentry_entered` | incremented before the insert; leads every other fentry stat |
| 32 | `listen_discard` | a tracked socket moved to LISTEN and its entry was discarded |
| 33 | `connect_repair_skipped` | fentry on a socket in `TCP_REPAIR` mode; the connect is not tracked and any entry at its key is evicted |
| 34 | `insert_lookup_vanished` | the entry that made the insert fail with `EEXIST` was gone at the lookup; the insert is retried once. Must stay 0 |

Identities that must hold exactly (violation: an impossible counter):
index 3 = 17 + 18 + 19; index 4 = 20 + 21; index 1 = 22 + 23. At a
quiescent moment index 31 = index 0 + index 22.

Gauge: `metadata_insert_ok - metadata_delete_ok` is the map occupancy
(`bpf_occupancy` on `/metrics`).

## `old_state` for inferred outcomes

`old_state` on a `connect_outcome` is the state the socket left. Outcomes from
fexit carry 0/0. For `established`:

- `old_state == 2` (`SYN_SENT`): the handshake transition was observed, so
  `observed_at_ns - connect_start_ns` is the establishment time.
- `old_state` in {1 `ESTABLISHED`, 4 `FIN_WAIT1`, 5 `FIN_WAIT2`, 6 `TIME_WAIT`,
  8 `CLOSE_WAIT`, 9 `LAST_ACK`, 11 `CLOSING`}: the `SYN_SENT -> ESTABLISHED`
  transition was skipped and the establishment was inferred from a later one
  (`established_inferred`). The event time is not the establishment time, so the
  aggregator records no duration for it; it still counts as established.

The set is a bit mask, never a numeric comparison. The Go agent counts outcomes
by class and `old_state` bucket (`none`, `syn_sent`, `inferred`, `other`) and
counts impossible class/`old_state` pairs in `go_internal_inconsistency`.

## Orphan `connect_started` events

If metadata insertion fails (at capacity, or for another reason in `insert_fail_*`), a `connect_started` event is still
emitted but no `connect_outcome` will follow. The Go aggregation layer must
track attempts (`connect_started` count) and outcomes separately. The
`metadata_insert_fail` counter explains the discrepancy. A stale entry that is
replaced no longer causes one; it is counted in `stale_replaced`.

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
- `Source` must manage five links (fexit, two state-change programs, one retransmit program, fentry;
ADR 0008) instead
  of one. Partial attach failure rolls back.
- The metadata map introduces a new failure mode (capacity exhaustion) that
  must be visible in both kernel stats and the Go agent's self-metrics.
