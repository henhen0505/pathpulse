# ADR 0008: Stale connection metadata, socket cookies and exact outcome accounting

- Status: accepted
- Date: 2026-11-17
- Amends: ADR 0003 (insertion and stale-entry paragraphs), ADR 0004 (metadata
  value, stats table, `old_state` for inferred outcomes)

Kernel facts below are cited by source file, function and kernel version. The
versions read are the upstream tags v6.6.87, v6.8 and v7.0. The WSL2 6.6.87.2
tree was byte-compared with v6.6.87 for the files cited here and matched.

## Context

ADR 0003 left a deferral: a stale metadata entry (one whose cleanup hook never
ran) was counted in `metadata_insert_fail` and otherwise tolerated, to be
revisited if `metadata_insert_fail` ever moved after the attach order fix. It
moved.

On 2026-11-15, closed-load runs on WSL2 (6.6.87.2, default preempt mode `none`)
showed, per block, that every failed insert lost exactly one connection
outcome:

| Run | Δ`outcome_emitted` = Δ`insert_ok` | Δ`connect_started` − Δ`outcome_emitted` = Δ`insert_fail` |
|---|---:|---:|
| closed load, block 2 | 400,666 | 680 |
| closed load, block 3 | 398,661 | 548 |
| 1000 connects/s, run 0 | 40,074 | 1 |

`event_loss_fraction` read 0 in all of them, because it counts only ring and
queue drops. `hook_gap` (attempts minus fentry runs) read 0 too: it shows only
that fentry ran. Neither could see a lost outcome.

The recursion counters for `connect_entry` and `connect_exit` were 0, so the
stale entries did not come from skipped fentry or fexit runs. By elimination
they came from skipped `inet_sock_set_state` runs on a tracked client socket's
move to `TCP_CLOSE` (the program was skipped 2,818 and 2,314 times in the two
closed-load blocks; at least 24% of those skips, 680 and 548, were visible as a
failed insert later). That is an inference from the counters, not an
observation of the nesting itself.

The mechanism: a `tp_btf` program runs through `__bpf_trace_run`
(kernel/trace/bpf_trace.c, v6.6.87, v6.8, v7.0), which skips the run and bumps
the program's miss counter (`bpf_prog_inc_misses_counter`, kernel/bpf/syscall.c)
when that program is already active on the CPU. On 6.6 and 6.8 the tracepoint
runs with preemption disabled (`__DO_TRACE` in include/linux/tracepoint.h,
v6.6.87 and v6.8), so only a softirq running at `irq_exit` over a
process-context run can nest, giving depth 2. That depth is a structural
argument from the call sites read, not an exhaustive caller audit. On 7.0
tracepoints use SRCU-fast instead of preempt-disable (include/linux/tracepoint.h,
v7.0; commits a46023d5616e and f7d327654b88), and `__bpf_trace_run` calls
`rcu_read_lock_dont_migrate()`. With `CONFIG_PREEMPT_RCU=y` the program is then
preemptible, so another task or softirq on the same CPU can be skipped while one
run is parked: more misses, and no bound of 2 on the number of skipped runs.
Which Ubuntu 7.0 kernels set `PREEMPT_RCU=y` is inferred from the Kconfig
default (kernel/rcu/Kconfig, v7.0) and was not confirmed against their actual
configs.

What a stale entry did before this ADR:

- The next outbound `connect()` that got the same `struct sock *` failed its
  `BPF_NOEXIST` insert. Its fexit then found the old entry, overwrote its
  return value and source address, and found `OUTCOME_CLAIMED` already set, so
  the new connection's outcome was lost.
- If the old entry had never claimed an outcome, the new connection's outcome
  went out under the dead connection's tgid, command, cgroup and destination.
- Retransmits on the new socket carried the old identity mixed with the new
  source.
- An accepted (inbound) socket reusing the pointer inherited the identity and
  moved no counter.
- A skipped `SYN_SENT -> ESTABLISHED` made the later close classify a
  successful connection as `unknown_canceled` or `close_error`, with no counter.

## Decision

Keep the hash map. Give every entry the socket's cookie, check it in every hook
before any write, replace a stale entry at connect, route every delete through
one function, and account for every entry exactly. Stale entries are still
possible; they are now never inherited across sockets, and each one is counted
or visible to a census.

1. **Cookie.** `struct sock_metadata` grows from 72 to 80 bytes. `cookie` is the
   fourth `u64`, at offset 24 (`state_word` 0, `connect_start_ns` 8,
   `cgroup_id` 16, `cookie` 24, then the 32-bit fields as before, shifted by 8).
   It is never 0.
2. **Replacement at connect.** fentry inserts with `BPF_NOEXIST`. On `EEXIST` it
   looks the old entry up, discards it, and inserts once more.
3. **One delete path.** `discard()` in `connect.bpf.c` is the only caller of
   `bpf_map_delete_elem`.
4. **Exact accounting.** 27 new stats (indices 8 to 34), three sum identities, and
   an agent-side census that returns the counter snapshot it validated.
5. **Same-socket checks** in fexit, and **two identical state-change
   programs**.

### Why a zero cookie means a different socket

`pathpulse_connect_entry` always creates the cookie, through
`bpf_get_socket_cookie`, which generates one if the socket has none. A return
of 0 is counted as `cookie_zero` and nothing is inserted. So every entry in the
map has a nonzero cookie, and a tracked live socket's `skc_cookie` is nonzero.

Every other hook reads the cookie with a CO-RE read of
`__sk_common.skc_cookie`, which generates nothing. A socket that never went
through fentry reads 0, and a socket struct reused by the slab has its cookie
zeroed on allocation (`sk_alloc`, `sk_prot_alloc` and `sk_prot_clear_nulls` in
net/core/sock.c and include/net/sock.h, v6.6.87, v6.8, v7.0). Cookies come from
a global 64-bit generator that never repeats (`__sock_gen_cookie` in
net/core/sock_diag.c and `gen_cookie_next` in include/linux/cookie.h, same
tags). `owns()` therefore
treats 0 as a mismatch, not as an unknown to tolerate. This is correct only
because fentry always generates the cookie. A design that did not generate it at
connect would have to treat 0 differently. The helper is available to fentry,
fexit and `tp_btf` and accepts the tracepoint's `const struct sock *`
(`bpf_get_socket_ptr_cookie_proto` in net/core/filter.c, returned by
`tracing_prog_func_proto` in kernel/trace/bpf_trace.c, v6.6.87, v6.8, v7.0);
`pathpulse doctor` checks it end to end.

### Alternatives rejected

- **`BPF_MAP_TYPE_SK_STORAGE` instead of the hash map.** Storage dies with the
  socket, so a stale entry could not be inherited. Rejected for V1: a skipped
  close would leave nothing to inherit but would also leave nothing to count,
  so a lost outcome would vanish with the socket and an exact accounting would
  need a destroy hook, which can itself be skipped. Storage is also charged to
  the socket, outside the map's fixed memory and outside `bpfmem.go`'s
  accounting, and it survives disconnect and reconnect on the same socket just
  like a hash entry, so it does not remove the same-socket problem. Reconsider
  only after researching its free path, exporting records through `bpf_iter`,
  the option-memory charge and its failure behaviour, and clone behaviour.
- **`BPF_ANY` on `EEXIST`.** A replace in a preallocated hash is not in place:
  the new element comes from a per-CPU spare and the old one becomes that spare
  immediately, with no RCU grace period (`htab_map_update_elem` and
`alloc_htab_elem`, kernel/bpf/hashtab.c, v6.6.87, v6.8, v7.0).
  It also hides what was replaced and whether the old entry had claimed its
  outcome. The chosen sequence (lookup, `discard()`, `BPF_NOEXIST`) counts each
  step.
- **Inserting the entry at fexit instead of fentry.** This moves the boundary
  between connections off fentry. A same-socket leftover from the previous call
  could then be reached by the in-function `SYN_SENT -> CLOSE` transition alone,
  so state-change skips (which are not zero-gated) could misclassify the next
  connection. With fentry as the boundary, the leftover case needs a skipped
  `connect_entry`, which is zero-gated. The fexit insert has one advantage: a
  skipped fexit leaves no early-error entry to leak, because a connect that
  fails before `SYN_SENT` emits no state event and a later `close()` of a socket
  already in `TCP_CLOSE` emits none either (`tcp_v4_connect` in
  net/ipv4/tcp_ipv4.c and `__tcp_close` in net/ipv4/tcp.c, v6.6.87, v6.8,
  v7.0). That leak is instead covered here by `fexit_skip_evidence`, the zero
  gate on `connect_exit` misses, and the dead-entry bound the census supports.
- **A per-call nonce** (a sequence number in task storage and in the entry,
  compared at fexit). It does not close the gap it targets. A skipped fexit
  leaves the task's nonce slot armed, so "fexit skipped on call N, fentry
  skipped on call N+1, same thread, same socket" passes the nonce check exactly
  as it passes the thread-id check. It would also add task storage, which can
  fail under preemption. The thread-id, flag and destination checks below catch
  the same cases the nonce would, except when the same thread made another
  observed connect in between, and every such case needs a skipped fentry.
- **A userspace sweeper that deletes dead entries** and **a fifth hook on socket
  destroy.** The map syscall API has no compare-and-delete, so a sweeper can
  delete a live entry that replaced the dead one between its check and its
  delete. A non-hook writer also breaks the per-socket serialization the
  design relies on: hooks for one socket run under `lock_sock` or under
  `bh_lock_sock` with an ownership check (`lock_sock_nested` in
  net/core/sock.c, `tcp_v4_rcv` in net/ipv4/tcp_ipv4.c, v6.6.87, v6.8, v7.0),
  and a userspace map delete takes neither lock. A
  destroy hook is another hot-path hook that recursion protection can skip.
- **An LRU map or an expiry timer** remain rejected for the reasons in ADR 0003.

## Hook semantics

All of this is in `internal/bpf/connect.bpf.c`.

### Shared rules

- **`owns(sk, meta)`** is true when the socket's current `skc_cookie` is nonzero
  and equals `meta->cookie`. Every hook calls it before it writes to the entry.
- **`discard(sk_key, meta)` is the only delete path.** It sets `DELETE_CLAIMED`
  with `fetch_or`; if the bit was already set it counts `delete_contended` and
  returns 0. Otherwise it counts `stale_outcome_lost` if the entry never claimed an
  outcome and `fexit_skip_evidence` if it never had `FEXIT_READY`, deletes the
  element, counts `metadata_delete_ok` or `metadata_delete_fail`, and returns 1.
  Callers count `listen_discard`, `stale_mismatch_*`, `fexit_stale_same_socket`
  and the evictions below only on a return of 1, so an entry whose failed delete
  left `DELETE_CLAIMED` set is not counted again by every later hook that finds
  it.
- **`evict_stale(sk_key, old, same_socket)`** is `discard()` plus the count: on a
  win it counts `stale_replaced` and, if `same_socket`, `stale_replaced_same_socket`.
  The caller decides `same_socket` from `old` before the call, because `old` is
  not valid after it. A lost claim counts only `delete_contended`. An eviction
  with no replacement (the repair path below) reuses `stale_replaced`; the stat
  is report-only, so it does not mean a replacement happened.
- **Use-after-reuse rule.** Never dereference an element pointer after a delete
  or update of its key, and copy out what is needed first. A deleted element goes
  straight back to the free list of the current CPU, and the next insert on that
  CPU pops it first (`free_htab_elem` in kernel/bpf/hashtab.c;
  `__pcpu_freelist_push` and `___pcpu_freelist_pop` in
  kernel/bpf/percpu_freelist.c; v6.6.87 and v7.0). A replace likewise makes the
  old element that CPU's spare at once (`alloc_htab_elem`). On 7.0 with
  `PREEMPT_RCU=y` a hook can be preempted in the middle of its work, and another
  PathPulse program scheduled on the same CPU, for example the fentry insert for
  a different socket, can pop the freed element and write into it. Recursion
  protection does not stop this, because it only skips the same program, and
  PathPulse runs several programs on one map. `insert_entry` reads
  `old->cookie` into a local before it calls `evict_stale()` for this reason.
- **`try_emit_outcome` never deletes.** It reads the state word, classifies,
  claims with `fetch_or(OUTCOME_CLAIMED)`, reserves a ring record and fills it,
  then re-checks `owns()`. A recycled entry returns -1, discards the record,
  counts `entry_recycled_during_read`, and writes nothing to the entry,
  including `OUTCOME_DONE`, because the write would land on another connection's
  entry. Callers that get -1 must not touch the entry again. On success the stat
  is incremented first and `OUTCOME_DONE` is set after it; the census depends on
  that order. The census acceptance argument ("DONE is written after the
  increment") holds under x86 ordering, and the BPF build targets x86 only
  (`-D__TARGET_ARCH_x86` in `generate.go`). On arm64 the non-fetching BPF atomics
  are relaxed, so porting needs a fresh argument.
- **Stat increments are atomic** (`__sync_fetch_and_add`). Several stats are
  written by more than one program, for example `outcome_emitted` by fexit
  (task context) and state change (softirq), and a nested or preempted plain
  increment would lose counts. Exact identities need this.
- **Scope.** Only AF_INET sockets with `sk_protocol == IPPROTO_TCP` are tracked,
  in every hook. MPTCP-level sockets are `IPPROTO_MPTCP` and are never inserted.

### fentry (`pathpulse_connect_entry`)

1. Not TCP: return. `AF_INET6` (a v4-mapped connect, the only IPv6 way into
   `tcp_v4_connect`): count `connect_v4mapped_skipped` and return. Any other
   family: return. A v4-mapped socket is therefore tracked in no hook.
2. **Repair filter.** If the socket is in `TCP_REPAIR` mode (`tcp_sock.repair`,
   read as a bitfield with `BPF_CORE_READ_BITFIELD_PROBED`), count
   `connect_repair_skipped`, evict any entry at this key with `evict_stale()`
   (the same-socket flag comes from `owns()`), and return. A repair connect runs
   fentry, then `SYN_SENT` and `ESTABLISHED` inside `tcp_v4_connect` (`tcp_connect`
   calls `tcp_finish_connect` and returns), then fexit with `ret` 0. No SYN is
   sent, so there is no handshake to measure, and the connect is left untracked.
   It is still a connect boundary, so it clears stale state. A NULL lookup is the
   normal case and moves nothing; it never counts `insert_lookup_vanished`.
3. Count `fentry_entered`. Nothing after this may return before either the
   started event is emitted or `started_reserve_failed` is counted.
4. Build the entry on the stack: start time, cgroup, tgid and tid, uid, command,
   and the destination read through the `uaddr` argument (the kernel has not yet
   copied it onto the socket). `uaddr` is declared `void *` and read with
   `BPF_CORE_READ`, so the 7.0 prototype change does not matter.
5. Generate the cookie. 0: count `cookie_zero` and the insert-failure total in the
   "other" bucket, and skip the insert.
6. Insert (`insert_entry`): `BPF_NOEXIST`. On `EEXIST`, look the entry up. If it
   is gone, count `insert_lookup_vanished` and retry the insert exactly once,
   whatever the retry returns. Otherwise `evict_stale()` it (`stale_replaced`, and
   `stale_replaced_same_socket` if the cookies are equal, counted only when this
   call won the delete claim) and insert once more. When the claim is stuck the
   eviction counts nothing but `delete_contended`, the retry fails with `EEXIST`,
   and the run lands in `insert_fail_other`. The run ends in exactly one of `metadata_insert_ok` or an
   insert-failure bucket: `insert_fail_e2big` (capacity), `insert_fail_lock`
   (`-EBUSY`, `-EDEADLK` or `-ETIMEDOUT`: the bucket lock was not taken; 7.0 uses
   a resilient spinlock that can return an error, `htab_lock_bucket` in
   kernel/bpf/hashtab.c, v7.0) or
   `insert_fail_other`. `metadata_insert_fail` (index 3) is the total.
   `stale_replaced` is an event on the old entry, not an outcome of this fentry
   run.
7. Emit `connect_started`, or count `started_reserve_failed` and
   `ring_reserve_failed`. The started event is emitted whether or not the insert
   worked.

Every caller of `tcp_v4_connect` that was read enters it for a socket in
`TCP_CLOSE`, under `lock_sock` (`__inet_stream_connect` in net/ipv4/af_inet.c,
v6.6.87, v6.8, v7.0, plus `tcp_v6_connect` for v4-mapped addresses and
`mptcp_connect`). The caller list covers only the files read. Any entry already
under the key is therefore from an earlier life of that pointer, which is why
fentry may replace it without further checks. The same `struct sock` can enter
`tcp_v4_connect` again after `connect(AF_UNSPEC)` (`tcp_disconnect` in
net/ipv4/tcp.c) or a failed connect (the `sock_error` path of
`__inet_stream_connect`), with the same cookie, because disconnect does not
write the cookie; that is the same-socket case below.

### fexit (`pathpulse_connect_exit`)

1. Not tracked: return. Lookup miss: count `metadata_miss` and
   `metadata_miss_fexit`, unless the socket is in repair mode: a repair connect
   is untracked by design, so its miss is not a lost entry and counts nothing.
2. `owns()` false: discard and, if this call won the delete claim, count
   `stale_mismatch_fexit`; return.
3. Same-socket checks. The entry is stale, and is discarded and, if this call won
   the delete claim, counted as `fexit_stale_same_socket`, if any of these holds:
   - the entry's thread id differs from the current thread;
   - `FEXIT_READY` is already set;
   - `ESTABLISHED_READY` is set (impossible before fexit: the socket is locked,
     so incoming packets wait in the backlog until `release_sock`;
     `tcp_v4_rcv` in net/ipv4/tcp_ipv4.c, v6.6.87, v6.8, v7.0);
   - `CLOSE_READY` is set and `ret >= 0` (a close before fexit is legitimate
     only on `tcp_v4_connect`'s own failure path);
   - the destination in `uaddr` differs from the entry's.
4. Otherwise write `fexit_ret`, the source address and port and the flags, and
   call `try_emit_outcome`. If `ret != 0`, discard: an early failure produces no
   state event, so nothing else would clean up.

### state change (`handle_state_change`, two programs)

`pathpulse_state_change` and `pathpulse_state_change_b` are the same body, and
both attach to `inet_sock_set_state`. Every counter and emit is winner-only (flag
bits set with `fetch_or` and tested on the old value), so when both run for one
transition the second moves nothing. Each has its own recursion counter, so a
run nested over one program is not nested over the other. On kernels where
nesting depth is at most 2 (6.x, and 7.0 without `PREEMPT_RCU`) one of the two
always runs; a close is lost only if both are skipped. With a preemptible
7.0 the number of skipped runs is unbounded, so both can be skipped; the miss
counters are reported per program.

1. **Early filter.** Continue only if the new state is `CLOSE` or `LISTEN`, or
   the transition is `SYN_SENT -> ESTABLISHED`, or the old state is
   `ESTABLISHED`. This drops, before any lookup, for example `CLOSE -> SYN_SENT`
   and an accepted child's `LISTEN -> SYN_RECV`, which also avoids the 6.6/6.8
   case where that event fires before the child's cookie and ports are set.
2. Not tracked, or lookup miss: return (no counter; pre-agent sockets, inbound
   sockets and already-cleaned-up entries all miss).
3. New state `LISTEN`: discard, and count `listen_discard` only if this call won
   the delete claim. This runs before the ownership check and discards whatever
   entry sits at the key. A tracked socket that closed and then listens keeps
   its cookie, so `owns()` would still match, and the entry belongs to a
   finished connect; but a normal close has already discarded that entry, so
   the case is a close both programs skipped. A foreign stale entry at the
   key of a socket that starts listening is discarded here too, and counted as
   `listen_discard`, not `stale_mismatch_state_change`.
4. `owns()` false: discard and, if this call won the delete claim, count
   `stale_mismatch_state_change`; return.
5. Establishment. `SYN_SENT -> ESTABLISHED` sets `ESTABLISHED_READY`. Otherwise,
   if the old state is in the established-or-later set and
   `ESTABLISHED_READY` was not yet set, set it and count `established_inferred`:
   the handshake transition was skipped. The set is `{ESTABLISHED, FIN_WAIT1,
   FIN_WAIT2, CLOSING, TIME_WAIT, CLOSE_WAIT, LAST_ACK}`, tested as a bit mask.
   It is never a numeric comparison: `SYN_SENT` is 2 and `ESTABLISHED` is 1.
   Because of the early filter, the inference can fire on a transition out of
   `ESTABLISHED`, or on a close from any state in the set. So
   `established_inferred` is not pure skip evidence: a simultaneous open or a
   self-connect goes `SYN_SENT -> SYN_RECV -> ESTABLISHED`, and the early filter
   drops both transitions. Such a connection counts as `established_inferred`
   with no skip, has no duration, and its outcome is delayed until its first
   `ESTABLISHED -> x` transition.
6. New state `CLOSE`: apply the `sk_err` rule (store `-sk_err` in `fexit_ret`
   if fexit recorded no error) and set `CLOSE_READY`.
7. `try_emit_outcome` with the transition's old and new state.
8. On `CLOSE`, discard if `FEXIT_READY` or `ESTABLISHED_READY` is set. Otherwise
   the close is `tcp_v4_connect`'s own failure path and fexit follows and
   discards. Close is delete-if-present: a second close finds no entry (upstream
   v6.8 can emit `CLOSE -> CLOSE` from `tcp_abort` in net/ipv4/tcp.c; v6.6.87
   and v7.0 guard against closing twice, and so does Ubuntu noble's 6.8.0-90.91;
   older noble builds were not checked).

### retransmit (`handle_retransmit`)

The tracepoint has two shapes: `(sk, skb)` before v6.17 and `(sk, skb, err)` from
v6.17 (include/trace/events/tcp.h, `tcp_retransmit_skb`, read at v6.16 and v6.17),
so the kernel release does not say which one a host has; only its BTF does.
There are two programs, `pathpulse_retransmit` and `pathpulse_retransmit_v7`.
`kernelRetransmitVariant` in `source_linux.go` reads the running kernel's BTF
for `btf_trace_tcp_retransmit_skb` and counts its function-prototype
parameters: 3 (including the leading `void *`) selects the first, 4 the second,
anything else fails `Open`. It does not use CO-RE type matching, which
compares member names recursively and would silently resolve to "no match", and
so to "emit failed retransmits", on a 7.0 kernel that changed any member of the
local type. cilium/ebpf v0.22.0's generated loader loads every program in the
object and has no per-program skip, so `loadObjects` removes the unused program
from the spec before building the collection by hand, and `attachSpecs` includes
only the program that loaded. The kernel's retransmit program reports its
recursion misses under one key, `recursion_misses_retransmit`.

Handler: lookup miss counts `metadata_miss` and `metadata_miss_retransmit`
(untracked inbound and pre-agent sockets, indefinitely). `owns()` false counts
`stale_mismatch_retransmit` (when this call wins the delete claim) and discards.
Otherwise add to `retransmit_count`,
reserve (failure counts `retransmit_reserve_failed` and `ring_reserve_failed`),
fill, re-check `owns()` (a recycled entry counts `entry_recycled_during_read`
and discards the record), submit and count `retransmit_emitted`. The
retransmit hook never deletes an entry that the socket owns.

From upstream v6.17 (so on every 7.0 kernel) the tracepoint fires also for
failed retransmits. The v7 program counts any nonzero `err`, including a
positive `NET_XMIT_*` code, as `retransmit_failed_ignored` and returns. Before
v6.17 it fires only on success, so the counter stays 0 there.

### Attach order and the loader

Attach order is fexit, `state_change`, `state_change_b`, the selected
retransmit program, fentry last (`attachSpecs`). fentry is the only hook that
creates entries, so it must attach after every hook that completes or deletes
them and detach first; `Stop` closes links in reverse order, and `Open` rolls
back in reverse.

Detaching fentry updates the `tcp_v4_connect` trampoline, so a connect in flight
at `Stop` can skip fexit. The final batch can therefore carry `fexit_skip_evidence`
or other stale counters that no running workload caused. The benchmark reads its
end-of-run counters before `Stop`.

### Test-only fault knob

`volatile const __u32 fault_drop_outcome_every_n` in `connect.bpf.c` is a
read-only-data variable, default 0, set only through the loader's test option
(`openOptions.faultDropOutcomeEveryN`). When nonzero, every Nth emitted
outcome is dropped without moving any counter, so the conservation check has a
live negative control on the shipped code path. With the default there is no
behaviour change.

## Accounting

### Stats

The per-CPU `stats` array grows from 8 to 35 entries; indices 0 to 7 are
unchanged and the new ones are appended. The full table is in ADR 0004. Three
identities hold exactly, and a violation is an impossible counter, not a loss
(`bpf.CheckStatSums`):

- `metadata_insert_fail` = `insert_fail_e2big` + `insert_fail_lock` + `insert_fail_other`
- `metadata_miss` = `metadata_miss_fexit` + `metadata_miss_retransmit`
- `ring_reserve_failed` = `started_reserve_failed` + `retransmit_reserve_failed`

`fentry_entered` is incremented before the insert and leads every other fentry
stat. At a quiescent moment it equals `connect_started_emitted` +
`started_reserve_failed`; a difference means a fentry run is between its insert
and its emit.

### Conservation

With F = `connect_started_emitted` + `started_reserve_failed` (every AF_INET TCP
fentry run) and deltas taken between two validated censuses:

- **H** = F − Δ`metadata_insert_ok` − Δ`metadata_insert_fail`. Must be 0. Any
  other value means the hook bookkeeping is broken.
- **R** = F − Δ`outcome_emitted` − Δ`outcome_dropped` − Δ`stale_outcome_lost` −
  Δ`U` − Δ`insert_fail_e2big`, where U is the census's count of entries that have
  not claimed an outcome. Must be 0.

R follows every fentry run to its fate: claimed (emitted, or dropped because the
ring was full), discarded without a claim (`stale_outcome_lost`), still alive and
unclaimed (U), or never inserted for capacity (`insert_fail_e2big`). A lock or
other insert failure, and a `cookie_zero`, are not subtracted, so they make R
nonzero as well as moving their own counters. v4-mapped connects and repair
connects are outside F: the repair path returns before `fentry_entered`, emits
nothing and inserts nothing, so the identity `fentry_entered` =
`connect_started_emitted` + `started_reserve_failed` and the index 1, 3 and 4
sums hold, and a repair fexit miss moves neither index 4 nor its parts. An
eviction is `discard()`, whose `stale_outcome_lost` is already an R term and
whose entry leaves U, so R stays exact. `connect_repair_skipped` and
`insert_lookup_vanished` enter no sum identity.
A stale entry that is replaced is not a fentry outcome, so replacement does not
disturb H. With the fault knob on, R is nonzero by construction. The model in
`internal/classify/semantics.go` checks R = 0 for every skip pattern.

### Census

The census is a request on the daemon's Unix socket (`{"type":"census"}`), not
an HTTP endpoint, so the request itself makes no tracked TCP connect.
`Source.Census` in `internal/bpf/census_linux.go`:

1. Reads all counters, scans the `connections` map with `BPF_MAP_LOOKUP_BATCH`,
   then reads all counters again. The batch call copies each bucket under that
   bucket's lock, so a key and its value always belong together; a plain
   per-key lookup does not (`__htab_map_lookup_and_delete_batch` in
   kernel/bpf/hashtab.c, v6.6.87 and v7.0; a single `BPF_MAP_LOOKUP_ELEM` copies
   under `rcu_read_lock` only, kernel/bpf/syscall.c, v6.6.87, not re-checked at
   7.0). A bucket larger than the
   buffer restarts the scan with a bigger one; any other error discards the
   scan. Duplicate keys are dropped inside the agent.
2. Accepts the snapshot only if every counter is identical before and after the
   scan (they are all monotone), `fentry_entered` equals
   `connect_started_emitted` + `started_reserve_failed`, no entry has
   `OUTCOME_CLAIMED` without `OUTCOME_DONE` (a claim whose stat may still be
   pending), and no entry has `DELETE_CLAIMED` (a discard in flight).
3. Tries up to 5 snapshots, 5 ms apart. After that the result is `unstable` with
   the last reason. A `DELETE_CLAIMED` entry seen in 3 consecutive snapshots is
   reported separately as stuck: a delete that failed (`metadata_delete_fail`)
   leaves the bit set forever, so every later census is rejected until the daemon
   restarts. That is deliberate: the design says this cannot happen.
4. Returns, for an accepted snapshot, the counter snapshot it validated, the
   total and unclaimed (U) entry counts, a count per flag, entries older than
   1 s as (cookie, flags, age) oldest first (capped at 1,000, with the uncapped
   count and a truncation flag), and any stuck entries. It never returns map
   keys, which are kernel addresses. The cookie is the identifier: it equals the
   `idiag_cookie` an `inet_diag` dump reports (`sock_diag_save_cookie` in
   net/core/sock_diag.c, called from `inet_diag_msg_common_fill` in
   net/ipv4/inet_diag.c, v6.6.87, v6.8, v7.0), so an
   external tool can tell live from dead entries. The cap of 1,000
   (`CensusMaxOldEntries`) is not calibrated. A host with more than 1,000
   long-lived tracked connections truncates the list, and a dead-entry join
   against it then reads as inputs missing.

Conservation checks must use the counters the census returns, never counters
read separately, because any TCP activity between two reads breaks exactness.
Calls are serialized, and the scan costs O(65,536) buckets, so the census is for
quiescent points (before load and after the drain), never inside a measurement
window.

### Agent counters

- `go_internal_inconsistency` counts connection outcome events the hooks cannot
  have produced (`classify.ConsistentOutcome`): an outcome name outside the five
  classes, the kernel's own `internal_inconsistency` outcome, an `established`
  outcome whose `old_state` is neither `SYN_SENT` nor in the established-or-later
  set (including 0), and a `close_error` or `unknown_canceled` whose `old_state`
  is 0. `setup_error` is always consistent.
- `go_outcome_<class>_<bucket>`: connection outcomes by class (`established`,
  `setup_error`, `close_error`, `unknown_canceled`, `internal_inconsistency`) and
  by `old_state` bucket (`none` for 0, `syn_sent`, `inferred` for the
  established-or-later set, `other`). Every key exists from startup, so a zero is
  reported rather than absent.
- `bpf_occupancy` is `metadata_insert_ok` − `metadata_delete_ok`, the number of
  entries the map should hold. It is a gauge, signed, and on `/metrics` only.
- Per-program `bpf_run_time_ns_*` and `bpf_run_cnt_*` (and `bpf_stats_enabled`),
  on `/metrics` only; they are 0 unless `kernel.bpf_stats_enabled` is 1.
- `bpf_recursion_misses_state_change_b` joins the existing per-program misses.

### Aggregator

An established outcome contributes to an edge's connection-time statistics only
when `old_state == SYN_SENT` (and `connect_start_ns` is set and not after the
observation). Any other `old_state` means the handshake transition was skipped
and the outcome was inferred later, so `observed_at - connect_start` would be
the connection's age, not its establishment time. The outcome still counts as
`Established`. Legitimate established outcomes always come from
`SYN_SENT -> ESTABLISHED`, so nothing else changes.

## Residuals and limits

What the design does not prevent, and what bounds it. The model check in
`internal/classify` (`TestModelCheckSkipPatterns`, 609,408 skip patterns of
fentry, fexit, both state-change programs at establishment, a transition out of
`ESTABLISHED` and close, for two connections on one key, on one socket or two,
one thread or two, one destination or two) found foreign identity in exactly two
situations. Both are on the same socket, both need the second connection's
fentry skipped, and both are the model's result: it proves the design, not the
compiled program, and the C is covered by the privileged tests.

1. **Pinned residual.** The first connection's fexit and the second connection's
   fentry are both skipped, on one thread, to one destination. The fexit
   sees a leftover entry that passes the cookie, thread, flag and destination
   checks and emits one outcome carrying the first connection's start time and
   identity. The destination check narrows this: the destination is the new
   one's, and only the start time, and possibly comm, cgroup or uid, are the old
   call's.
2. **Inherited `FEXIT_READY`.** The first connection's fexit ran and its later
   state changes were skipped, leaving an unclaimed entry with `FEXIT_READY`. The
   second connection, with its fentry skipped, has a state change complete that
   entry under the first connection's identity. Nothing compares thread or
   destination there.

A different socket never inherits an entry (its cookie does not match), and no
pattern where the second fentry runs produces a foreign identity. Both
residuals need a skipped `connect_entry`, which the benchmark gates at zero.
So the attribution claim is "no cross-connection attribution unless fentry or
fexit is skipped", and "unless fentry/fexit is skipped" covers both.

Other limits:

- **Skipped close.** A close lost because both state-change programs are skipped
  leaves a stale entry until the pointer is reused (then `stale_replaced` or
  `stale_mismatch_*`, and `stale_outcome_lost` if no outcome was claimed) or the
  daemon restarts. Until then it is visible in the census. A skipped
  `SYN_SENT -> ESTABLISHED` is inferred later and counted as
  `established_inferred`; it costs the duration, not the outcome.
- **Skipped fentry** loses that connect entirely; it shows as `metadata_miss_fexit`.
- **Repair connects** (`TCP_REPAIR`, as CRIU restores sockets) are untracked, by
  design: `connect_repair_skipped` counts them. Their later state changes find no
  entry and move nothing, and a restored socket's retransmits count
  `metadata_miss_retransmit`, as for any untracked socket.
- **`insert_lookup_vanished`** is the detector for an entry that disappears
  between the `EEXIST` update and the lookup. Nothing in the design deletes an
  entry in that window (a delete needs the claim, and the key's socket is locked
  in `tcp_v4_connect`), so it cannot move; a nonzero value means that assumption
  broke.
- **Recycle detection is a check, not a lock.** `try_emit_outcome` and the
  retransmit hook re-check the cookie only after `OUTCOME_CLAIMED` or the
  retransmit count has been written, so a recycled element can have been marked
  before the check notices (the other connection's outcome is then lost, which
  shows up as R nonzero together with `entry_recycled_during_read`). The
  recycle path leaves `OUTCOME_CLAIMED` set without `OUTCOME_DONE` on the foreign
  entry, so the census reports `outcome_in_flight` for it indefinitely instead of
  calling it stuck. That fails closed, and `entry_recycled_during_read` is
  zero-gated. The path
  that drops an outcome for lack of ring space sets `OUTCOME_DONE` without a
  re-check. All of this rests on one socket's hooks never overlapping
  (`lock_sock_nested` in net/core/sock.c and `tcp_v4_rcv` in
  net/ipv4/tcp_ipv4.c, v6.6.87, v6.8, v7.0: verified for the call sites read,
  partial overall) and on `entry_recycled_during_read` and `delete_contended`
  staying 0. One gap is unresolved: `tcp_v4_rcv` handles a `LISTEN` socket
  without `bh_lock_sock`, so a listener turned client by `connect(AF_UNSPEC)`
  and `connect()` could in principle get `SYN_SENT` processing in softirq
  without the lock (`tcp_rcv_state_process` in net/ipv4/tcp_input.c, v6.6.87).
  No guard was found and the race was not tested. It would cost at most one
  misattributed record, since the preallocated elements live as long as the map.
- **TIME_WAIT** never fires a tracepoint; `CLOSE` is the end of an entry's life.
- **IPv6.** V1 tracks IPv4 only. A v4-mapped connect is counted in
  `connect_v4mapped_skipped` and tracked nowhere; a native IPv6 connect never
  reaches the hooks.
- **MPTCP.** MPTCP-level sockets are `IPPROTO_MPTCP` and are never inserted.
  Whether the initial subflow, which reaches `tcp_v4_connect` through
  `mptcp_connect` as an AF_INET socket with the caller's identity, is attributed
  correctly is unverified; extra subflows were not traced. MPTCP is untested.
- **Third-party attach.** Another tool attaching to `tcp_v4_connect` updates the
  trampoline and can make in-flight calls skip fexit with no kernel counter.
  This is documented, not detected, and shows as dead entries beyond what the
  recursion counters explain.
- **Kernel variance.** The recursion-miss rate on a preemptible 7.0 is a
  theoretical expectation, not measured, and the 6.8 rate must not be
  extrapolated to it.

## Consequences

- **Memory.** Each entry is 8 bytes larger, 80 against 72, which is 512 KiB over
  the map's 65,536 entries; the map is preallocated, so this is a fixed cost
  with unchanged per-element overhead. The stats array adds 25 `u64` values per
  CPU. Neither has been re-measured: the benchmark's BPF memory figure must be
  taken again, and no figure from the earlier object should be quoted.
- **CPU.** Costs added on hot paths: one cookie generation and one extra counter
  increment in fentry, atomic (lock-prefixed) stat updates, a CO-RE cookie read
  and compare on every hook that finds an entry, and a second state-change
  program that runs on every state change the filter lets through. The early
  filter shortens most state-change runs before any lookup, which offsets part
  of this. The net effect is unmeasured. It changes the work per run, so any CPU
  figure from before this change cannot be reused, and CPU must be re-measured
  with per-program run time from `bpf_stats_enabled` (reported by `/metrics`) to
  bound what skipped runs saved. Skipped runs are expected to be a very small
  share of one CPU at the rates measured so far (a few thousand runs over 30
  seconds); that is arithmetic on the observed counts with an assumed cost per
  run, to be replaced by the measured one. The census costs CPU only when
  requested.
- **Gating.** `metadata_insert_fail` no longer includes "an entry already
  existed", so a stale replacement does not move it; anything that read
  `insert_ok + insert_fail` as "fentry ran" still balances (H), because every
  fentry run ends in exactly one of the two. `metadata_insert_fail` of any
  errno, `stale_outcome_lost`, `fexit_stale_same_socket`, and misses of
  `connect_entry` and `connect_exit` are the signals that something was lost;
  `stale_replaced` and `stale_mismatch_*` show the mechanism working and are
  reported.
- **Wire format.** `event_v2` is unchanged. The metadata value, the stats array
  and `/metrics` change, all in-kernel or additive; see ADR 0004. The map is not
  pinned and is rebuilt at every daemon start.
- **Operations.** A stale entry no longer makes a later connect fail silently,
  and a census can show unclaimed and dead entries. Operators have new counters
  to read (runbook, sections 2 and 5).

## Evidence

- Privileged tests in `internal/bpf`: injected stale entries
  (`source_stale_integration_linux_test.go`), the census
  (`census_integration_linux_test.go`), and the attach-order test, which still
  fails on the old order (`attach_order_linux_test.go`).
- Model check of every hook-skip pattern in `internal/classify`
  (`semantics_check_test.go`), including the two residual classes pinned so that a
  change in behaviour is noticed.
- Unit tests for the census acceptance rules (`census_linux_test.go`,
  `internal/agent/census_test.go`) and the collector's acceptance of the new
  `agent_counters` keys (`collector_compat_test.go`).
- `pathpulse doctor` checks the retransmit program selection and the cookie
  helper end to end (runbook, section 5).
