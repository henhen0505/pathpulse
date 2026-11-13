# ADR 0007: Paced ring drain and synced queries

- Status: accepted
- Date: 2026-11-13
- Amends: ADR 0005 (readerG, subscriber buffer, shutdown steps 5-6, /metrics)

## Context

At about 1,000 connects/s the agent used 14.7% of one CPU (WSL2, 16 vCPUs),
almost all of it Go scheduler thread wakeups plus one `epoll_wait` per BPF
event; per-event work is about 1 us. The V1 target is under 3% of one CPU at
1,000 connects/s (`docs/PROJECT_SCOPE.md`, still a hypothesis until the
benchmark runs).

The numbers behind this decision are profiling evidence from single runs on
WSL2, not benchmark results. A prototype that drained the ring and then slept
reached 1.9% (10 ms) and 0.6% (50 ms) with no loss. A smoke run of the real
implementation at 100 connects/s gave 1.4%, down from 8.2%. None of these is a
claim about the V1 target; that comes from `cmd/pathpulse-bench` on the
benchmark VM.

## Decision

1. `readerG` drains every committed ring record without blocking
   (`Source.ReadBatch`, called until the ring is empty), sends the events to
   `eventChan` one at a time (non-blocking), then waits `min(I, elapsed*K/n)`
   before the next drain. `I` is `--ring-poll-interval` (default 50 ms), `K` is
   256, `n` is the number of ring records the drain consumed (decode failures
   included) and `elapsed` is the time since the previous drain started (`I` for
   the first drain). If a drain consumes nothing and no synced query is
   waiting, `readerG` blocks in `Source.WaitReady`, so an idle agent does not
   wake. A drain that consumed only undecodable records still counts as
   consuming (n > 0), so it is paced rather than idle. `--ring-poll-interval 0` disables pacing: the reader
   drains back to back while data is pending and blocks in `WaitReady` when the
   ring is empty.
2. `eventChan` stays `chan bpf.Event`, cap 4096, drop-newest;
   `go_queue_overflow` is unchanged. The overflow warning is logged once per
   `ReadBatch` delivery (at most 1024 events), with a `count` field.
3. `Source` gains `ReadBatch` (non-blocking, skips and counts undecodable
   records in `DecodeErrors`), `WaitReady` (blocks without consuming a record)
   and `Wake`; `Stop` also wakes the reader after its flush. `Read` is
   unchanged but must not be interleaved with `ReadBatch`.
4. Queries are synced. Before answering, `top` (HTTP and Unix socket) has
   `readerG` complete a full drain that starts after the request arrived, so
   every record committed before the request is in `eventChan` (or counted as
   dropped), and `pipelineG` processes everything already queued before it
   answers. `/metrics` stays a lock-free snapshot unless `?sync=1` is passed.
   Synced HTTP responses carry `X-PathPulse-Synced: 1`. The Unix `top` reply
   has no header; it is synced in the same way.
5. `readerG` selects on `stopping`, a channel closed by `Run` after
   `source.Stop()` returns, to end a pacing wait early, and on a one-slot poke
   channel that a synced query uses to cut a pacing wait short. It still exits
   only when `ReadBatch` returns `ErrDrained`, and never selects on
   `ctx.Done()`. `WaitReady` is never called after `ErrDrained`, and after every
   `WaitReady` return the ring is drained to empty (or `ErrDrained`) before the
   next wait.
6. The per-live-subscriber buffer grows from 256 to 1024.
7. Sync limits and failure semantics:
   - The reader sync is capped at 2 s inside the engine (`defaultSyncCap`);
     exceeding it returns `ErrSyncTimeout`.
   - A synced request as a whole (reader sync plus the `pipelineG` barrier) is
     bounded at 5 s (`syncedRequestTimeout`), applied to `/api/v1/top`,
     `/metrics?sync=1` and Unix `top`.
   - A sync failure or deadline returns 503 on HTTP and an
     `{"error": "..."}` reply on Unix `top`. A stale or partial answer is never
     returned in its place. A `Sync` or `Query` after the engine has stopped
     returns `ErrEngineStopped`, which maps to 503.
8. After any `ReadBatch` or `WaitReady` error, `readerG` sleeps `minErrorSleep`
   (2 ms) whatever `I` is, including after `stopping` has closed, so a
   persistent error cannot spin the reader. Each error increments
   `go_ring_read_errors`; the warning log is rate-limited to one per second
   with a `suppressed` count. Waiters registered during a failed drain are put
   back, since their records are not yet in `eventChan`.
9. `Source.MaxRecords` bounds how many records one drain may consume, so a
   decode-error flood or a producer outrunning the reader cannot keep a single
   drain going forever. It is `ringBufferSize / (roundup8(min(EventV1Size,
   EventV2Size)) + 8)`, 14,563 for the 1 MiB ring. Invariant: every reserve
   site in `connect.bpf.c` uses `struct event_v2` (80 bytes, so the real
   capacity is 1 MiB / 88 = 11,915 records), and the bound uses the smaller
   event_v1 size, so it is conservative. A new record type smaller than
   `EventV1Size` (64 bytes) would break the bound and must update
   `maxRecords`.
10. Governance, restated: `readerG` exits only on `ErrDrained` from
    `ReadBatch`, and selects on `stopping` but never on `ctx.Done()`.
    `pipelineG` is unchanged: it exits only when `eventChan` closes.

Decisions: the default interval is 50 ms (0.6% against 1.9% at 10 ms
in the profiling prototype),
and Sync was chosen over unsynced queries (below).

## Loss accounting

After a synced `/metrics?sync=1` read, with no other traffic:

```text
bpf_connect_started_emitted + bpf_outcome_emitted + bpf_retransmit_emitted
  = go_events_processed + go_queue_overflow + go_decode_errors
```

On a host with background connects the counters can move between the sync and
the snapshot, so a nonzero residual that does not repeat on an immediate
second read is not a loss. `go_live_subscriber_drops` is separate (it counts
copies, not events). `bpf_ring_reserve_failed` and `bpf_outcome_dropped` are
events that were never emitted, so they are outside this identity.

## Alternatives considered

- `chan []bpf.Event`: one channel operation per batch, but overflow drops
  whole batches, the cap counts batches, and `pipelineG` changes; per-event
  sends already capture the measured gain.
- Fixed sleep without the rate term: bursts grow as `rate*I` and overflow
  `eventChan` at rates the continuous reader handled.
- Pure timer polling: simpler sync, but an idle agent wakes `1/I` times per
  second.
- Unsynced `top` with a 10 ms interval: no sync code, but `top` and `/metrics`
  trail the kernel by up to `I`, which adds about `rate*I` attempts of noise to
  the benchmark's loss checks.
- `BPF_RB_NO_WAKEUP` with threshold wakeups: changes `connect.bpf.c`'s submit
  path and still needs a user-side deadline; held in reserve if the VM misses.
- `GOMAXPROCS` cap: already 2 on the target VM, and it does not address the
  cause. It stays an optional, unmeasured knob for many-core hosts.

## Consequences

- Live events arrive up to `I` late and in bursts; the first event after idle
  is immediate.
- On plain `/metrics`, `go_*` counters trail `bpf_*` by up to `I`; use
  `?sync=1` to compare them.
- A step from quiet to more than about `4096/I` events/s can overflow
  `eventChan` for one cycle; the drops are counted in `go_queue_overflow`.
- Shutdown is not delayed by `I`: `stopping` ends a pacing wait as soon as
  `Stop` returns, and the post-Stop drain runs back to back.
- Each synced query costs one reader wakeup, so a loopback client polling
  `top` in a loop forces a wakeup per request. That costs CPU, not events.
- New metrics: `go_ring_polls` (drain passes, including failed ones),
  `go_decode_errors` and `go_ring_read_errors` (counters);
  `ring_poll_interval_ms` (gauge, emitted next to `uptime_seconds`, not in the
  batch `agent_counters`). The gauge truncates to whole milliseconds, so the
  flag accepts 0 or 1 ms to 250 ms only.

## Known limits, not addressed here

- `readerG` never exits on a persistent `ReadBatch` error, so shutdown would
  wait on it. It is now a 2 ms sleep loop rather than a spin.
- The waiter list grows during a persistent ring error, one entry per synced
  query. Entries are removed only when a drain completes, not when the query
  times out.
- `HealthSnapshot` after `Close` reads closed maps.
- The HTTP server has no `WriteTimeout`; it is loopback only.
