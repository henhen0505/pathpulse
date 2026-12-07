# PathPulse operational runbook

Operator-facing reference for running and troubleshooting `pathpulse run` (the
agent) and, where noted, `pathpulse-collector`. This is not a design
document -- see `docs/adr/0005-daemon-architecture.md` and
`docs/adr/0006-collector-and-storage.md` for the "why."

## 1. Health check quick reference

| Endpoint | Purpose | Healthy response |
|---|---|---|
| `GET /healthz` | Process is up and serving HTTP | `200 OK`, body `ok\n` |
| `GET /readyz` | Engine's main loop has started | `200 OK` body `ok\n` once ready; `503` body `not ready\n` before `Run` starts its loop |
| `GET /metrics` | Cumulative counters, JSON | `200 OK`, JSON object (see section 2) |
| `GET /api/v1/top?window=30s&limit=10` | Ranked edges for the current window | `200 OK`, `{"window": {...}, "ranked": [...]}` |

All four bind loopback only (`127.0.0.1:7780` by default, `--http` to
override); the daemon refuses to bind a non-loopback address.

```sh
curl -s http://127.0.0.1:7780/healthz
curl -s http://127.0.0.1:7780/readyz
curl -s http://127.0.0.1:7780/metrics | jq .
curl -s 'http://127.0.0.1:7780/api/v1/top?window=30s&limit=10' | jq .
```

`/readyz` returning `503` after the daemon has been up for more than a few
seconds is itself a symptom -- `Engine.Run` never reached its main loop
(check logs for a startup error, e.g. BPF attach failure).

## 2. Counter reference (`/metrics`)

Every counter is cumulative since daemon start (resets on restart, per
`TestRestartBPFReattach` -- see section 3). Field names below are the exact
JSON keys (`internal/agent/health.go`).

### BPF-side (`bpf_*`, from `Source.ReadStats()`, summed across CPUs)

| Counter | Meaning | Nonzero/climbing indicates | Urgency |
|---|---|---|---|
| `bpf_ring_reserve_failed` | Kernel ring buffer had no space for a record | Kernel-side event loss; agent never saw these events at all | Investigate if climbing; urgent if climbing fast under normal load |
| `bpf_metadata_miss` | Lookup into the kernel metadata map found no entry | An outcome/retransmit event arrived for a connection whose metadata was never inserted or was already removed. Expected sources: connects in flight while the hooks attach have no entry (a small bump at daemon start), and every retransmit on an inbound socket or a socket opened before the agent started counts, indefinitely. A steady climb on a host with inbound or long-lived traffic is therefore normal. The total is `bpf_metadata_miss_fexit` (a connect whose fentry was skipped, or that predates the agent, but not a repair connect: harmful) plus `bpf_metadata_miss_retransmit` (retransmits on untracked sockets: harmless); read the split, not the total | Investigate only if it climbs faster than inbound/pre-agent retransmits explain |
| `bpf_metadata_insert_ok` | Metadata map insert succeeded | Informational -- expected to track `bpf_connect_started_emitted` roughly 1:1 | Informational |
| `bpf_metadata_insert_fail` | A fentry run left the connect without a fresh metadata entry. Total of `bpf_insert_fail_e2big` (map full), `bpf_insert_fail_lock` (hash bucket lock not taken: `-EBUSY`, `-EDEADLK`, `-ETIMEDOUT`) and `bpf_insert_fail_other` (anything else, including a zero socket cookie). The connection gets no outcome | A stale entry under the same socket pointer no longer moves this counter: fentry replaces it and counts `bpf_stale_replaced` (ADR 0008). `e2big` means the 65,536-entry map is full (see `bpf_occupancy` and the census); `lock` and `other` are not expected at all | Expected 0 on a healthy host. Urgent if not |
| `bpf_outcome_emitted` | An established/failed outcome event was emitted | Informational (expected steady climb under traffic) | Informational |
| `bpf_outcome_dropped` | An outcome could not be emitted because the kernel ring buffer had no space (ring pressure only; a metadata miss is counted in `bpf_metadata_miss`) | Lost outcome attribution | Investigate |
| `bpf_recursion_misses_connect_entry`, `_connect_exit`, `_state_change`, `_state_change_b`, `_retransmit` | Times the kernel skipped that program because the same program was already active on that CPU (an interrupt nesting inside it, or, on a preemptible kernel, another task preempted inside it; read from the kernel's per-program counter, which counts even with `bpf_stats_enabled=0`). `state_change` and `state_change_b` are two identical programs, so a close is lost only if both skip it. Absent from `/metrics` if the read fails (`go_recursion_read_errors` counts the failures) | Non-zero means hook invocations were silently skipped. A skipped fentry loses that connect with no events (`bpf_metadata_miss_fexit` moves). A skipped fexit, or a close skipped by both state-change programs, can leave a stale entry; it surfaces when its pointer is reused (`bpf_stale_replaced`, `bpf_stale_mismatch_*`, and `bpf_stale_outcome_lost` if it never claimed an outcome) or in the census | `connect_entry` and `connect_exit` expected 0. `state_change`, `state_change_b` and `retransmit` misses are reported, not alarms: on WSL2 with the default `none` preempt mode and closed load, `state_change` was skipped 2,818 and 2,314 times in two 30 s blocks (before the second program existed). Under full preemption in an earlier probe, `connect_entry` reached 260 (section 5) |
| `bpf_stale_replaced`, `bpf_stale_replaced_same_socket` | fentry found an entry under its socket pointer and evicted it, or a repair connect (`bpf_connect_repair_skipped`) did; `_same_socket` is the subset where the cookie matched (the same socket reconnected). Counted only when the eviction wins its delete claim | A cleanup hook was skipped earlier. This is the mechanism working, not itself a loss. A repair connect evicts without replacing anything | Reported; compare with `bpf_stale_outcome_lost` |
| `bpf_stale_mismatch_fexit`, `_state_change`, `_retransmit` | A hook found an entry whose cookie is not the socket's (a different socket reused the pointer) and discarded it. Counted only when the discard wins its delete claim | As above; an inbound socket reusing a dead pointer shows here | Reported |
| `bpf_stale_outcome_lost` | An entry was discarded before it claimed an outcome, so that connection's outcome never appeared | A real lost outcome (a skipped fexit, or both state-change programs skipped). Counted when the entry is discarded, which can be long after the skip | Expected 0 at a fixed rate. Investigate any rise |
| `bpf_fexit_stale_same_socket` | fexit found a same-socket leftover (different thread, flags already set, close before a nonnegative return, or a different destination) and won its delete claim | A reconnect on the same socket whose fentry was skipped | Expected 0 |
| `bpf_fexit_skip_evidence` | An entry was discarded that never had its fexit | A skipped fexit | Expected 0 |
| `bpf_established_inferred` | The handshake transition was skipped and establishment was inferred from a later state change | A skipped `SYN_SENT -> ESTABLISHED` run. The outcome is right; its duration is not recorded. Not pure skip evidence: a simultaneous open or a self-connect (`SYN_SENT -> SYN_RECV -> ESTABLISHED`) is dropped by the early filter and counts here with no skip, no duration, and its outcome delayed to its first `ESTABLISHED -> x` transition | Reported |
| `bpf_listen_discard` | A socket moved to LISTEN and the entry at its key was discarded, whatever its cookie. Counted only when the discard wins its delete claim | Either a close that both state-change programs skipped (a socket that connected, closed and listened: a normal close discards its entry first, so a normal connect, close, listen does not move this), or a foreign stale entry sitting at the key of a socket that starts listening. The foreign case is counted here, not in `bpf_stale_mismatch_state_change`, because the LISTEN check runs before the ownership check. An unclaimed entry also moves `bpf_stale_outcome_lost` | Reported |
| `bpf_connect_repair_skipped` | A connect on a socket in `TCP_REPAIR` mode (CRIU restore). No SYN is sent and the connect is not tracked; any entry left at its key is evicted | A tool restoring sockets on the host. The bench treats it as a broken exclusion | Informational; the bench blocks on it |
| `bpf_insert_lookup_vanished` | The entry that made a fentry insert fail with `EEXIST` was gone by the lookup, so the insert was retried | Nothing in the design deletes an entry in that window, so it cannot move | Expected 0. Urgent: do not trust the insert accounting until explained |
| `bpf_connect_v4mapped_skipped` | A v4-mapped connect (AF_INET6 socket to an IPv4 address) reached `tcp_v4_connect`; it is not tracked | IPv6 sockets dialing IPv4 addresses; they have no events, by design | Informational |
| `bpf_retransmit_failed_ignored` | Kernels with the three-argument tracepoint (upstream v6.17 and later, every 7.0 kernel): a retransmit that did not go out; no event emitted | Always 0 before v6.17 | Informational |
| `bpf_cookie_zero` | `bpf_get_socket_cookie` returned 0; the connect was not tracked | The helper is unusable on this kernel | Expected 0. Urgent |
| `bpf_metadata_delete_ok`, `bpf_metadata_delete_fail` | Entries deleted; deletes that returned an error | A failed delete leaves the entry marked mid-delete forever (the census reports it stuck) | `delete_fail` expected 0. Urgent |
| `bpf_delete_contended`, `bpf_entry_recycled_during_read` | Two hooks deleted the same entry; an entry was reused by another socket while an event was being filled | The design says neither can happen (one socket's hooks never overlap) | Expected 0. Urgent: do not trust attribution until explained |
| `bpf_fentry_entered` | fentry runs on AF_INET TCP sockets, counted before the insert | Equals `bpf_connect_started_emitted` + `bpf_started_reserve_failed` when idle | Informational |
| `bpf_started_reserve_failed`, `bpf_retransmit_reserve_failed` | The two parts of `bpf_ring_reserve_failed` | Ring pressure on connect or retransmit events | As `bpf_ring_reserve_failed` |
| `bpf_occupancy` | Gauge, `/metrics` only: `bpf_metadata_insert_ok` minus `bpf_metadata_delete_ok`, the entries the map should hold. Signed, since the two are read one after the other | Climbing while the number of live connections is flat means entries are leaking; compare with the census | Investigate if it climbs toward 65,536 |
| `bpf_run_time_ns_<program>`, `bpf_run_cnt_<program>`, `bpf_stats_enabled` | Per-program run time and run count, `/metrics` only. Both are 0 unless `kernel.bpf_stats_enabled` is 1 | Cost of each hook | Informational |
| `bpf_connect_started_emitted` | A connect-attempt event was emitted | Informational | Informational |
| `bpf_retransmit_emitted` | A retransmit event was emitted | Informational under normal load; a sustained high rate on one edge is itself the diagnostic signal `pathpulse top` surfaces | Informational unless correlated with an incident |

### Go-side (`go_*`, from `internal/agent`)

| Counter | Meaning | Nonzero/climbing indicates | Urgency |
|---|---|---|---|
| `go_queue_overflow` | `eventChan` was full; a decoded event was dropped (drop-newest, ADR 0005) | User-space can't keep up with the reader; sits next to `bpf_ring_reserve_failed` as the other half of the loss-accounting story | Investigate; urgent if sustained (see section 3, "high connection-rate event loss") |
| `go_live_subscriber_drops` | A live-subscriber channel (1024 cap) was full; an event was dropped for that one subscriber | A `pathpulse live` client is reading too slowly | Informational unless a client depends on completeness |
| `go_enrichment_misses` | cgroup-to-unit-name resolution failed (both `/proc` and `/sys/fs/cgroup` fallback) | Process exited before enrichment, or cgroup ID reuse raced the cache TTL | Informational; numeric cgroup ID remains authoritative (ADR 0005) |
| `go_edge_cardinality_overflow` | A new `EdgeKey` was rejected because the current window already holds `DefaultMaxEdges` unique edges | Destination cardinality exceeded the bound; existing edges keep accumulating, new ones are dropped for the rest of the window | Investigate if sustained (see section 3, "high destination cardinality") |
| `go_aggregator_windows_completed` | A 5s aggregation window rotated | Informational; expected steady climb (~1 every 5s) | Informational |
| `go_window_history_edges` | Gauge, `/metrics` only: edges held across the completed windows in the window history (see "Reading the window history") | Memory in use by the history, at most 20,000 edges (about 3.4 MB: 168 bytes per edge, heap held by 24 windows of 833 edges built from short commands and dotted-quad destinations, measured by `BenchmarkWindowHistoryHeap` in `internal/agent` as `HeapAlloc` after a GC minus before; longer command names and IPv6 literals cost more, and a response built by the `windows` request is a separate, transient copy) | Informational |
| `go_window_history_dropped` | Counter, `/metrics` only: completed windows evicted from the history because it held 24 windows or would exceed 20,000 edges | A consumer that reads the history less than every two minutes at the default window, or windows with many edges (two full windows of 10,000 fill it) | Informational; a reader that needs a dropped window gets `dropped: true` |
| `go_recursion_read_errors` | A read of the per-program recursion-miss counters failed, so that snapshot has no `bpf_recursion_misses_*` keys | The kernel refused the program-info read | Expected 0; investigate if it climbs |
| `go_ring_polls` | readerG drain passes, including ones that ended in a read error | Informational; with pacing it should run at about min(events/s, 1000/`ring_poll_interval_ms` + synced queries/s) (see section 3, "pacing health") | Informational |
| `go_decode_errors` | Ring records that did not decode (skipped, never delivered) | An ABI mismatch between the BPF object and the Go decoder, or a corrupt record | Urgent: expected 0. Do not trust the rest of the counters until it is explained |
| `go_ring_read_errors` | A `ReadBatch` or `WaitReady` call failed; the reader sleeps 2 ms and retries | A broken ring reader. Events are not being drained, and shutdown would wait on it | Urgent: expected 0 |
| `go_events_processed` | Events that made it through `pipelineG` | Informational; primary throughput signal | Informational |
| `go_batches_dropped` | `batchChan` (cap 12) was full when `onComplete` tried to enqueue a batch | Collector unreachable for >60s, or sender stuck retrying | Investigate; expected during a known outage (ADR 0006), urgent if collector is supposed to be up |
| `go_batches_sent` | Batch POSTed and accepted (`204`, including idempotent duplicates) | Informational; primary delivery-health signal | Informational |
| `go_batches_failed` | Batch hit a permanent client error (4xx except 429, or schema mismatch 422) | Bad batch or schema drift between agent and collector | Investigate; urgent if `go_batches_failed` climbs alongside `go_events_processed` (nothing is getting through) |
| `go_sender_retries` | `senderG` retried a batch after a transient failure (network error, 5xx, 429) | Collector flaky or momentarily overloaded | Informational if occasional; investigate if sustained |
| `go_batches_drain_abandoned` | A batch was still in `batchChan` when the shutdown drain deadline (5s default) fired | Collector was unreachable during shutdown; those batches are gone | Informational for a single restart; investigate if it happens every restart |
| `go_batches_convert_errors` | `WindowToBatch` failed or panicked inside `onComplete` | A bug in batch conversion, not a delivery problem | Urgent -- indicates a code defect, not load |
| `go_internal_inconsistency` | Outcome events the hooks cannot have produced: an unknown outcome name, the kernel's own `internal_inconsistency` outcome, an `established` whose old state is neither `SYN_SENT` nor ESTABLISHED-or-later, or a `close_error`/`unknown_canceled` with old state 0 | A kernel or classifier assumption was wrong, or a decoder mismatch | Expected 0. Urgent |
| `go_outcome_<class>_<bucket>` | Outcomes by class (`established`, `setup_error`, `close_error`, `unknown_canceled`, `internal_inconsistency`) and old-state bucket (`none`, `syn_sent`, `inferred`, `other`). Every key is always present | `go_outcome_established_inferred` is the Go-side view of `bpf_established_inferred` | Informational |
| `go_run_stats_read_errors` | A per-program run-stat read failed; those keys are absent | The kernel refused the program-info read | Expected 0 |
| `uptime_seconds` | Seconds since `Engine.Run` started | -- | Informational |
| `live_subscribers` | Current count of connected `live`/streaming clients | -- | Informational |
| `ring_poll_interval_ms` | Gauge, not a counter: the configured `--ring-poll-interval` in whole milliseconds (0 means pacing is off). Not included in batch `agent_counters` | -- | Informational |

With the paced reader (ADR 0007), plain `/metrics` is a lock-free snapshot, so
`go_*` counters can trail `bpf_*` by up to `ring_poll_interval_ms`. To compare
the two sides (for example `bpf_*_emitted` against `go_events_processed` plus
`go_queue_overflow` plus `go_decode_errors`), read `/metrics?sync=1`: it makes
the reader drain everything committed before the request and answers with an
`X-PathPulse-Synced: 1` header. A synced read that cannot complete returns
`503` (a reader sync is capped at 2 s, the whole request at 5 s). A nonzero
`go_decode_errors` or `go_ring_read_errors` is urgent: an ABI mismatch or a
broken reader, not load.

No numeric alert thresholds (e.g. "`go_queue_overflow` > N/min is urgent")
exist yet -- **pending benchmark validation** via `cmd/pathpulse-bench`
(section 6). Treat "climbing" vs. "flat" as the operative signal until real
load numbers exist.

## 3. Common failure scenarios and recovery

### Collector unreachable

- **Symptom:** `go_batches_dropped` climbs; `go_sender_retries` climbs;
  `go_batches_sent` flatlines; logs show `shutdown: sender.Run returned` with
  an error only at shutdown, otherwise no per-batch logging (retries are not
  logged individually).
- **Likely cause:** network partition, collector down, DNS failure, expired
  TLS cert, wrong `--collector-url`.
- **Recovery:** The agent requires no operator action to survive this --
  `senderG` retries with jittered exponential backoff (1s/2s/4s/8s, capped at
  15s) and drops the oldest-arriving-newest batch via `batchChan`'s
  drop-newest policy once the 12-slot buffer (one minute of windows) fills.
  It never crashes and never grows memory unbounded; this is the tested
  guarantee in `internal/sender/sender_test.go`'s `TestBoundedMemoryDuringOutage`
  and `TestBatchOutputBoundedMemory`. Fix the collector/network path; once
  reachable again, `senderG` resumes and `go_batches_sent` climbs. Batches
  dropped during the outage are gone (no disk spool -- a V2 candidate per
  `docs/PROJECT_SCOPE.md`); the gap is visible in the collector's stored
  `sequence` numbers and in `go_batches_dropped`.

### High connection-rate event loss

- **Symptom:** `go_queue_overflow` and/or `bpf_ring_reserve_failed` climb
  while `go_events_processed` keeps climbing too (the pipeline isn't stalled,
  it's just shedding load); logs show repeated
  `"agent: eventChan overflow, event dropped"` warnings. The warning is one
  line per delivered ring batch (at most 1024 events), with a `count` field
  giving the number dropped in that batch, so sum `count`, not lines.
- **Likely cause:** connection rate exceeds what user-space (or the kernel
  ring buffer) can drain, i.e. above the supported load.
- **This is not a bug to "fix" blindly.** Per `docs/PROJECT_SCOPE.md`'s
  philosophy, the project's job is to report loss honestly and bound memory,
  not to silently claim unlimited throughput. Confirm the loss is
  proportionate to load (compare against `cmd/pathpulse-bench rate-sweep`
  results once run, section 6) rather than assuming it's an outage. If loss
  appears below the documented supported rate, that is a real regression --
  investigate before dismissing it as expected.
- **Step from quiet to busy (transient).** The reader drains the ring in bursts
  at most `--ring-poll-interval` apart. A step from near-idle to more than
  about 4096/`I` events/s (`I` in seconds; about 80,000/s at 50 ms) can
  overflow `eventChan` for one cycle, until the rate term shortens the sleep.
  The drops are counted in `go_queue_overflow`. A short burst of overflow at
  the start of a load step that then stops climbing is this, not a regression.

### Pacing health

- **Check:** `go_ring_polls` per second should be about
  min(events/s, 1000/`ring_poll_interval_ms` + synced queries/s). At the
  default 50 ms that is about 20/s plus any synced queries when busy, and near
  0 when idle. Far above that, with `go_ring_read_errors` climbing, means the
  reader is failing and retrying every 2 ms. Far above that with no errors
  means pacing is off (`ring_poll_interval_ms` is 0).
- **Hammering `/api/v1/top`.** Each synced request wakes the reader once. A
  loopback client polling `top` or `/metrics?sync=1` in a tight loop therefore
  costs CPU (and raises `go_ring_polls`), not events. Poll at human rates.

### Postgres/database issues (collector side)

- **Symptom:** Collector logs ingest errors; `/api/v1/ingest` returns `503`
  to agents (which triggers their normal retry path, same as "collector
  unreachable" above); dashboard pages fail to render.
- **Likely cause:** connection pool exhaustion, Postgres down, migration
  failure at collector startup, disk full, retention loop backing up.
- **Recovery:** Check the collector's own logs first (its `PATHPULSE_COLLECTOR_DSN`
  target, per `docs/DEPLOY.md`). Migrations are advisory-locked and run
  automatically on startup -- a failed migration blocks collector startup
  entirely, so a collector that won't come up at all is likely this. The
  query path measured in `docs/benchmark-sql.md` (52.7ms cold / 35-39ms warm
  against 1.25M rows) gives a real baseline: if the 24h unhealthy-edge query
  is taking anywhere near the 250ms target in production, that's a signal
  something has changed (row count, missing index, plan regression) relative
  to the measured baseline, not expected behavior.

### Daemon restart

- **Symptom:** Planned restart (deploy, config change) or recovery from a
  crash.
- **What a clean restart actually proves** (per `TestRestartBPFReattach`):
  BPF programs detach and re-attach across two `Open()`/`Close()` cycles
  without a stale kernel object blocking the second load; the new instance
  inherits no state from the previous run (its `go_*` counters are zero
  before it reads its first event, and its fresh ring buffer delivers none of
  the previous instance's events); shutdown of the first instance completes
  within a bounded time (no hang). `bpf_*` counters are not zero at startup
  on a busy host: they count host-wide traffic from the moment the programs
  attach.
- **What it does NOT prove:** no data loss across the restart. There is no
  disk spool or state persistence (an explicit V2 candidate). Any events,
  in-flight windows, or queued batches from before the restart are gone --
  this is expected V1 behavior, not a bug. A fresh `run_id` (v4 UUID,
  generated at startup, never read from `/proc`) means the collector's
  sequence numbering also restarts at 1 for that `run_id`; nothing needs to
  be reconciled manually.
- **Recovery:** none needed beyond starting the daemon again. If
  `/run/pathpulse/pathpulse.sock` exists from an unclean shutdown (e.g.
  `SIGKILL`), the daemon dials it first; a stale socket is detected and
  unlinked automatically (ADR 0005). This is not mutual exclusion --
  see section 5.

### High destination cardinality

- **Symptom:** `go_edge_cardinality_overflow` climbs within a window;
  existing tracked edges keep updating normally.
- **Likely cause:** a workload is connecting to far more unique
  destinations (address:port:cgroup:command combinations) than
  `aggregate.DefaultMaxEdges` per 5-second window.
- **Recovery:** none required for memory safety -- the aggregator rejects
  new `EdgeKey`s past the cap and counts the rejection; it does not evict an
  existing edge to admit a new one (within-window LRU eviction is explicitly
  deferred, see section 5). Memory stays bounded regardless of how extreme
  the cardinality gets. If the overflowing edges matter diagnostically,
  reduce window duration is not a fix here; this is a scope/config
  discussion (raising the cap), not an incident to page on.

## 4. Log message reference (shutdown sequence)

Structured logs (`log/slog`) narrate ADR 0005/0006's shutdown steps by
number. In order, during a normal `SIGTERM`/`SIGINT` shutdown:

| Order | Message | Step | Source |
|---|---|---|---|
| 1 | `shutdown: context canceled` | 2 | `engine_linux.go` |
| 2 | `shutdown: source.Stop called` (or `shutdown: source.Stop failed` on error) | 5 | `engine_linux.go` |
| 3 | `shutdown: readerG drained, eventChan closed` | 7 | `engine_linux.go` |
| 4 | `shutdown: pipelineG flushed` | 8 | `engine_linux.go` |
| 5 | `shutdown: subscribers closed` | 9 | `engine_linux.go` |
| 6 | `shutdown: batchChan closed` (only if `--collector-url` set) | 8 (ADR 0006) | `engine_linux.go` |
| 7 | `shutdown: sender BeginDrain called` (only if collector output enabled) | 9 (ADR 0006) | `run_linux.go` |
| 8 | `shutdown: sender.Run returned` (or with `err` field on failure) | 9 (ADR 0006) | `run_linux.go` |
| 9 | `shutdown: source.Close called` (or `shutdown: source.Close failed` on error) | 10 | `run_linux.go` |

Steps 3-4 (HTTP `Shutdown`, Unix listener close) run concurrently with step 2
above -- they are independent reactions to the same context cancellation, not
a sequential predecessor (ADR 0005). The messages are unchanged by the paced
reader (ADR 0007), and step 6 (the reader's final drain) does not wait out
`--ring-poll-interval`: a pacing wait ends as soon as `source.Stop` returns.

Detaching fentry in `source.Stop` updates the `tcp_v4_connect` trampoline, so
connects in flight at that moment can skip fexit. The last batch can then carry
`bpf_fexit_skip_evidence` or other stale counters that the workload did not
cause. The benchmark reads its end-of-run counters before `Stop`.

Startup, for reference:

| Message | Meaning |
|---|---|
| `startup: bpf source open failed` | Fatal -- daemon exits; check BPF/BTF/kernel compatibility, capabilities |
| `startup: bpf source opened` | BPF programs loaded and attached |
| `startup: collector output enabled` (fields: `collector_url`, `agent_id`, `run_id`) | `--collector-url` was set; bearer token is never included in this or any log line |
| `startup: collector output disabled` | No `--collector-url`; agent runs local-only |
| `agent: engine configured` (fields: `window`, `max_edges`, `batch_output`, `ring_poll_interval`, and `agent_id`/`run_id` when enabled) | `NewEngine` finished wiring options |
| `agent: engine started` | `Run`'s main loop is about to start |

Per-event warnings/errors (not part of the shutdown sequence, can occur any
time under load):

| Message | Meaning |
|---|---|
| `agent: eventChan overflow, event dropped` (field: `count`) | See section 3, "high connection-rate event loss" |
| `agent: ring read failed` / `agent: ring wait failed` (fields: `err`, `suppressed`) | The ring reader hit an error and is retrying every 2 ms (`go_ring_read_errors`). Logged at most once per second; `suppressed` counts the rest. Urgent |
| `agent: batchChan overflow, batch dropped` (field: `sequence`) | See section 3, "collector unreachable" |
| `agent: batch conversion failed, window dropped` (fields: `sequence`, `err`) | Code defect (`go_batches_convert_errors`), not a load issue -- investigate |

## 5. Known limitations / explicitly deferred

Not bugs -- pull directly from the ADRs' own deferred-items lists so an
operator doesn't file a ticket for something already scoped intentionally:

- **No Prometheus text exposition.** `/metrics` is JSON only (ADR 0005,
  "/metrics: JSON now, Prometheus text later"). Scrape it with any HTTP-aware
  tool in the interim; a `prometheus/client_golang` exporter is deferred
  until a real scraper consumer justifies the dependency.
- **No strong single-instance enforcement.** The stale-socket dial-first
  check (section 3, "daemon restart") only catches ordinary crash-and-restart;
  it is not a lock. Two daemons launched at nearly the same time could both
  attach BPF programs and duplicate every event. A second daemon also attaches
  its hooks before it discovers the socket is taken, and that attach is itself
  a trampoline update on `tcp_v4_connect`; binding the socket before attaching
  is deferred. Real mutual exclusion (PID
  file, `flock`, or systemd's own guarantees) is deferred (ADR 0005).
- **No within-window LRU eviction for edge cardinality.** Past
  `DefaultMaxEdges`, new edges are rejected outright rather than evicting an
  existing one to make room. Deferred until profiling shows the hard cap
  insufficient (ADR 0005).
- **No table partitioning on `batches`/`edge_summaries`.** Deferred to
  Week 5+ measurement; the 1.25M-row SQL benchmark (`docs/benchmark-sql.md`)
  found the existing indexes already meet the 250ms target with 4-7x
  headroom, so partitioning was explicitly not added (ADR 0006 addendum).
- **Real-VM performance benchmark not yet run.** `cmd/pathpulse-bench` is
  built and unit-tested but has not been run on a real benchmark host yet,
  and has known defects to fix first (section 6). Do not treat
  PROJECT_SCOPE.md's stretch-budget numbers (below) as measured facts.
- **No durable agent-side spool.** Batches dropped during a collector outage
  or shutdown drain are gone, not queued to disk (V2 candidate).
- **No IPv6.** V1 scope is IPv4 only (ADR 0005, ARCHITECTURE.md).
- **Metadata entries have no expiry, so a missed hook can leave a stale one.**
  Entries are deleted on TCP_CLOSE or after the outcome is handled. If a hook
  is skipped, the entry stays until its kernel socket pointer is reused or the
  daemon restarts. Since ADR 0008 a stale entry is never inherited by a later
  socket: every entry carries the socket cookie, a different socket is detected
  and the entry is discarded (`bpf_stale_mismatch_*`), and a connect on the same
  pointer replaces it (`bpf_stale_replaced`). What a skip can still cost is
  counted: a lost outcome is `bpf_stale_outcome_lost`, a skipped handshake
  transition is `bpf_established_inferred`. Attach order removes the startup
  window (ADR 0003).
  - **Residual.** Attribution is clean unless fentry or fexit is skipped
    (`bpf_recursion_misses_connect_entry` or `_connect_exit` above 0). Two
    same-socket patterns then remain: a skipped fexit followed by a skipped
    fentry on the next connect (same thread and destination) reports one outcome
    with the earlier connect's start time and identity; and after a connect whose
    later state changes were skipped, the next connect with its fentry skipped
    completes the leftover entry under the earlier identity. Both need a skipped
    `connect_entry`, so `bpf_recursion_misses_connect_entry` of 0 rules them out.
  - **Earlier observations (before the cookie check), kept as history.** In a
    one-off probe run on 2026-11-06 (WSL2 6.6.87.2, refused loopback connects
    only, no VM, no real NIC; the probes are not committed, so these numbers
    cannot be regenerated): with the default `none` preempt mode, 0 stale entries
    in 1,042 `doctor` runs at about 5,650 connects/s and across 8,752 trampoline
    updates; 0 in 55 runs under `voluntary`. Under `full` preemption with 4
    dialers and 32 CPU hogs (about 30,000 connects/s), 69 stale entries over 104
    `doctor` runs, with fexit `recursion_misses` at 70. The control without
    `doctor` had 0 stale entries and 0 fexit recursion, but 260 fentry recursion
    misses. "0 under `none`" does not hold as a general statement: closed-load
    runs on 2026-11-15 under `none` (about 400,000 connects per 30 s block) lost
    680 and 548 outcomes to skipped closes, with `state_change` skipped 2,818 and
    2,314 times, and a 1,000/s run of 40,075 connects lost 1. That is what ADR 0008
    fixes.
  - A skipped fexit moves neither `bpf_metadata_miss` nor
    `bpf_recursion_misses_*` unless recursion caused it; otherwise it shows up
    when the entry is discarded (`bpf_fexit_skip_evidence`,
    `bpf_stale_outcome_lost`). A skipped fentry loses the connect entirely;
    `bpf_metadata_miss_fexit` moves.
  - From source reading, not observed: a trampoline update by a third-party
    tool or a second daemon can make in-flight calls skip fexit with no kernel
    counter. `pathpulse doctor` skips its load check for this reason
    when a daemon answers on the default socket (or the one given with
    `--socket`), once the daemon has bound it. If the socket cannot be
    checked for any reason other than "no such socket" or "connection
    refused", the check is also skipped, with the error shown. A daemon whose
    socket failed to bind, or one in its startup or shutdown window, is not
    detected.
  - **Not covered:** IPv6 (a v4-mapped connect is counted in
    `bpf_connect_v4mapped_skipped` and not tracked) and MPTCP (untested;
    MPTCP-level sockets are never tracked, and whether an initial subflow is
    attributed correctly is unverified).

- **Live latency and burst behavior (paced reader, ADR 0007).** Events reach
  `pathpulse live`, `top`'s window and the aggregator in bursts up to
  `--ring-poll-interval` (default 50 ms) after the kernel emits them; the first
  event after an idle period is immediate. `top` and `/metrics?sync=1` are
  synced and see everything committed before the request; plain `/metrics`
  can trail by up to the interval. `--ring-poll-interval` accepts 0 (pacing
  off) or 1ms to 250ms.
- **`GOMAXPROCS` is an optional, unmeasured knob.** On a many-core host the Go
  scheduler's idle-thread wakeups were the dominant CPU cost before pacing.
  Setting `GOMAXPROCS` low is a possible further reduction, but it has not
  been measured and is not needed on the target VM (already 2 there).
- **Known reader limits.** The reader never exits on a persistent ring read
  error (shutdown would wait on it; it retries every 2 ms rather than
  spinning), the synced-query waiter list grows during such an error,
  `HealthSnapshot` after `Close` reads closed maps, and the HTTP server has no
  `WriteTimeout` (loopback only). See ADR 0007.

### Reading the census

The census is a validated snapshot of the kernel connections map. It is served
on the daemon's Unix socket only (default `/run/pathpulse/pathpulse.sock`), as
one JSON line, so asking for it makes no tracked TCP connect:

```sh
echo '{"type":"census"}' | socat - UNIX-CONNECT:/run/pathpulse/pathpulse.sock | jq .
```

It reads all counters, copies the map with a batched lookup, reads the counters
again, and accepts the snapshot only if no counter moved, no fentry run was
between its insert and its emit, and no entry was mid-claim or mid-delete. It
tries up to 5 times. It never returns map keys (kernel addresses); entries are
identified by socket cookie. It scans all 65,536 buckets, so run it when the
host is quiet, never inside a measurement window, and not in a loop.

| Field | Meaning |
|---|---|
| `status` | `ok` or `unstable` |
| `reason`, `attempts` | Why the last attempt was rejected; how many were made |
| `counters` | The counter snapshot that was validated, only when `ok`. Use these, not a separate `/metrics` read, for any conservation check |
| `total` | Entries in the map |
| `unclaimed` | Entries that have not claimed an outcome. A connection still in progress has one |
| `by_flag` | Entries per state-word flag |
| `old`, `old_total`, `old_truncated` | Entries older than 1 s as cookie, flags, age (oldest first, at most 1,000; the cap is uncalibrated, and a host with more long-lived tracked connections than that truncates the list, so a dead-entry join against it reads as inputs missing) |
| `stuck` | Entries marked mid-delete in 3 consecutive snapshots |
| `stat_sums_error` | Set if a counter identity is violated |

- **`ok`.** Compare `total` with the number of connections you expect and with
  `bpf_occupancy`. Old entries should be live long-lived connections: look their
  cookies up with `ss -tie` (the `sk:` field) or an `inet_diag` dump. An old
  unclaimed entry whose socket is gone is a leftover from a skipped hook.
- **`unstable`, reason `counters_changed`, `fentry_in_flight`,
  `outcome_in_flight` or `delete_in_flight`.** The host is busy: connects were
  happening during the scan. Retry when traffic is lower. Persistent instability
  on a quiet host is not expected.
- **`unstable`, reason `stuck_delete_claimed`, or a non-empty `stuck`.** A delete
  failed (`bpf_metadata_delete_fail` above 0) and the entry is marked mid-delete
  for good, so every later census is rejected. This should not happen; restart
  the daemon (a new map is loaded) and report it with the kernel version.
- **`unstable`, reason `outcome_in_flight`, never clearing.** Usually load, but
  if it persists on a quiet host and `bpf_entry_recycled_during_read` is above 0,
  an entry was reused by another socket while an event was being filled. That
  path leaves `OUTCOME_CLAIMED` set without `OUTCOME_DONE` on the other socket's
  entry, so the census reports it as in flight, never as stuck. It fails closed:
  no census is accepted while that entry remains. `bpf_entry_recycled_during_read`
  is zero-gated, so any rise is already an alarm; restarting the daemon loads a
  new map and clears the entry.
- **`unstable`, reason `batch_read_failed` or `counter_read_failed`.** A kernel
  read failed; not a statement about the entries.
- **`stat_sums_error` set.** An impossible counter: a count was lost or double
  counted. Do not rely on the counters until explained.

### Reading the window history

The agent keeps the last 24 completed aggregation windows (two minutes at the
default 5 s window) in memory, always on and with no flag, within a total of
20,000 edges across the retained windows. A window completes when the first
event after its end arrives (or at shutdown), and is appended to the history
then; nothing else runs per event. When a new window would exceed either cap the
oldest windows are dropped first and counted in `go_window_history_dropped`;
`go_window_history_edges` is the edges currently held. Its memory and CPU are
part of the measured agent.

It is served on the Unix socket only, read-only, as one JSON line (no TCP
endpoint, no live subscriber):

```sh
echo '{"type":"windows","since_ns":0}' | socat - UNIX-CONNECT:/run/pathpulse/pathpulse.sock | jq .
```

`since_ns` selects the windows whose `end_ns` is greater than it. The response:

```json
{"windows": [{"start_ns": 0, "end_ns": 0, "edge_cardinality_overflow": 0,
              "edges": [{"cgroup_id": 0, "tgid": 0, "command": "", "destination_addr": "",
                         "destination_port": 0, "address_family": 2, "attempts": 0,
                         "established": 0, "failed": 0, "retransmits": 0, "duration_min_ns": 0,
                         "duration_max_ns": 0, "duration_sum_ns": 0, "duration_count": 0}]}],
 "dropped": false, "dropped_total": 0}
```

- Times are `CLOCK_MONOTONIC` nanoseconds (the base of an event's
  `observed_at_ns`), not wall-clock. `start_ns` is the first event's time and
  `end_ns` is `start_ns` plus the window length; a window cut short by shutdown
  keeps its nominal end. Windows are not contiguous: one starts at the first
  event after the previous one ended.
- `dropped` is true when an evicted window ended after `since_ns`, so the list
  may lack part of the span asked for. `dropped_total` is the evictions since
  start. A reader must treat `dropped: true` as missing data.
- `edge_cardinality_overflow` is the number of events of that window that were
  not recorded because it already held the maximum number of edges.
- A window that alone holds more than 20,000 edges (possible only with a larger
  per-window limit) is not retained and counts as one drop.
- The agent never closes a window on a timer. Quiet host, no event, no
  completion: to read the window that holds a given instant, wait until the
  in-progress window (`top`'s `window.start_ns`) started after that instant;
  any connection event, such as an HTTP request to the daemon, closes the old
  window once its end has passed.

### Generator ground truth

`pathpulse-bench` checks the agent's attribution against its own record of what
it dialed. Each successful dial of a loss run (`rate-sweep --loss-tolerance`)
and of `ground-truth` leaves a 24-byte record: local source address and port,
and raw `CLOCK_MONOTONIC` readings before `connect(2)` and after the dial
returned. The run subscribes to the agent's live stream (Unix socket, so pass
`--daemon-socket`) and joins every event, whatever its destination or tgid, to
the dial with the same source address and port whose window contains the
event's start time. The `ground_truth` section of the report records:

- misattribution: an event on a generator port under another comm, tgid or
  destination, or a generator-looking event with no containing dial;
- one-to-one violations: more than one started or outcome per dial, one event
  in two dials, or a dial's started and outcome disagreeing;
- misclassification: a matched outcome that is not `established`;
- completeness: dials that succeeded minus dials with a matched established
  outcome, against the counted losses (`outcome_dropped`, `stale_outcome_lost`,
  `insert_fail_e2big`, `go_queue_overflow`, `go_decode_errors`,
  `go_ring_read_errors`, and the census's change in unclaimed entries);
- `go_live_subscriber_drops` over the run, which must be 0, and whether the dial
  records or the buffered events were truncated.

Status is `pass`, `fail` or `inputs_missing`. A short or broken stream (drops,
truncation, a stream error) makes completeness unreadable, so it is reported
as inputs missing rather than as a failed check. The tgid is compared only when
`/proc/self/ns/pid` is the init namespace (`pid:[4026531836]`); a single-level
NSpid is not enough (WSL shows one level and still differs from the kernel).
Otherwise the result is `inputs_missing` with reason `pid_namespace`, and an
event-against-event cross-check (the share of generator-comm events whose tgid
differs from the most common one) is recorded as a diagnostic.

The live subscriber costs the agent CPU, so a run that has one is not a CPU
measurement. CPU blocks read no live stream. Their check is in
`groundtruth_cpu.go`: the edge stats of every completed window of the arm, summed
per (tgid, comm, destination), with no foreign-identity edge to the target,
`Failed == 0` and exact count completeness against the arm's attempts and
successes. Its input is the daemon's window history (see "Reading the window
history"), which needs no collector. Each overhead on arm, after its load has
drained and its census is taken (outside the measurement window), does this:

1. polls `/api/v1/top` every 250 ms until the in-progress window started after
   the drain end, for at most one window length plus 5 s (each poll's connection
   to the daemon is the event that closes the old window);
2. reads the windows once on the Unix socket with `since_ns` at the load start;
3. keeps the windows that overlap `[load start, drain end]` (monotonic ns taken
   just before the load starts and just after it drains), sums the generator's
   edges and runs the check with the arm's own successes and attempts.

The result is `ground_truth_cpu` on the arm: the status, the check, and the
window counts. The inputs are missing (status `inputs_missing`, the check not
run) when the daemon returns an error, the history reports a dropped window of
the span, the last window did not complete in time, a used window also overlaps
another arm's load interval (every arm's interval is recorded; settle keeps
them apart, this asserts it), or the load had not drained. An off arm has no
agent and records `not_applicable`. This is recorded only; nothing gates on it
yet. An arm longer than 24 windows (two minutes at 5 s) loses its first windows
to the cap and is inputs missing.

**Pre-fix negative control.** The pre-fix agent (`76350ba`) lost 680 and 548
outcomes at closed load with 0 counted losses, so the completeness check must
fail against it. Build it and run the diagnostic:

```sh
mkdir -p /tmp/pp-prefix
git worktree add ../../pp-prefix 76350ba
(cd ../../pp-prefix/pathpulse && CGO_ENABLED=0 go build -trimpath -o /tmp/pp-prefix/pathpulse ./cmd/pathpulse)
sudo /tmp/pp-prefix/pathpulse run --socket /tmp/pp-prefix/pp.sock --http 127.0.0.1:7791 &
sudo ./bin/pathpulse-bench ground-truth --agent-pid "$(pgrep -nx pathpulse)" \
    --http http://127.0.0.1:7791 --daemon-socket /tmp/pp-prefix/pp.sock --workers 32 --duration 30s
```

The binary must be named `pathpulse` (the identity check matches the comm). The
command exits non-zero unless the status is `pass`; against the pre-fix agent
the expected result is status `fail` with `completeness` in `failures`. The
pre-fix metrics lack `stale_outcome_lost` and `insert_fail_e2big` and it has no
census; this mode records those terms as missing and counts them 0, which is the
pre-fix state, and marks the result `diagnostic: true` so it is never a claim
input. Run the same command against the fixed agent for the post-fix reading.

### Counters that should stay 0, and ones that may move

Should stay 0 on a healthy host: `bpf_metadata_insert_fail` and its three
buckets (`e2big` only when the map is full), `bpf_stale_outcome_lost`,
`bpf_fexit_stale_same_socket`, `bpf_fexit_skip_evidence`,
`bpf_metadata_delete_fail`, `bpf_delete_contended`,
`bpf_entry_recycled_during_read`, `bpf_cookie_zero`, `bpf_insert_lookup_vanished`,
`go_internal_inconsistency`, `go_decode_errors`, `go_ring_read_errors`, and the
`connect_entry` and `connect_exit` recursion misses.

May be nonzero and are reported, not alarms: `bpf_stale_replaced`,
`bpf_stale_mismatch_*`, `bpf_established_inferred`, `bpf_listen_discard`,
`bpf_connect_v4mapped_skipped`, `bpf_connect_repair_skipped`,
`bpf_metadata_miss_retransmit`, the
`state_change`, `state_change_b` and `retransmit` recursion misses, and (v6.17
and later) `bpf_retransmit_failed_ignored`. A rise in `bpf_stale_replaced` with
`bpf_stale_outcome_lost` still 0 means skipped hooks left entries that had
already finished their outcome, so nothing was lost. The same reading applies to
`bpf_listen_discard`: with `bpf_stale_outcome_lost` still 0, the entries it
discarded had already claimed their outcome. `bpf_delete_contended` moving after
a `bpf_metadata_delete_fail` is the stuck claim, not a second problem.

### `pathpulse doctor` checks added by ADR 0008

- **`retransmit selection`** (no privileges needed): which retransmit program the
  running kernel's BTF selects, `v6` (3 parameters) or `v7` (4, with the trailing
  `err`). It fails if `btf_trace_tcp_retransmit_skb` has any other shape; the
  hint says PathPulse supports 3 or 4.
- After a fresh load (skipped when a daemon already answers on the socket, or when
  any PathPulse BPF program is already loaded, which covers a daemon started with
  another `--socket`; the program list needs root, and if it cannot be read the
  load is skipped rather than risked):
  - **`retransmit program`**: the loaded program equals the BTF's choice. A
    mismatch is a PathPulse bug.
  - **`socket cookie`**: makes one loopback connect and close and requires the
    whole path to work: a tracked entry with a nonzero cookie (`bpf_cookie_zero`
    unchanged, `fentry_entered` and `metadata_insert_ok` up), at least one
    `outcome_emitted` and `metadata_delete_ok`, and no `stale_mismatch_*` or
    `fexit_stale_same_socket`. A fresh map has no stale entries, so a mismatch
    means ownership matching is broken on this kernel and every outcome would be
    lost. A failure of the first part means `bpf_get_socket_cookie` is
    unusable from fentry on this kernel.
  - **`recursion misses`**: lists every program's misses, for example
    `connect_entry=0 connect_exit=0 state_change=0 state_change_b=0
    retransmit=0`. It is informational and passes whenever the read works.
  - Each of these loads the programs, which updates the `tcp_v4_connect`
    trampoline (see the daemon skip rule above).

### Performance targets: not yet empirically confirmed

`docs/PROJECT_SCOPE.md`'s acceptance targets are stated as **hypotheses**,
explicitly "targets until measured":

- 1,000 new connections/second
- less than 3% of one CPU
- less than 75 MiB RSS
- no unexplained event loss at that rate

These numbers describe the target, not a result. `cmd/pathpulse-bench` is the
tool that will produce the real measurement (section 6); until it has been
run on the benchmark VM, treat any CPU%/RSS/throughput claim about this
project as unverified.

## 6. Reproducing the benchmarks

### SQL benchmark (indicative numbers)

Full methodology, dataset generation script, and raw `EXPLAIN (ANALYZE,
BUFFERS)` output: `docs/benchmark-sql.md`. Summary: the 24-hour
unhealthy-edge query (`QueryEdgeSummaries`) measured 52.7ms cold / 35-39ms
warm against 1.25M `edge_summaries` rows, with no new index added. These are
single runs against Postgres in Docker Desktop on a Windows host, so treat
them as indicative, not as a result for a production Linux host. Reproduction is a 6-step disposable-Postgres-container
recipe documented at the end of that file; re-run it rather than guessing if
the schema or data volume changes materially.

### Load and overhead benchmark (harness built, not yet run on the benchmark VM)

`cmd/pathpulse-bench` has seven modes. The header comment in
`cmd/pathpulse-bench/main.go` and each mode's usage string list the flags.

| Mode | What it does |
|---|---|
| `rate-sweep` | Fixed-rate load against a running daemon: loss items, CPU and RSS per rate |
| `cardinality-sweep` | Destination-cardinality sweep: checks that RSS flattens above the edge cap |
| `reconcile` | Low-rate seeded mix of successes and refusals, matched against the daemon's synced `/top` |
| `ground-truth` | Closed-load join of the agent's live stream to the generator's own dial records (see "Generator ground truth") |
| `overhead` | Paired agent-on/agent-off blocks for the CPU and memory verdict; starts and stops its own daemon |
| `overhead-report` | Turns `overhead` reports into a verdict |
| `overhead-summary` | Combines per-instance verdicts into one headline per kernel setup |

`rate-sweep`, `cardinality-sweep`, `reconcile` and `ground-truth` run against an
already-running `pathpulse run`: start the daemon first, then point the bench
at its PID and HTTP address. Run them with `sudo` so the daemon's build info
and BPF map memory can be read. `overhead` always needs root.
`overhead-report` and `overhead-summary` only read files.

`rate-sweep` and `overhead` append start and end lines to a per-machine run
ledger (default `/var/lib/pathpulse-bench/ledger.jsonl`), and every mode
refuses to start if its output file or `<out>.partial` already exists.

Loss checks need synced counters: the bench reads `/metrics?sync=1` and
requires the `X-PathPulse-Synced: 1` header, otherwise `go_*` can trail
`bpf_*` by up to the poll interval and read as loss. For an A/B baseline on
the same binary, start the daemon with `--ring-poll-interval 0` (pacing off)
and compare against the default.

`cardinality-sweep` reads the daemon's window length from `/api/v1/top` and
fails if no window is open yet; make one TCP connection first.

When the bench has produced numbers on the benchmark VM, this section should
point to the resulting reports rather than repeat the numbers.
