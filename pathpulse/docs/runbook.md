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
| `bpf_metadata_miss` | Lookup into the kernel metadata map found no entry | An outcome/retransmit event arrived for a connection whose metadata was never inserted or was already removed. Expected sources: connects in flight while the hooks attach have no entry (a small bump at daemon start), and every retransmit on an inbound socket or a socket opened before the agent started counts, indefinitely. A steady climb on a host with inbound or long-lived traffic is therefore normal. A skipped fentry (see `bpf_recursion_misses_*`) also shows up here | Investigate only if it climbs faster than inbound/pre-agent retransmits explain |
| `bpf_metadata_insert_ok` | Metadata map insert succeeded | Informational -- expected to track `bpf_connect_started_emitted` roughly 1:1 | Informational |
| `bpf_metadata_insert_fail` | Metadata map insert was rejected | Either the map is full, or a stale entry already holds this socket pointer. With a stale entry that has not yet claimed an outcome, the outcome is emitted under the stale entry's identity and the real one is lost; if the stale entry already claimed an outcome, nothing is emitted. Retransmits on that socket inherit the stale identity too, and the emitted tuple mixes the stale destination with the new source. With a full map, the connection gets no outcome. The counter does not tell the two apart. A stale entry reused by an inbound (accepted) socket moves no counter at all, so 0 here does not prove attribution is clean | Expected 0 on a healthy host. Urgent if not. Restarting the daemon clears the map (each start loads a new, unpinned map), but it does not remove the cause, and live connections lose attribution at the restart |
| `bpf_outcome_emitted` | An established/failed outcome event was emitted | Informational (expected steady climb under traffic) | Informational |
| `bpf_outcome_dropped` | An outcome could not be emitted because the kernel ring buffer had no space (ring pressure only; a metadata miss is counted in `bpf_metadata_miss`) | Lost outcome attribution | Investigate |
| `bpf_recursion_misses_connect_entry`, `_connect_exit`, `_state_change`, `_retransmit` | Times the kernel skipped that program because the same program was already active on that CPU (an interrupt nesting inside it, or, under full preemption, another task preempted inside it; read from the kernel's per-program counter, which counts even with `bpf_stats_enabled=0`). Absent from `/metrics` if the read fails (`go_recursion_read_errors` counts the failures) | Non-zero means hook invocations were silently skipped. A skipped fentry loses that connect with no events (only `bpf_metadata_miss` moves). A skipped fexit or state-change hook moves no other counter and can leave a stale entry that later surfaces as `bpf_metadata_insert_fail` | Expected 0. Observed 0 under the WSL2 kernel's runtime default (`none`). Under full preemption with heavy contention, `connect_entry` reached 260 with no trampoline updates; `connect_exit` was non-zero only while trampoline updates ran (see section 5) |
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
  is skipped, the entry stays until the daemon restarts, and a later socket
  that reuses the same kernel pointer inherits its identity. Attach order
  removes the startup window (ADR 0003); these paths remain.
  - Observed in a one-off probe run on 2026-11-06 (WSL2 6.6.87.2, refused
    loopback connects only, no VM, no real NIC; the probes are not committed,
    so these numbers cannot be regenerated): with the default `none` preempt mode, 0 stale entries in 1,042
    `doctor` runs at about 5,650 connects/s and across 8,752 trampoline
    updates; 0 in 55 runs under `voluntary`. Under `full` preemption with 4
    dialers and 32 CPU hogs (about 30,000 connects/s), 69 stale entries over
    104 `doctor` runs, with fexit `recursion_misses` at 70. The control without
    `doctor` had 0 stale entries and 0 fexit recursion, but 260 fentry
    recursion misses.
  - A skipped fexit moves neither `bpf_metadata_miss` nor
    `bpf_recursion_misses_*` unless recursion caused it; otherwise it shows up
    only as `bpf_metadata_insert_fail` on reuse. A skipped fentry loses the
    connect entirely; only `bpf_metadata_miss` moves.
  - From source reading, not observed: a trampoline update by a third-party
    tool or a second daemon can make in-flight calls skip fexit. An inbound
    socket that reuses a stale pointer inherits the identity and moves no
    counter (untested). `pathpulse doctor` skips its load check for this reason
    when a daemon answers on the default socket (or the one given with
    `--socket`), once the daemon has bound it. If the socket cannot be
    checked for any reason other than "no such socket" or "connection
    refused", the check is also skipped, with the error shown. A daemon whose
    socket failed to bind, or one in its startup or shutdown window, is not
    detected.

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

### Performance targets: not yet empirically confirmed

`docs/PROJECT_SCOPE.md`'s acceptance targets are stated as **hypotheses**,
explicitly "targets until measured":

- 1,000 new connections/second
- less than 3% of one CPU
- less than 75 MiB RSS
- no unexplained event loss at that rate

These numbers describe the target, not a result. `cmd/pathpulse-bench` is the
tool that will produce the real measurement (section 6); until it has been
run on a provisioned Ubuntu VM, treat any CPU%/RSS/throughput claim
about this project as unverified.

## 6. Reproducing the benchmarks

### SQL benchmark (already has real numbers)

Full methodology, dataset generation script, and raw `EXPLAIN (ANALYZE,
BUFFERS)` output: `docs/benchmark-sql.md`. Summary: the 24-hour
unhealthy-edge query (`QueryEdgeSummaries`) measured **52.7ms cold / 35-39ms
warm** against 1.25M `edge_summaries` rows -- well under the 250ms target,
with no new index added. Reproduction is a 6-step disposable-Postgres-container
recipe documented at the end of that file; re-run it rather than guessing if
the schema or data volume changes materially.

### Load/performance benchmark (harness built, not yet run on a real host)

`cmd/pathpulse-bench` has two modes:

```sh
pathpulse-bench rate-sweep --agent-pid <PID> [--http url] [--target ip:port] \
    [--rates csv] [--repeats N] [--warmup d] [--steady d] [--cooldown d] [--out path]
pathpulse-bench cardinality-sweep [flags]
```

It dials TCP connections at controlled rates against an already-running
`pathpulse run` daemon and reads that daemon's `/proc` entries and HTTP
endpoints as an unprivileged observer -- it never needs root itself. Start
`pathpulse run` first, then point `pathpulse-bench` at its PID and HTTP
address. It has unit tests (`go test ./cmd/pathpulse-bench/`; the BPF
memlock test needs root and skips otherwise) but has not yet produced
numbers against a real benchmark VM. Its loss checks need synced counters:
it must read `/metrics?sync=1` and require the `X-PathPulse-Synced: 1`
header, otherwise `go_*` can trail `bpf_*` by up to the poll interval and read
as loss. For an A/B baseline on the same binary, start the daemon with
`--ring-poll-interval 0` (pacing off) and compare against the default. When it
has produced numbers, this section should be
updated with a pointer to the resulting report rather than duplicating
numbers here.

Known defects to fix before the first real run (found by the unit tests,
2026-11-05):

- It can panic at the end of a measurement run: the generator's
  `WaitGroup.Add` can race its `Wait` after cancellation
  (`generator.go`, called from `ratesweep.go` and `cardinality.go`). The
  report is written only at the end, so a panic loses the whole sweep.
  Three sweep tests skip under `-race` until this is fixed.
- Zero samples (`--steady 0`, `--repeats 0`) report 0% CPU and 0 RSS
  instead of an error.
- The `bpftool` memory path counts every map on the host with a matching
  name, including other tools' maps.
- `--target localhost:N` never matches the daemon's numeric address, so
  loss reads close to 100%. Use a numeric address.
- `cardinality-sweep` fails against a daemon that has not yet seen any
  connection; make one TCP connection first.
