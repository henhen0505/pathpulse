# ADR 0005: Daemon architecture and bounded pipeline

- Status: accepted, amended by ADR 0007
- Date: 2026-09-15

## Decision

`pathpulse run` becomes the one process that loads/attaches the eBPF
programs and stays resident. `pathpulse live` and `pathpulse top` become
thin clients that query the daemon over a local Unix socket; neither needs
root or `CAP_BPF` anymore. A separate loopback HTTP server exposes
health/readiness/metrics/top for monitoring tooling. Both transports are
read-only: neither can reconfigure or unload the privileged agent.

## Goroutine and channel topology

```text
signal handler (main goroutine)
  |
  +-- readerG: source.ReadBatch() (paced, ADR 0007) -> eventChan (bounded, cap 4096)
  |
  +-- pipelineG: eventChan -> enrich -> aggregator.Observe + live-subscriber fanout
  |      |
  |      +-- handles topReqChan: snapshot aggregator, reply on 1-buffered response chan
  |      +-- handles subscribeChan/unsubscribeChan: owns the subscriber set exclusively
  |
  +-- unixListenerG: accept connections on /run/pathpulse/pathpulse.sock
  |      +-- per-connection goroutine (live: send on subscribeChan + stream + unsubscribe on close;
  |                                     top: send topReq, read 1-buffered reply, close)
  |
  +-- httpServerG: net/http on 127.0.0.1:7780 (configurable)
         /healthz, /readyz          — atomic counters/flags, no channel needed
         /metrics                   — atomic Go-side counters + Source.ReadStats(); no channel needed
         /api/v1/top                — sends topReq on topReqChan, same path as the Unix socket's top
```

`pipelineG` is the single owner of the `Aggregator` (actor pattern). Every
other goroutine queries it through `topReqChan chan topRequest`, where
`topRequest` carries its own response channel. This keeps the aggregator
single-threaded with no mutex, consistent with `internal/aggregate`'s
existing design (a plain, non-concurrent-safe type). No goroutine other
than `pipelineG` may call any `Aggregator` method directly, including the
HTTP server's `/api/v1/top` handler (see "Two transports, not one" below).
Live-subscriber registration is likewise owned exclusively by `pipelineG`
(see "Bounded-channel boundaries and overflow policy" below) — both route
through `pipelineG` via a channel, the same as the Unix socket's `top`
path.

### Goroutine lifecycle governance (binding constraint)

`readerG` and `pipelineG` must not select on `ctx.Done()`. Their exit is
driven entirely by the drain chain, not by context cancellation directly:

- `readerG` exits only when `source.Read()` returns `ErrDrained` (i.e.
  after `source.Stop()` has run and the ring buffer is fully drained). It
  then closes `eventChan`.
- `pipelineG` exits only when `eventChan` is closed — using
  `for e := range eventChan` or `case e, ok := <-eventChan; if !ok { ... }`,
  never a `case <-ctx.Done(): return` branch.

`readerG` may also select on `stopping`, a channel closed after
`source.Stop()` returns, to end a pacing wait early (ADR 0007). It still
exits only on `ErrDrained` and never on `ctx.Done()`.

If either goroutine selected on `ctx.Done()`, Go's `select` would pick
between it and the channel non-deterministically once the context is
canceled, and could exit before the drain finishes — which would make the
shutdown path itself the source of the drops it exists to avoid. Context
cancellation still drives shutdown, just indirectly: canceling it triggers
HTTP shutdown, Unix listener close, and `source.Stop()`, which is what
makes `source.Read()` eventually return `ErrDrained` and start the chain.

## Bounded-channel boundaries and overflow policy

| Boundary | Type | Cap | Overflow policy | Counter |
|---|---|---|---|---|
| eventChan (reader -> pipeline) | `chan bpf.Event` | 4096 | drop-newest, non-blocking send | `go_queue_overflow` |
| per-live-subscriber chan | `chan bpf.Event` | 1024 | drop-newest per subscriber | `live_subscriber_drops` |
| topReqChan (transport -> pipeline) | `chan topRequest` | 16 | block | n/a |
| topRequest.resp (pipeline -> requester) | `chan topResult` | **1 (buffered)** | pipelineG's send never blocks | n/a |
| subscribeChan / unsubscribeChan (transport -> pipeline) | `chan subscriberOp` | 16 | block | n/a |

Drop-newest on `eventChan` rather than blocking the reader: blocking would
back up the kernel ring buffer, where drops lose all attribution. A
user-space drop is inferior to no drop, but it is counted and explainable
(`go_queue_overflow` sits next to the BPF-side `ring_reserve_failed` and
`metadata_miss` counters so an operator can see exactly where events were
lost). `topReqChan` blocks because queries are rare and bounded by client
count; blocking briefly is preferable to failing a diagnostic query.

**`topRequest.resp` must be buffered with capacity 1.** If it were
unbuffered, a requester that times out and stops reading (e.g. an HTTP
handler past its deadline) would leave `pipelineG` blocked forever on
`req.resp <- result` — stalling the one goroutine that drains `eventChan`
and cascading into a full pipeline stall. With a 1-buffered channel,
`pipelineG`'s send always completes immediately; an abandoned response is
simply garbage-collected with the channel.

**Live-subscriber fanout must use a non-blocking send.** `pipelineG`'s
fanout loop sends to each subscriber via
`select { case sub.ch <- event: default: subscriberDrops++ }`, never a
bare `sub.ch <- event`. A bare send blocks when a subscriber's buffer is
full, which would stall `pipelineG` on one slow reader — exactly the
failure mode the per-subscriber cap and drop-newest policy exist to
prevent, and it only holds if the send pattern is actually non-blocking.

**Subscriber registration is owned by `pipelineG`, not a shared slice with
a mutex.** Unix-socket connection goroutines request registration via
`subscribeChan` (carrying the new channel to add) and deregistration via
`unsubscribeChan` (or a single `subscriberOp` channel encoding both), and
`pipelineG` is the only goroutine that ever reads or writes its subscriber
set. This keeps the actor pattern intact end to end — no lock-protected
shared state anywhere in the pipeline.

## Shutdown sequence

1. Signal received (SIGTERM/SIGINT).
2. Cancel context.
3. HTTP server `Shutdown(timeout)` — stop accepting, drain in-flight requests.
4. Unix socket listener closes — stop accepting new connections.
5. `source.Stop()` — detach BPF hooks, flush ring buffer, wake the reader (existing
   `Source` semantics, unchanged).
6. `readerG` drains remaining ring records into `eventChan` back to back; no pacing once Stop has run.
7. `readerG` closes `eventChan` once it observes `ErrDrained`.
8. `pipelineG` drains `eventChan`, processes remaining events, then calls
   `aggregator.Flush()`.
9. `pipelineG` closes every live-subscriber channel (subscribers see EOF).
10. `source.Close()`.
11. Exit.

This preserves `Source`'s existing detach-before-drain contract
(ADR/DEVELOPMENT.md) and adds the user-space pipeline's own drain-then-close
ordering on top of it, so no committed kernel record is dropped by the
daemon's own shutdown path (channel-boundary drops under load are a
separate, already-counted concern).

## Unix socket protocol

One `AF_UNIX SOCK_STREAM` socket at `/run/pathpulse/pathpulse.sock`
(overridable with `--socket`).

Request: one newline-terminated JSON line:

```json
{"type":"live","max_events":0}
{"type":"top","window_ns":30000000000,"limit":10}
```

Response for `live`: newline-delimited JSON events, in the same shape
`pathpulse live` already prints to stdout, streamed until `max_events` is
reached, the client disconnects, or the daemon shuts down (EOF-terminated).

Response for `top`: one JSON object, `{"window": {...}, "ranked": [...]}`,
then the server closes the connection.

No framing beyond newlines, no sub-protocol negotiation. This is
deliberately the minimum needed for two request shapes; it is not meant to
generalize into a wire protocol for the future hosted collector, which uses
its own batch format (ARCHITECTURE.md's collector section).

**Startup: stale socket file.** If `pathpulse run` exits uncleanly (e.g.
`SIGKILL`), `/run/pathpulse/pathpulse.sock` remains on disk and a plain
`bind` on restart fails with "address already in use." On startup, before
binding, the daemon dials the existing path first: a successful connection
means another instance is live, so the new one exits with an error;
`ECONNREFUSED` or `ENOENT` means the file is stale, so the daemon unlinks
it and proceeds to bind normally.

**Known non-goal: no stronger single-instance enforcement.** The dial-first
check above only catches the ordinary crash-and-restart case; it is not a
lock. Two `pathpulse run` processes started at nearly the same time could
both pass the check before either binds, and even if the socket bind
itself then serializes correctly (only one wins), nothing here stops two
processes from both attaching the same BPF programs, which the kernel
permits and which would duplicate every event across two ring buffers.
Real mutual exclusion (a PID file, `flock`, or systemd's own
single-instance guarantees when installed as a unit) is left to a later
week; Week 3 does not claim protection against concurrently launched
daemons run by hand.

## live/top as thin clients

`pathpulse live` and `pathpulse top --window 30s --limit N` connect to the
daemon's Unix socket, send one request line, and stream/print the response.
Neither loads BPF or needs root/`CAP_BPF` anymore — only `pathpulse run`
does. If the socket is missing or refuses the connection, the client fails
with: `pathpulse run is not running (could not connect to
/run/pathpulse/pathpulse.sock)`.

The M0-era `run` alias for `live` is retired: `run` now names the daemon.
A new trivial `pathpulse version` subcommand prints the build and
event-schema versions.

## Scope boundary: TTL/LRU applies to user space, not the kernel map

The kernel-side metadata hash map has no expiry. ADR 0003/0004 cover its
cleanup hooks and attach order; Week 3 does not revisit it. Stale entries can
still be left by a skipped hook (ADR 0003, "Paths that can still leave a stale
entry").
"Stale-state cleanup" and "TTL/LRU policies" in the roadmap refer to two
user-space caches only:

1. **Aggregator cardinality bound.** A configurable max unique `EdgeKey`
   count per window (default 10,000). Once hit, new keys are rejected and
   counted (`edge_cardinality_overflow`); existing edges keep accumulating.
   Window rotation is already natural eviction — each window starts with an
   empty `Edges` map. Within-window LRU eviction (evicting an existing edge
   to admit a new one) is deferred until profiling shows the hard cap is
   insufficient.
2. **Enrichment cache.** cgroup ID -> resolved name, with a per-entry TTL
   (default 60s) and a max-entry bound (default 10,000), so cgroup ID reuse
   after a unit restart re-resolves instead of serving a stale name.

## Enrichment: cgroup ID to systemd unit name

`bpf_get_current_cgroup_id()` returns the cgroup v2 directory's inode
number. Resolution:

1. **Primary.** Read `/proc/<tgid>/cgroup` (a line like
   `0::/system.slice/foo.service`), prepend `/sys/fs/cgroup`, stat it to
   confirm the inode matches `cgroup_id`, and take the last path
   component as the systemd unit name.
2. **Fallback.** At daemon startup and every 30s, walk `/sys/fs/cgroup`
   recursively, stat every directory, and build an `inode -> path` map.
   This covers the case ARCHITECTURE.md already flags: the originating
   process has exited before enrichment runs, so `/proc/<tgid>/cgroup` is
   gone.
3. **Graceful degradation.** If both fail, the numeric cgroup ID remains
   authoritative, per ARCHITECTURE.md's stated precedence. Failures are
   counted (`enrichment_miss`), never silently substituted.

`internal/enrich/cgroup.go` holds the `Enricher` interface, result types,
and cache (no build tag — the cache and interface are pure Go);
`cgroup_linux.go` holds the `/proc` and `/sys/fs/cgroup` resolution logic
(`//go:build linux`).

## Two transports, not one

Unix socket (`live`/`top` IPC) and loopback HTTP (`/healthz`, `/readyz`,
`/metrics`, `/api/v1/top`) serve different consumers and don't collapse
into one transport without cost: streaming NDJSON over HTTP needs chunked
encoding, SSE, or websockets, all more complex than a stream socket for a
CLI-to-daemon call; conversely, monitoring tooling and health checks expect
plain HTTP on a TCP port, not a Unix socket path. HTTP binds loopback
(127.0.0.1) only, never `0.0.0.0`, per ARCHITECTURE.md's non-negotiable
local-only default.

The `/api/v1/top` handler is not a second path into the `Aggregator`: it
builds a `topRequest`, sends it on `topReqChan`, and returns whatever comes
back on the request's 1-buffered response channel — identical to the Unix
socket's `top` handling, just fronted by HTTP instead of a socket read
loop. It never calls an `Aggregator` method itself. `/healthz`, `/readyz`,
and `/metrics` do not need this indirection (`/metrics` needs none unless `?sync=1`, ADR 0007): they read atomic
counters/flags maintained by `readerG`/`pipelineG` as they run (e.g. an
`atomic.Uint64` per counter, or a small `atomic.Pointer` to an immutable
health snapshot swapped in periodically) plus `Source.ReadStats()`, none of
which touch the `Aggregator`.

## /metrics: JSON now, Prometheus text later

No Prometheus scraper or other consumer exists yet, so `/metrics` returns a
JSON object of the agent's self-health counters — the BPF per-CPU stats
(`bpf_ring_reserve_failed`, `bpf_metadata_miss`, `bpf_metadata_insert_ok`,
`bpf_metadata_insert_fail`, `bpf_outcome_emitted`, `bpf_outcome_dropped`,
`bpf_connect_started_emitted`, `bpf_retransmit_emitted`) alongside the Go
pipeline's own (`go_queue_overflow`, `go_live_subscriber_drops`,
`go_enrichment_misses`, `go_edge_cardinality_overflow`,
`go_aggregator_windows_completed`, `go_events_processed`,
`uptime_seconds`, `live_subscribers`). Prometheus text exposition
(`prometheus/client_golang`) is deferred to Week 5, when a real scraper or
benchmark consumer justifies the dependency; this still satisfies
ARCHITECTURE.md's requirement that agent health be visible by default.

## BPF stats exposure

`Source` gains `ReadStats() (map[string]uint64, error)`, reading the
per-CPU stats array (already defined in `connect.bpf.c` / ADR 0004),
summing across CPUs, and returning named counters. This is additive to
`internal/bpf/source_linux.go`; no change to the existing `Open`/`Read`/
`Stop`/`Close` contract.

## address_family in the aggregation key

ARCHITECTURE.md's aggregation key includes `address_family`. The current
`EdgeKey` (Week 2) omits it since only IPv4 exists today (IPv6 is V2
scope). Adding the field now is a one-line structural change in
`internal/aggregate` that avoids a breaking key-shape change when IPv6
lands, so it ships as part of Week 3's aggregator update rather than being
deferred.

## systemd unit capabilities

Based on the BPF program types in use (`BPF_PROG_TYPE_TRACING` for
fentry/fexit/tp_btf):

```ini
[Service]
AmbientCapabilities=CAP_BPF CAP_PERFMON
CapabilityBoundingSet=CAP_BPF CAP_PERFMON
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/run/pathpulse
```

`CAP_BPF` loads programs and manages maps; `CAP_PERFMON` attaches tracing
programs. `CAP_NET_ADMIN` is not required at runtime — that capability is
for network-type BPF programs (XDP, TC classifiers), which PathPulse does
not use; the integration tests need `CAP_NET_ADMIN` only for their own
netns/`tc` fault-lab setup, not for the daemon itself. This capability set
must be empirically verified on the target VM before being treated as
final; `pathpulse doctor` should report which capabilities are actually
present so a mismatch is diagnosable rather than a silent permission
failure.

## Consequences

- `live`/`top` losing their standalone BPF-loading mode is a deliberate
  behavior change from Week 2; DEVELOPMENT.md's examples need updating to
  start `pathpulse run` first.
- The aggregator's single-owner-goroutine design means no lock contention,
  but every query (`top`, `/api/v1/top`) pays a channel round-trip; this is
  acceptable at the query rates this project targets (interactive CLI use,
  occasional health-check scrapes), not a high-QPS API.
- Drop-newest at `eventChan` is a user-space loss surface distinct from the
  kernel ring buffer's own; both must be visible in `/metrics` for the
  loss-accounting promise in PROJECT_SCOPE.md to hold.
