# ADR 0006: Collector, storage, and agent-side delivery

- Status: accepted; see "Implementation notes" for where the code differs
- Date: 2026-09-19

## Context

Weeks 1-3 built a trusted local agent: eBPF hooks, bounded aggregation,
daemon with actor-pattern pipeline, and local transports. Week 4 adds the
hosted half: the agent sends five-second summary batches to a remote
collector over HTTPS, which stores them idempotently in PostgreSQL, and a
small read-only dashboard queries the history.

The agent and the collector are in different trust domains. The agent runs
as a privileged local daemon; the collector is a public-facing Go HTTP
server. The collector never sends control messages to the agent.

## Decision

### Batch schema (v1)

A batch is one completed aggregation window. JSON wire format:

```json
{
  "schema_version": 1,
  "agent_id": "uuid",
  "run_id": "uuid",
  "sequence": 42,
  "window_start_utc_ns": 1726700000000000000,
  "window_end_utc_ns":   1726700005000000000,
  "edges": [
    {
      "cgroup_id": 12345,
      "tgid": 1001,
      "command": "curl",
      "destination_addr": "10.0.0.5",
      "destination_port": 443,
      "address_family": 2,
      "attempts": 10,
      "established": 9,
      "failed": 1,
      "retransmits": 3,
      "duration_min_ns": 500000,
      "duration_max_ns": 12000000,
      "duration_sum_ns": 45000000,
      "duration_count": 9
    }
  ],
  "agent_counters": {
    "go_queue_overflow": 0,
    "go_events_processed": 150,
    "bpf_ring_reserve_failed": 0
  }
}
```

`agent_counters` is illustrative: it carries the agent's cumulative counters
(all `go_*` and `bpf_*` names from `/metrics`, including `go_batches_dropped`,
`go_batches_sent`, `go_batches_failed`, `go_sender_retries`, and
`go_batches_drain_abandoned`), not only the three shown.

`schema_version` is a monotonic integer. The collector rejects versions it
does not understand with HTTP 422 and a clear body; the agent logs the
rejection and does not retry that batch (retry would loop forever). This is
a hard stop: a schema mismatch means the agent must be upgraded, not
retried.

### Agent-side delivery: senderG

A new goroutine `senderG` runs alongside `readerG` and `pipelineG`. Its
input is a bounded channel `batchChan` (capacity 12 -- one minute of
five-second windows). Its job: serialize and POST each batch to the
collector, retrying on transient failure.

**How batches enter `batchChan`.** The Aggregator's `onComplete` callback
fires inside `pipelineG` whenever a window rotates. This callback must
never block (ADR 0005's binding constraint on `pipelineG`). It performs a
non-blocking send on `batchChan`:

```
select {
case batchChan <- completedWindow:
default:
    batchDrops.Add(1) // visible counter
}
```

Drop-newest: if the channel is full (collector has been unreachable for
>60 seconds), the newest completed window is dropped and counted. This
matches ADR 0005's existing overflow policy (drop-newest on `eventChan`),
keeps `pipelineG` non-blocking, and bounds memory growth to
`12 * sizeof(Window)` regardless of outage duration.

**Retry and backoff.** `senderG` dequeues one batch at a time and attempts
delivery. On transient failure (network error, HTTP 5xx, HTTP 429):

- Retry with jittered exponential backoff: 1s, 2s, 4s, 8s, capped at 15s.
- While retrying one batch, `senderG` is blocked on its own backoff timer;
  it is not reading from `batchChan`. Completed windows accumulate in the
  channel buffer (up to cap 12). If the buffer fills, `pipelineG`'s
  non-blocking send drops them.
- On HTTP 4xx (except 429): do not retry (permanent client error). Log and
  discard.
- On HTTP 422 (schema mismatch): log at error level, discard, continue.

**Sequence numbering.** `pipelineG` assigns a monotonically increasing
`sequence` number to each batch inside `onComplete`, when it converts the
window (`batch.WindowToBatch`), BEFORE the non-blocking send to `batchChan`,
starting from 1 on each daemon invocation. `senderG` sends batches as
received and never assigns or rewrites `sequence`. Assigning at production
time is what makes drops observable: a batch dropped by `pipelineG` on
channel overflow has already consumed a sequence number, so the collector
sees a gap. (Assigning at dequeue would number the surviving batches
contiguously and hide every drop.) The counter is a plain field owned by
`pipelineG`, since `onComplete` runs only inside `pipelineG`. The collector
does not require contiguous sequences; gaps are informational.

**Counters.** The Engine exposes via atomics (readable by `HealthSnapshot`):
`go_batches_dropped` (incremented by `pipelineG` on channel overflow),
`go_batches_sent`, `go_batches_failed` (permanent 4xx),
`go_sender_retries` (latter three incremented by `senderG`),
`go_batches_drain_abandoned` (incremented by `senderG` during shutdown
when the drain deadline fires before `batchChan` is empty).

### senderG lifecycle and shutdown (ADR 0005 integration)

`senderG` does not select on `ctx.Done()` for the same reason `readerG`
and `pipelineG` do not: it must drain `batchChan` before exiting.

Shutdown sequence (extending ADR 0005's steps):

1-7. Unchanged (signal, cancel, HTTP/Unix shutdown, source stop, readerG
     drain and close eventChan).
8.   `pipelineG` drains `eventChan`, processes events, calls
     `aggregator.Flush()` (which fires `onComplete` for the final window),
     closes subscriber channels, then closes `batchChan`.
9.   `senderG` drains `batchChan` under a 5-second deadline (default, to be
     calibrated below the systemd unit's `TimeoutStopSec`). A receiver
     cannot observe `close(batchChan)` while it is mid-retry or in a backoff
     sleep (it is not receiving), so the caller of `Engine.Run` (`run_linux.go`)
     MUST call `Sender.BeginDrain()` immediately after `Engine.Run` returns
     (which guarantees `batchChan` is closed). `BeginDrain` starts the single
     drain deadline and wakes a sleeping backoff once. Without it, a down
     collector means infinite retry and `Run` never returns. `senderG` still
     never selects on the daemon's `ctx.Done()`. Every HTTP request within
     the drain uses that
     context, so an in-flight request to an unreachable collector is
     cancelled when the deadline fires (otherwise a single SYN can
     block ~20-30s and consume the entire budget). Batches remaining in
     `batchChan` after the deadline are counted in
     `go_batches_drain_abandoned` and discarded. `senderG` then returns.
10.  `source.Close()`.
11.  Exit.

`pipelineG` closing `batchChan` is what tells `senderG` to drain and exit,
the same pattern as `eventChan` closing tells `pipelineG` to drain and
exit. The final `Flush()` window gets into `batchChan` because `Flush()`
calls `onComplete`, which does the non-blocking send.

### Collector API

A separate binary: `cmd/pathpulse-collector/main.go`.

Single endpoint: `POST /api/v1/ingest`

- Content-Type: `application/json`
- Authorization: `Bearer <token>` (per-agent, see credentials below)
- Request body: the batch JSON above (max 4 MB; the ingest handler wraps
  the body with `http.MaxBytesReader`; oversize requests get 413)
- Success: `204 No Content`
- Duplicate (same `agent_id, run_id, sequence`): `204 No Content`
  (idempotent -- the agent does not need to distinguish "accepted" from
  "already accepted")
- Auth failure: `401 Unauthorized`
- Agent ID mismatch (body `agent_id` does not match token's agent):
  `403 Forbidden`
- Oversize body: `413 Request Entity Too Large`
- Schema mismatch: `422 Unprocessable Entity`
- Server error: `503 Service Unavailable` (triggers agent retry)

**Agent identity binding.** The `agents.id` is the identity; the bearer
token proves it. The ingest handler looks up `agents.id` by `token_hash`
(using `crypto/subtle.ConstantTimeCompare` for the hash comparison), then
uses that `id` for all INSERTs. The `agent_id` field in the batch JSON is
informational / validated-against, not authoritative. If the `agent_id` in
the body does not match the token's resolved `id`, the handler returns 403.

### Idempotency protocol

The collector's ingest handler runs a single database transaction. The
`agent_id` used in the INSERT is the server-derived ID (looked up by
`token_hash`), not the value from the request body:

```sql
INSERT INTO batches (agent_id, run_id, sequence, window_start, window_end,
                     agent_counters, received_at, schema_version)
VALUES ($1, $2, $3, $4, $5, $6, NOW(), $7)
ON CONFLICT (agent_id, run_id, sequence) DO NOTHING
RETURNING id;
```

If `RETURNING id` yields a row (new insert), the handler inserts the
edge summaries referencing that batch ID and commits. If it yields no row
(duplicate), the handler returns 204 without inserting summaries -- the
original insert already has them.

**Agent restart / new `run_id`.** `run_id` is a fresh v4 UUID generated
at daemon startup (not read from `/proc`). It is unique per daemon
invocation, not per kernel boot. `/proc/sys/kernel/random/boot_id` must
NOT be used because it does not change on daemon restart -- a reused
`run_id` with a reset sequence would collide with the previous run's
`(agent_id, run_id, sequence)` tuples and `ON CONFLICT DO NOTHING` would
silently discard every re-sent sequence number. Sequence resets to 1 on
each invocation. The `(agent_id, run_id, sequence)` triple is unique even
across restarts. The collector does not need to be notified of restarts;
the schema handles it.

**Sequence gaps.** A gap (e.g. sequence 5 followed by sequence 8) means
the agent dropped batches 6 and 7 (channel overflow during a collector
outage, or agent-side errors). The collector accepts any valid sequence; it
does not enforce contiguity. The `go_batches_dropped` counter in the batch's
`agent_counters` provides the explanation.

### TLS and bearer credentials

- The collector listens on HTTPS (TLS terminated at the Go binary or by a
  reverse proxy; both are valid deployment options, the ADR does not
  mandate one).
- Each agent has a pre-shared bearer token. The collector stores a
  SHA-256 hash of each token in the `agents` table.
- Token provisioning is manual for V1: generate a token, insert its hash
  into the database, configure the agent with `PATHPULSE_COLLECTOR_TOKEN`
  env var (preferred) or `--collector-token` flag.
- **Token exposure warning:** `--collector-token` exposes the value via
  `/proc/PID/cmdline` (world-readable on Linux). The env var is visible
  only in `/proc/PID/environ` (same UID). Prefer the env var; reading from
  a file or secret store (e.g. `--collector-token-file`) is a V2
  improvement. A `--collector-token-file` flag is low cost but out of scope
  for V1's manual provisioning model.
- The agent configures `--collector-url` (e.g.
  `https://collector.example.com/api/v1/ingest`) and the token via env var
  or flag.

No mTLS, no enrollment protocol, no token rotation for V1 (explicitly
listed as V2 candidates in PROJECT_SCOPE.md).

### PostgreSQL schema

```sql
-- 001_initial.up.sql

CREATE TABLE agents (
    id          UUID PRIMARY KEY,
    token_hash  BYTEA NOT NULL UNIQUE,
    label       TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE batches (
    id              BIGSERIAL PRIMARY KEY,
    agent_id        UUID NOT NULL REFERENCES agents(id),
    run_id          UUID NOT NULL,
    sequence        BIGINT NOT NULL,
    window_start    TIMESTAMPTZ NOT NULL,
    window_end      TIMESTAMPTZ NOT NULL,
    agent_counters  JSONB NOT NULL DEFAULT '{}',
    received_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    schema_version  SMALLINT NOT NULL DEFAULT 1,
    UNIQUE (agent_id, run_id, sequence)
);

CREATE INDEX idx_batches_agent_window ON batches (agent_id, window_start);
CREATE INDEX idx_batches_received ON batches (received_at);

CREATE TABLE edge_summaries (
    id               BIGSERIAL PRIMARY KEY,
    batch_id         BIGINT NOT NULL REFERENCES batches(id) ON DELETE CASCADE,
    cgroup_id        BIGINT NOT NULL,
    tgid             INTEGER NOT NULL,
    command          TEXT NOT NULL,
    destination_addr INET NOT NULL,
    destination_port INTEGER NOT NULL,
    address_family   SMALLINT NOT NULL,
    attempts         BIGINT NOT NULL DEFAULT 0,
    established      BIGINT NOT NULL DEFAULT 0,
    failed           BIGINT NOT NULL DEFAULT 0,
    retransmits      BIGINT NOT NULL DEFAULT 0,
    duration_min_ns  BIGINT NOT NULL DEFAULT 0,
    duration_max_ns  BIGINT NOT NULL DEFAULT 0,
    duration_sum_ns  BIGINT NOT NULL DEFAULT 0,
    duration_count   BIGINT NOT NULL DEFAULT 0
);

CREATE INDEX idx_edge_summaries_batch ON edge_summaries (batch_id);
CREATE INDEX idx_edge_summaries_dest_window
    ON edge_summaries (destination_addr, destination_port)
    INCLUDE (attempts, established, failed, retransmits);
```

Design notes:

- The agent converts `window_start_utc_ns` and `window_end_utc_ns` from
  kernel `CLOCK_MONOTONIC` to wall-clock nanoseconds at batch creation
  time (inside the `onComplete` callback), using the current
  monotonic-to-wall-clock offset. The offset is computed by sampling
  `CLOCK_MONOTONIC` and the system wall clock together once per batch;
  the wall-clock value minus the monotonic value gives the offset applied
  to the window boundaries. NTP steps that occur between sampling and
  the window's actual start shift that batch's timestamps by the step
  amount -- this is an inherent limitation, documented and accepted for
  5-second windows. The collector stores the result as `TIMESTAMPTZ`
  without further conversion. Nanosecond-to-`TIMESTAMPTZ` truncates to
  microsecond precision; acceptable for 5-second windows.
- `window_start` / `window_end` columns are `TIMESTAMPTZ` (wall-clock,
  converted by the agent before transmission).
- `destination_addr` uses PostgreSQL's `INET` type for indexed IP queries.
- The covering index on `(destination_addr, destination_port)` serves
  drill-into-one-destination queries, **not** the primary "24-hour
  unhealthy-edge across all destinations for an agent" acceptance query.
  That query path is `idx_batches_agent_window` -> `edge_summaries` by
  `batch_id` -> aggregate. A covering index on `(batch_id)` with
  `INCLUDE` columns to serve the primary query via index-only scan is
  deferred to Week 5, after `EXPLAIN (ANALYZE, BUFFERS)` validates the
  plan -- adding it prematurely carries write amplification cost that may
  not be justified at V1 volumes.
- `agent_counters` is `JSONB` rather than individual columns: the counter
  set may grow, and these are diagnostic metadata, not query predicates.
  Values are cumulative since daemon start (per `run_id`), not deltas.
- `ON DELETE CASCADE` on `edge_summaries.batch_id`: retention policy
  deletes old batches, summaries follow.

**Retention.** A scheduled task (cron or collector goroutine) deletes
batches older than a configurable retention period (default 7 days,
to be calibrated). Deletes run in bounded chunks to avoid holding many
row locks, generating excessive WAL, or blocking autovacuum:

```sql
-- Requires: CREATE INDEX idx_batches_received ON batches (received_at);
DELETE FROM batches
WHERE id IN (
    SELECT id FROM batches
    WHERE received_at < NOW() - INTERVAL '7 days'
    LIMIT 1000
);
```

Each iteration deletes at most 1000 batches; the task loops with a short
pause (e.g. 100 ms) between iterations until no rows remain. Cascade
handles the summaries. No partitioning for V1 -- measure first (Week 5).

**Migration tooling.** Use `golang-migrate/migrate` with plain SQL files
in `migrations/`. The collector runs migrations on startup (with a
`--migrate` flag or automatic with advisory lock). No ORM.

### Dashboard

A minimal server-rendered HTML page served by the collector binary itself
(or a thin companion; preference is same binary for simplicity).

Scope for V1:
- List agents and their last-seen time.
- For a selected agent: show the last N hours of edge summaries, ranked by
  failure + retransmit score (same ranking as `pathpulse top`).
- Basic time filtering (last 1h, 6h, 24h).
- Read-only. No authentication beyond the page being public.

**V1 data-exposure policy:** The public dashboard queries only a
designated demo `agent_id` (the fault lab's synthetic workloads); real-agent
data is excluded from the public page. The public dashboard must use a
separate read-only PostgreSQL role with no ingest credentials. Alternative
considered: redact command names and destination IPs/ports in the query
layer instead of filtering by agent_id. Demo-agent-only was chosen because it
is simpler and leaves no redaction rule to get wrong.

Technology: Go `html/template`, no JavaScript framework. CSS minimal or a
small classless stylesheet. The dashboard is not a product; it shows that
the pipeline works end to end.

### Package and binary structure

```
cmd/pathpulse-collector/         collector + dashboard binary
    main.go
internal/collector/              HTTP handler, auth, ingest logic
    handler.go
    auth.go
internal/store/                  storage interface
    store.go
internal/store/postgres/         PostgreSQL implementation
    postgres.go
    queries.go
internal/batch/                  batch schema types (shared agent/collector)
    batch.go
internal/sender/                 agent-side senderG
    sender.go
migrations/
    001_initial.up.sql
    001_initial.down.sql
```

The dashboard is implemented as a single inline `html/template` constant in
`internal/collector/dashboard.go`, not a separate `web/templates/` directory.
This matches the codebase's existing minimalism -- `handler.go` and
`auth.go` are likewise self-contained with no external assets.

`internal/batch` is a shared package imported by both agent and collector.
It defines the `Batch`, `BatchEdge`, and `AgentCounters` types and the
`WindowToBatch` conversion. It has no dependency on `internal/bpf` or any
linux-tagged package; it does import `internal/aggregate` (build-tag-free)
for `WindowToBatch`'s input type, and therefore compiles on any OS.

`internal/sender` depends on `internal/batch` and `net/http`. It does not
import `internal/agent` or `internal/aggregate`; it receives
`aggregate.Window` values converted to `batch.Batch` by the glue in
`cmd/pathpulse/run_linux.go` (or by a thin adapter the Engine wires).

## Binding constraints

These are the verifiable properties the implementation must hold:

1. **pipelineG never blocks on batch delivery.** The `onComplete` callback
   uses a non-blocking send on a bounded `batchChan`. Blocking here would
   stall event processing (same class of bug ADR 0005 prevents for
   `eventChan`).

2. **Memory is bounded during collector outages.** `batchChan` capacity is
   fixed (12, default, to be calibrated). The agent's total additional
   memory from batching is at most `12 * max_window_size`. A 60-second
   outage fills 12 five-second windows; the 13th drops. No unbounded
   growth.

3. **Duplicate delivery produces no duplicate summaries.** The
   `(agent_id, run_id, sequence)` unique constraint and the
   `INSERT ... ON CONFLICT DO NOTHING RETURNING id` pattern guarantee this
   at the database level. The collector's Go code does not maintain any
   in-memory dedup state.

4. **senderG drains on shutdown with a bounded deadline.** `senderG` exits
   only when `batchChan` is closed (by `pipelineG`), after draining
   remaining items under a 5-second `context.WithTimeout` (default, to be
   calibrated below the systemd unit's `TimeoutStopSec`). Every in-flight
   HTTP request uses the drain context. Batches left after the deadline are
   counted in `go_batches_drain_abandoned` and discarded. The final
   `Flush()` window is delivered if the collector is reachable within the
   deadline.

5. **Sequence gaps are safe.** The collector does not enforce contiguous
   sequences. Gaps are an expected consequence of dropped batches and
   are visible through the agent's counters.

6. **Schema version mismatch is a hard stop, not an infinite retry.**
   HTTP 422 is treated as a permanent error.

7. **Bearer tokens are never logged or included in error messages.**
   The agent redacts the token in any log output; the collector stores
   only the SHA-256 hash. Token-hash comparison uses
   `crypto/subtle.ConstantTimeCompare`.

8. **The collector is read-only with respect to the agent.** No response
   body or header instructs the agent to change behavior. The agent
   decides its own retry timing.

9. **The 24-hour unhealthy-edge query must have a measured plan under
   250 ms over 1M summary rows.** The covering index for this query is
   deferred to Week 5; `EXPLAIN (ANALYZE, BUFFERS)` must validate the
   actual plan before the index is added.

10. **`readerG` and `pipelineG` still never select on `ctx.Done()`.** The
    addition of `batchChan` and `senderG` does not change this constraint.
    `senderG` itself also follows the drain-on-close pattern, not
    `ctx.Done()`.

11. **`run_id` is generated, never read from `/proc`.** The daemon
    generates a fresh v4 UUID at startup. Test: restart the daemon without
    rebooting; the new run's `run_id` must differ from the previous run's,
    and sequence 1 must be accepted (not deduplicated).

12. **Window timestamps are wall-clock before transmission.** The
    `onComplete` callback converts `CLOCK_MONOTONIC` nanoseconds to
    wall-clock nanoseconds using a sampled offset. The collector never
    performs monotonic-to-wall-clock conversion. Test: the `window_start`
    stored in PostgreSQL must be within a few seconds of `received_at`
    (not an epoch-zero or boot-relative value).

13. **Agent identity is server-derived.** The ingest handler resolves
    `agent_id` from the authenticated `token_hash`, not from the request
    body. Test: POST a batch with a valid token but a mismatched
    `agent_id` in the body; expect 403.

14. **Request body is size-limited.** The ingest handler wraps the body
    with `http.MaxBytesReader` (limit 4 MB, default, to be calibrated).
    Test: POST a body > 4 MB; expect 413.

15. **`onComplete` Window ownership.** `aggregate.Window` passed to
    `onComplete` copies the struct but shares the `Edges` map. This is
    safe because `pipelineG` replaces `a.current` after `rotate`/`Flush`
    so the old map is solely owned by the callback's copy. The batch
    conversion (WindowToBatch) must fully serialize the Edges map before
    returning. If any future change causes `pipelineG` to retain a
    reference to the old map, this sharing becomes a data race -- the
    `onComplete` contract must document that the Window it receives has
    exclusive ownership of its Edges map.

**Parameters to be calibrated (defaults, not final):** `batchChan`
capacity 12, drain deadline 5s vs `TimeoutStopSec`, backoff cap 15s
(default, to be calibrated), retention 7 days, `MaxBytesReader` 4 MB.

## Addendum: Week 5 SQL benchmark result (2026-09-27)

The deferred acceptance target ("the 24-hour unhealthy-edge query completes
within 250 ms over one million summary rows", PROJECT_SCOPE.md) and the
deferred covering-index decision were measured against a disposable
PostgreSQL 16 container (`~1.25M` `edge_summaries` rows, 125,000 batches,
5 agents, 30-day span; generated on a Windows 11 host, container accessed
from WSL2). Full methodology, generation script, and raw `EXPLAIN (ANALYZE,
BUFFERS)` output are in `docs/benchmark-sql.md`. These are single runs on a
desktop Docker host, so the timings are indicative; the plan shape and the
index decision are what carry over.

**Result: the query meets the 250 ms target on the existing schema, with no
new index.** `QueryEdgeSummaries` (`internal/store/postgres/queries.go`) for
one agent's 24-hour window, ranked by `failed + retransmits`, `LIMIT 100`:

- Cold (immediately after a Postgres restart, `shared_buffers` empty):
  **52.7 ms** execution time.
- Warm (repeated runs, fully cached): **35-39 ms** execution time.

The plan uses `idx_batches_agent_window` (bitmap index scan) to find the
~900 matching batches, then `idx_edge_summaries_batch` (already present,
`batch_id` only, no `INCLUDE`) via nested-loop index scan to pull their
~9,000 edge rows, hash-aggregates, and top-N sorts. Both figures have 4-7x
headroom under the 250 ms target at this row count.

**Covering-index decision: do not add one.** The `(batch_id) INCLUDE (...)`
index sketched above would need to include nearly every remaining column
(`cgroup_id, command, destination_addr, destination_port, address_family,
attempts, established, failed, retransmits, duration_min_ns, duration_max_ns,
duration_sum_ns, duration_count`) to turn the nested-loop index scan into an
index-only scan -- i.e. a near-duplicate copy of `edge_summaries`. That would
double storage for this index and add write amplification to every ingest
(`IngestBatch`'s `CopyFrom` is the hot path, running on every 5-second batch
from every agent) to shave a query that is already 4-7x under budget. This is
exactly the tradeoff ADR 0006 flagged as needing measurement before
committing to it; the measurement says it is not justified at V1 volumes.
Revisit if/when the 24-hour window's row count or agent count grows enough
to erode the current headroom (re-run `docs/benchmark-sql.md`'s script at
the new scale rather than guessing).

## Implementation notes

Where the shipped code differs from the text above:

- Migrations run through a small embedded runner
  (`internal/store/postgres/migrate.go`) on `pgx`, serialized with
  `pg_advisory_lock`, not `golang-migrate/migrate`. `go.mod` gains only
  `pgx`.
- `serve` and `create-agent` apply pending migrations when they connect to
  the database; there is no `--migrate` flag.
- The dashboard has no agent list. With one public agent, `GET /` redirects
  to that agent's page and every other agent id returns 404.
- Token rotation is in V1 after all: `pathpulse-collector rotate-token
  --agent-id ID` replaces an agent's token, and `list-agents` lists agents.
  Revoking a token means rotating it and discarding the new one. mTLS and
  enrollment remain V2 candidates.
- The dashboard uses the read-only role only when `PATHPULSE_DASHBOARD_DSN`
  is set. Without it, the dashboard uses the ingest role and the collector
  logs a warning at startup.
- `Validate` also enforces per-batch limits on rows, process names, counters
  and the window (DEPLOY.md, "Batch limits").

## Consequences

- A new goroutine (`senderG`) joins the topology. The shutdown sequence
  gains one more drain step. Diagram update needed in ADR 0005 or a
  supplementary topology note.
- The agent gains three new flags (`--collector-url`, `--collector-token`,
  `--agent-id`) and must generate a fresh `run_id` (v4 UUID) at startup.
- `go.mod` gains `lib/pq` (or `pgx`) and `golang-migrate/migrate`.
  No ORM.
- The collector is a separate binary with its own `main.go`, database
  connection, and TLS configuration. It shares only `internal/batch` types
  with the agent.
- Window timestamps must be converted from monotonic nanoseconds to wall
  clock at the agent before transmission (monotonic timestamps are
  meaningless to the collector).
- The dashboard is intentionally minimal. It exists to prove end-to-end
  delivery, not to be a production UI.
