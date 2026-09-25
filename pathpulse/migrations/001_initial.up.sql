-- 001_initial.up.sql
-- Schema per ADR 0006 "PostgreSQL schema". Idempotency key for batches is
-- (agent_id, run_id, sequence). The covering index on edge_summaries(batch_id)
-- for the primary 24h query is deliberately NOT here (deferred to Week 5).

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
