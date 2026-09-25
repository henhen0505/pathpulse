// Package store defines the collector's storage interface (ADR 0006). The
// PostgreSQL implementation lives in internal/store/postgres.
package store

import (
	"context"
	"errors"
	"time"

	"pathpulse/internal/batch"
)

var (
	// ErrValueOutOfRange means a wire value cannot be represented in the
	// signed database column (cgroup_id/counts/durations > MaxInt64, tgid >
	// MaxInt32, port > 65535, ...). The collector maps it to HTTP 422. It is
	// returned before the database is touched.
	ErrValueOutOfRange = errors.New("store: value out of range")

	// ErrInvalidBatch means a batch field is unstorable for a reason other
	// than numeric range (malformed UUID or IP address, NUL byte in text).
	// The collector maps it to HTTP 422; retrying can never succeed.
	ErrInvalidBatch = errors.New("store: invalid batch")

	// ErrUnknownAgent means the agentID passed to IngestBatch does not exist
	// in the agents table (foreign-key violation).
	ErrUnknownAgent = errors.New("store: unknown agent")
)

// AgentInfo is one row of the agents table (token hash deliberately omitted).
type AgentInfo struct {
	ID        string
	Label     string
	CreatedAt time.Time
	LastSeen  time.Time
}

// EdgeSummary is one edge aggregated over every batch in the queried window.
// Counts are sums, clamped to MaxInt64. DurationMinNS/MaxNS cover only rows
// that recorded at least one duration sample (0 if none did).
type EdgeSummary struct {
	CgroupID        uint64
	Command         string
	DestinationAddr string
	DestinationPort int
	AddressFamily   int
	Attempts        int64
	Established     int64
	Failed          int64
	Retransmits     int64
	DurationMinNS   int64
	DurationMaxNS   int64
	DurationSumNS   int64
	DurationCount   int64
	Score           int64     // failed + retransmits, the ranking key
	LastWindowEnd   time.Time // latest window_end contributing to this row
}

// Store is the collector's persistence boundary.
type Store interface {
	// IngestBatch stores b atomically under agentID, which MUST be the
	// server-derived id (from AgentByTokenHash), never b.AgentID; the store
	// uses only the agentID argument for every INSERT. duplicate is true when
	// (agentID, run_id, sequence) already exists; in that case nothing is
	// written except the agent's last_seen. Range/format problems return
	// ErrValueOutOfRange or ErrInvalidBatch before any database work.
	// last_seen is updated inside the same transaction (new or duplicate).
	IngestBatch(ctx context.Context, agentID string, b batch.Batch) (duplicate bool, err error)

	// AgentByTokenHash resolves a SHA-256 token hash to an agent id.
	AgentByTokenHash(ctx context.Context, tokenHash []byte) (agentID string, ok bool, err error)

	// TouchAgent sets last_seen = now. IngestBatch already does this; use it
	// only for activity that does not go through IngestBatch.
	TouchAgent(ctx context.Context, agentID string) error

	// ListAgents returns all agents, most recently seen first.
	ListAgents(ctx context.Context) ([]AgentInfo, error)

	// QueryEdgeSummaries aggregates the agent's edges over batches whose
	// window_start >= since, ranked worst first (failed+retransmits desc,
	// then failed, attempts), at most limit rows (limit <= 0 means 100; capped
	// at 1000).
	QueryEdgeSummaries(ctx context.Context, agentID string, since time.Time, limit int) ([]EdgeSummary, error)

	// DeleteOlderThan deletes batches with received_at < cutoff, at most
	// chunk per statement, sleeping pause between statements, until none
	// remain. Edge summaries cascade. It returns the number of batches
	// deleted so far, including on ctx cancellation.
	DeleteOlderThan(ctx context.Context, cutoff time.Time, chunk int, pause time.Duration) (deleted int64, err error)
}
