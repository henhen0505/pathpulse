package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"pathpulse/internal/store"
)

// AgentByTokenHash implements store.Store. The hash is of a high-entropy
// token, so an indexed equality lookup leaks nothing useful through timing.
func (s *Store) AgentByTokenHash(ctx context.Context, tokenHash []byte) (string, bool, error) {
	var id string
	err := s.pool.QueryRow(ctx, "SELECT id::text FROM agents WHERE token_hash = $1", tokenHash).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("postgres: token lookup: %w", err)
	}
	return id, true, nil
}

// TouchAgent implements store.Store.
func (s *Store) TouchAgent(ctx context.Context, agentID string) error {
	var agent pgtype.UUID
	if err := agent.Scan(agentID); err != nil {
		return fmt.Errorf("%w: agentID is not a UUID", store.ErrInvalidBatch)
	}
	tag, err := s.pool.Exec(ctx, "UPDATE agents SET last_seen = NOW() WHERE id = $1", agent)
	if err != nil {
		return fmt.Errorf("postgres: touching agent: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: %s", store.ErrUnknownAgent, agentID)
	}
	return nil
}

// ListAgents implements store.Store.
func (s *Store) ListAgents(ctx context.Context) ([]store.AgentInfo, error) {
	rows, err := s.pool.Query(ctx,
		"SELECT id::text, label, created_at, last_seen FROM agents ORDER BY last_seen DESC, id")
	if err != nil {
		return nil, fmt.Errorf("postgres: listing agents: %w", err)
	}
	defer rows.Close()
	var out []store.AgentInfo
	for rows.Next() {
		var a store.AgentInfo
		if err := rows.Scan(&a.ID, &a.Label, &a.CreatedAt, &a.LastSeen); err != nil {
			return nil, fmt.Errorf("postgres: scanning agent: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: listing agents: %w", err)
	}
	return out, nil
}

const (
	defaultQueryLimit = 100
	maxQueryLimit     = 1000
)

// sumClamped sums a BIGINT column as numeric (no overflow in SUM itself) and
// clamps back into BIGINT so hostile near-MaxInt64 values cannot break Scan.
func sumClamped(col string) string {
	return "GREATEST(LEAST(SUM(" + col + "), 9223372036854775807), -9223372036854775808)::bigint"
}

// Primary query path per ADR 0006: idx_batches_agent_window ->
// edge_summaries by batch_id -> aggregate. Grouped by cgroup, command,
// destination and family; tgid is dropped because it changes on every process
// restart and would split one logical edge into many rows.
var edgeSummariesSQL = `
SELECT e.cgroup_id, e.command, host(e.destination_addr), e.destination_port, e.address_family,
       ` + sumClamped("e.attempts") + `,
       ` + sumClamped("e.established") + `,
       ` + sumClamped("e.failed") + `,
       ` + sumClamped("e.retransmits") + `,
       COALESCE(MIN(e.duration_min_ns) FILTER (WHERE e.duration_count > 0), 0),
       COALESCE(MAX(e.duration_max_ns) FILTER (WHERE e.duration_count > 0), 0),
       ` + sumClamped("e.duration_sum_ns") + `,
       ` + sumClamped("e.duration_count") + `,
       GREATEST(LEAST(SUM(e.failed) + SUM(e.retransmits), 9223372036854775807), 0)::bigint,
       MAX(b.window_end)
FROM batches b
JOIN edge_summaries e ON e.batch_id = b.id
WHERE b.agent_id = $1 AND b.window_start >= $2
GROUP BY e.cgroup_id, e.command, e.destination_addr, e.destination_port, e.address_family
ORDER BY SUM(e.failed) + SUM(e.retransmits) DESC, SUM(e.failed) DESC, SUM(e.attempts) DESC,
         e.command, e.destination_addr, e.destination_port, e.cgroup_id, e.address_family
LIMIT $3`

// QueryEdgeSummaries implements store.Store.
func (s *Store) QueryEdgeSummaries(ctx context.Context, agentID string, since time.Time, limit int) ([]store.EdgeSummary, error) {
	var agent pgtype.UUID
	if err := agent.Scan(agentID); err != nil {
		return nil, fmt.Errorf("%w: agentID is not a UUID", store.ErrInvalidBatch)
	}
	if limit <= 0 {
		limit = defaultQueryLimit
	}
	if limit > maxQueryLimit {
		limit = maxQueryLimit
	}
	rows, err := s.pool.Query(ctx, edgeSummariesSQL, agent, since, limit)
	if err != nil {
		return nil, fmt.Errorf("postgres: querying edge summaries: %w", err)
	}
	defer rows.Close()
	var out []store.EdgeSummary
	for rows.Next() {
		var e store.EdgeSummary
		if err := rows.Scan(&e.CgroupID, &e.Command, &e.DestinationAddr, &e.DestinationPort,
			&e.AddressFamily, &e.Attempts, &e.Established, &e.Failed, &e.Retransmits,
			&e.DurationMinNS, &e.DurationMaxNS, &e.DurationSumNS, &e.DurationCount,
			&e.Score, &e.LastWindowEnd); err != nil {
			return nil, fmt.Errorf("postgres: scanning edge summary: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: querying edge summaries: %w", err)
	}
	return out, nil
}

// Chunked retention delete (ADR 0006). ORDER BY received_at makes the
// subselect walk idx_batches_received and delete oldest-first.
const deleteChunkSQL = `
DELETE FROM batches
WHERE id IN (
    SELECT id FROM batches
    WHERE received_at < $1
    ORDER BY received_at
    LIMIT $2
)`

// DeleteOlderThan implements store.Store.
func (s *Store) DeleteOlderThan(ctx context.Context, cutoff time.Time, chunk int, pause time.Duration) (int64, error) {
	if chunk <= 0 {
		return 0, fmt.Errorf("postgres: chunk must be > 0, got %d", chunk)
	}
	var total int64
	for {
		tag, err := s.pool.Exec(ctx, deleteChunkSQL, cutoff, chunk)
		if err != nil {
			return total, fmt.Errorf("postgres: deleting old batches: %w", err)
		}
		n := tag.RowsAffected()
		total += n
		if n < int64(chunk) {
			return total, nil
		}
		if pause > 0 {
			t := time.NewTimer(pause)
			select {
			case <-ctx.Done():
				t.Stop()
				return total, ctx.Err()
			case <-t.C:
			}
		} else if err := ctx.Err(); err != nil {
			return total, err
		}
	}
}
