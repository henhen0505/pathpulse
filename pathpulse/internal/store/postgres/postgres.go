// Package postgres implements store.Store on PostgreSQL via pgx (ADR 0006).
package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"pathpulse/internal/batch"
	"pathpulse/internal/store"
	"pathpulse/migrations"
)

// PostgreSQL SQLSTATE codes used to classify errors.
const (
	pgForeignKeyViolation = "23503"
)

// Store is the PostgreSQL-backed store.Store.
type Store struct {
	pool *pgxpool.Pool
}

var _ store.Store = (*Store)(nil)

// Open connects to dsn and verifies the connection with a ping.
func Open(ctx context.Context, dsn string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("postgres: parsing dsn: %w", redactDSN(err))
	}
	return OpenConfig(ctx, cfg)
}

// OpenConfig is Open for a caller-built pool config (used by tests to set
// search_path).
func OpenConfig(ctx context.Context, cfg *pgxpool.Config) (*Store, error) {
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("postgres: connecting: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("postgres: ping: %w", err)
	}
	return &Store{pool: pool}, nil
}

// redactDSN drops the pgx parse error text, which can echo the DSN
// (including the password).
func redactDSN(error) error { return errors.New("invalid connection string") }

// Close releases the pool.
func (s *Store) Close() { s.pool.Close() }

// Migrate applies the embedded migrations. Safe to run concurrently from
// several collectors and repeatedly (advisory lock + schema_migrations).
func (s *Store) Migrate(ctx context.Context) error {
	return migrate(ctx, s.pool, migrations.FS)
}

// CreateAgent provisions an agent (manual V1 provisioning per ADR 0006).
// A duplicate id or token_hash returns the underlying unique violation
// (pgconn.PgError code 23505).
func (s *Store) CreateAgent(ctx context.Context, id string, tokenHash []byte, label string) error {
	if len(tokenHash) == 0 {
		return errors.New("postgres: empty token hash")
	}
	_, err := s.pool.Exec(ctx,
		"INSERT INTO agents (id, token_hash, label) VALUES ($1, $2, $3)", id, tokenHash, label)
	if err != nil {
		return fmt.Errorf("postgres: creating agent: %w", err)
	}
	return nil
}

// RotateToken replaces agent id's token hash. The old token stops working
// at once, since every request looks its token up. An id with no agent
// returns store.ErrUnknownAgent.
func (s *Store) RotateToken(ctx context.Context, id string, tokenHash []byte) error {
	if len(tokenHash) == 0 {
		return errors.New("postgres: empty token hash")
	}
	var agent pgtype.UUID
	if err := agent.Scan(id); err != nil {
		return errors.New("postgres: agent id is not a UUID")
	}
	tag, err := s.pool.Exec(ctx, "UPDATE agents SET token_hash = $1 WHERE id = $2", tokenHash, agent)
	if err != nil {
		return fmt.Errorf("postgres: rotating token: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: %s", store.ErrUnknownAgent, id)
	}
	return nil
}

// edgeRow is one edge converted to the column types, in CopyFrom order.
type edgeRow struct {
	cgroupID    int64
	tgid        int32
	command     string
	addr        netip.Addr
	port        int32
	family      int16
	attempts    int64
	established int64
	failed      int64
	retransmits int64
	durMin      int64
	durMax      int64
	durSum      int64
	durCount    int64
}

// preparedBatch is a batch after range/format checks, ready to insert.
type preparedBatch struct {
	runID         pgtype.UUID
	sequence      int64
	windowStart   time.Time
	windowEnd     time.Time
	counters      []byte
	schemaVersion int16
	edges         []edgeRow
}

func outOfRange(format string, args ...any) error {
	return fmt.Errorf("%w: %s", store.ErrValueOutOfRange, fmt.Sprintf(format, args...))
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", store.ErrInvalidBatch, fmt.Sprintf(format, args...))
}

// validText rejects text PostgreSQL cannot store (NUL) or that is not UTF-8.
func validText(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

// prepare validates every wire value against its column and converts it.
// Nothing here touches the database.
func prepare(b batch.Batch) (preparedBatch, error) {
	var p preparedBatch
	if err := p.runID.Scan(b.RunID); err != nil {
		return p, invalid("run_id is not a UUID")
	}
	if b.SchemaVersion < 0 || b.SchemaVersion > math.MaxInt16 {
		return p, outOfRange("schema_version %d", b.SchemaVersion)
	}
	p.schemaVersion = int16(b.SchemaVersion)
	p.sequence = b.Sequence
	p.windowStart = time.Unix(0, b.WindowStartUTCNS).UTC()
	p.windowEnd = time.Unix(0, b.WindowEndUTCNS).UTC()

	// A nil map marshals to "null", which violates NOT NULL; store {}.
	counters := b.AgentCounters
	if counters == nil {
		counters = batch.AgentCounters{}
	}
	for name := range counters {
		if !validText(name) {
			return p, invalid("agent_counters key is not storable text")
		}
	}
	raw, err := json.Marshal(counters)
	if err != nil {
		return p, invalid("agent_counters: %v", err)
	}
	p.counters = raw

	const maxI64 = uint64(math.MaxInt64)
	p.edges = make([]edgeRow, 0, len(b.Edges))
	for i := range b.Edges {
		e := &b.Edges[i]
		switch {
		case e.CgroupID > maxI64:
			return p, outOfRange("edge %d: cgroup_id %d", i, e.CgroupID)
		case e.TGID > math.MaxInt32:
			return p, outOfRange("edge %d: tgid %d", i, e.TGID)
		// destination_port is uint16 in batch.BatchEdge, so it cannot exceed
		// 65535 here; an oversized JSON port fails at decode time.
		case e.Attempts > maxI64, e.Established > maxI64, e.Failed > maxI64,
			e.Retransmits > maxI64, e.DurationCount > maxI64:
			return p, outOfRange("edge %d: counter above MaxInt64", i)
		}
		if !validText(e.Command) {
			return p, invalid("edge %d: command is not storable text", i)
		}
		addr, err := netip.ParseAddr(e.DestinationAddr)
		if err != nil || addr.Zone() != "" {
			return p, invalid("edge %d: destination_addr is not an IP address", i)
		}
		p.edges = append(p.edges, edgeRow{
			cgroupID:    int64(e.CgroupID),
			tgid:        int32(e.TGID),
			command:     e.Command,
			addr:        addr,
			port:        int32(e.DestinationPort),
			family:      int16(e.AddressFamily),
			attempts:    int64(e.Attempts),
			established: int64(e.Established),
			failed:      int64(e.Failed),
			retransmits: int64(e.Retransmits),
			durMin:      e.DurationMinNS,
			durMax:      e.DurationMaxNS,
			durSum:      e.DurationSumNS,
			durCount:    int64(e.DurationCount),
		})
	}
	return p, nil
}

var edgeColumns = []string{
	"batch_id", "cgroup_id", "tgid", "command", "destination_addr", "destination_port",
	"address_family", "attempts", "established", "failed", "retransmits",
	"duration_min_ns", "duration_max_ns", "duration_sum_ns", "duration_count",
}

const insertBatchSQL = `
INSERT INTO batches (agent_id, run_id, sequence, window_start, window_end,
                     agent_counters, received_at, schema_version)
VALUES ($1, $2, $3, $4, $5, $6, NOW(), $7)
ON CONFLICT (agent_id, run_id, sequence) DO NOTHING
RETURNING id`

// IngestBatch implements store.Store. agentID is used for the INSERT; b.AgentID
// is ignored entirely.
func (s *Store) IngestBatch(ctx context.Context, agentID string, b batch.Batch) (bool, error) {
	var agent pgtype.UUID
	if err := agent.Scan(agentID); err != nil {
		return false, invalid("agentID is not a UUID")
	}
	p, err := prepare(b)
	if err != nil {
		return false, err
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("postgres: begin: %w", err)
	}
	// No-op after a successful Commit; on any error path this discards the
	// batch row, so a partial batch can never persist.
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	var batchID int64
	err = tx.QueryRow(ctx, insertBatchSQL,
		agent, p.runID, p.sequence, p.windowStart, p.windowEnd, p.counters, p.schemaVersion,
	).Scan(&batchID)
	duplicate := errors.Is(err, pgx.ErrNoRows)
	switch {
	case duplicate:
		// The original insert already stored the edges.
	case err != nil:
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == pgForeignKeyViolation {
			return false, fmt.Errorf("%w: %s", store.ErrUnknownAgent, agentID)
		}
		return false, fmt.Errorf("postgres: inserting batch: %w", err)
	default:
		rows := make([][]any, len(p.edges))
		for i := range p.edges {
			e := &p.edges[i]
			rows[i] = []any{batchID, e.cgroupID, e.tgid, e.command, e.addr, e.port,
				e.family, e.attempts, e.established, e.failed, e.retransmits,
				e.durMin, e.durMax, e.durSum, e.durCount}
		}
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"edge_summaries"}, edgeColumns,
			pgx.CopyFromRows(rows)); err != nil {
			return false, fmt.Errorf("postgres: inserting edges: %w", err)
		}
	}

	// last_seen moves with the (committed) ingest, duplicate or not: a
	// re-sent batch still proves the agent is alive. Done last so the agent
	// row lock is held only briefly.
	if _, err := tx.Exec(ctx, "UPDATE agents SET last_seen = NOW() WHERE id = $1", agent); err != nil {
		return false, fmt.Errorf("postgres: updating last_seen: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("postgres: commit: %w", err)
	}
	return duplicate, nil
}
