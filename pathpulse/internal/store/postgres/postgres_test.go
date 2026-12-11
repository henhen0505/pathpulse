package postgres

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"os"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"pathpulse/internal/batch"
	"pathpulse/internal/store"
)

// Tests here run against a real PostgreSQL named by PATHPULSE_TEST_DSN and
// skip when it is unset. Each test gets its own schema (random name,
// search_path pinned on every pooled connection, dropped in cleanup).

func testDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("PATHPULSE_TEST_DSN")
	if dsn == "" {
		t.Skip("PATHPULSE_TEST_DSN not set; skipping PostgreSQL tests")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("PATHPULSE_TEST_DSN: %v", err)
	}
	if cfg.Port == 5432 {
		t.Fatal("refusing to run tests against port 5432")
	}
	return dsn
}

func randHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// newStore returns a Store on a fresh private schema, optionally migrated.
func newStore(t *testing.T, migrated bool) *Store {
	t.Helper()
	dsn := testDSN(t)
	ctx := context.Background()
	schema := "t_" + randHex(t, 8)

	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("admin connect: %v", err)
	}
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		admin.Close(ctx)
		t.Fatalf("create schema: %v", err)
	}

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns = 8
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	s, err := OpenConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() {
		s.Close()
		if _, err := admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
		admin.Close(context.Background())
	})
	if migrated {
		if err := s.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}
	}
	return s
}

func newAgent(t *testing.T, s *Store) (id string, hash []byte) {
	t.Helper()
	id, err := batch.NewRunID() // any random v4 UUID
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("token-" + randHex(t, 16)))
	if err := s.CreateAgent(context.Background(), id, sum[:], "test"); err != nil {
		t.Fatalf("create agent: %v", err)
	}
	return id, sum[:]
}

func newRun(t *testing.T) string {
	t.Helper()
	id, err := batch.NewRunID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func edge(cmd, addr string, port uint16, attempts, failed, retx uint64) batch.BatchEdge {
	return batch.BatchEdge{
		CgroupID: 77, TGID: 1001, Command: cmd, DestinationAddr: addr,
		DestinationPort: port, AddressFamily: 2,
		Attempts: attempts, Established: attempts - failed, Failed: failed, Retransmits: retx,
		DurationMinNS: 100, DurationMaxNS: 900, DurationSumNS: 1000, DurationCount: 2,
	}
}

func mkBatch(agentID, runID string, seq int64, start time.Time, edges ...batch.BatchEdge) batch.Batch {
	return batch.Batch{
		SchemaVersion:    batch.SchemaVersion,
		AgentID:          agentID,
		RunID:            runID,
		Sequence:         seq,
		WindowStartUTCNS: start.UnixNano(),
		WindowEndUTCNS:   start.Add(5 * time.Second).UnixNano(),
		Edges:            edges,
		AgentCounters:    batch.AgentCounters{"go_events_processed": 150},
	}
}

func count(t *testing.T, s *Store, query string, args ...any) int64 {
	t.Helper()
	var n int64
	if err := s.pool.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatalf("count %q: %v", query, err)
	}
	return n
}

func TestIngestDuplicate(t *testing.T) {
	t.Parallel()
	s := newStore(t, true)
	ctx := context.Background()
	agent, _ := newAgent(t, s)
	b := mkBatch(agent, newRun(t), 1, time.Now(),
		edge("curl", "10.0.0.5", 443, 10, 1, 3),
		edge("curl", "2001:db8::1", 443, 4, 0, 0))

	dup, err := s.IngestBatch(ctx, agent, b)
	if err != nil || dup {
		t.Fatalf("first ingest: dup=%v err=%v", dup, err)
	}
	if n := count(t, s, "SELECT count(*) FROM edge_summaries"); n != 2 {
		t.Fatalf("edge rows after first ingest = %d, want 2", n)
	}
	dup, err = s.IngestBatch(ctx, agent, b)
	if err != nil || !dup {
		t.Fatalf("second ingest: dup=%v err=%v", dup, err)
	}
	if n := count(t, s, "SELECT count(*) FROM edge_summaries"); n != 2 {
		t.Fatalf("edge rows after duplicate = %d, want 2 (no duplicate summaries)", n)
	}
	if n := count(t, s, "SELECT count(*) FROM batches"); n != 1 {
		t.Fatalf("batches = %d, want 1", n)
	}
	// IPv6 round-trips through INET.
	if n := count(t, s, "SELECT count(*) FROM edge_summaries WHERE host(destination_addr) = '2001:db8::1'"); n != 1 {
		t.Fatalf("ipv6 edge not stored as expected")
	}
}

func TestIngestConcurrentDuplicate(t *testing.T) {
	t.Parallel()
	s := newStore(t, true)
	ctx := context.Background()
	agent, _ := newAgent(t, s)
	b := mkBatch(agent, newRun(t), 1, time.Now(),
		edge("a", "10.0.0.1", 80, 5, 0, 0),
		edge("b", "10.0.0.2", 81, 5, 0, 0),
		edge("c", "10.0.0.3", 82, 5, 0, 0))

	const n = 20
	var (
		wg       sync.WaitGroup
		start    = make(chan struct{})
		mu       sync.Mutex
		fresh    int
		firstErr error
	)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			dup, err := s.IngestBatch(ctx, agent, b)
			mu.Lock()
			defer mu.Unlock()
			if err != nil && firstErr == nil {
				firstErr = err
			}
			if err == nil && !dup {
				fresh++
			}
		}()
	}
	close(start)
	wg.Wait()
	if firstErr != nil {
		t.Fatalf("ingest error: %v", firstErr)
	}
	if fresh != 1 {
		t.Fatalf("%d ingests reported duplicate=false, want exactly 1", fresh)
	}
	if got := count(t, s, "SELECT count(*) FROM batches"); got != 1 {
		t.Fatalf("batches = %d, want 1", got)
	}
	if got := count(t, s, "SELECT count(*) FROM edge_summaries"); got != 3 {
		t.Fatalf("edge rows = %d, want 3 (inserted exactly once)", got)
	}
}

func TestNewRunIDSameSequenceIsDistinct(t *testing.T) {
	t.Parallel()
	s := newStore(t, true)
	ctx := context.Background()
	agent, _ := newAgent(t, s)
	e := edge("curl", "10.0.0.5", 443, 1, 0, 0)

	for i, run := range []string{newRun(t), newRun(t)} {
		dup, err := s.IngestBatch(ctx, agent, mkBatch(agent, run, 1, time.Now(), e))
		if err != nil || dup {
			t.Fatalf("run %d: dup=%v err=%v", i, dup, err)
		}
	}
	if got := count(t, s, "SELECT count(*) FROM batches"); got != 2 {
		t.Fatalf("batches = %d, want 2", got)
	}
}

func TestIngestUsesServerAgentID(t *testing.T) {
	t.Parallel()
	s := newStore(t, true)
	ctx := context.Background()
	real, _ := newAgent(t, s)
	other, _ := newAgent(t, s)

	// Body claims 'other'; the argument (server-derived) is 'real'.
	b := mkBatch(other, newRun(t), 1, time.Now(), edge("curl", "10.0.0.5", 443, 1, 0, 0))
	if _, err := s.IngestBatch(ctx, real, b); err != nil {
		t.Fatal(err)
	}
	if got := count(t, s, "SELECT count(*) FROM batches WHERE agent_id = $1", real); got != 1 {
		t.Fatalf("batch not stored under server-derived agent")
	}
	if got := count(t, s, "SELECT count(*) FROM batches WHERE agent_id = $1", other); got != 0 {
		t.Fatalf("batch stored under body agent_id")
	}

	unknown := newRun(t) // random UUID, not an agent
	_, err := s.IngestBatch(ctx, unknown, mkBatch(unknown, newRun(t), 1, time.Now()))
	if !errors.Is(err, store.ErrUnknownAgent) {
		t.Fatalf("unknown agent: err = %v, want ErrUnknownAgent", err)
	}
}

func TestIngestAtomicity(t *testing.T) {
	t.Parallel()
	s := newStore(t, true)
	ctx := context.Background()
	agent, _ := newAgent(t, s)
	// A constraint the second edge will violate AFTER the batch row exists.
	if _, err := s.pool.Exec(ctx,
		"ALTER TABLE edge_summaries ADD CONSTRAINT attempts_small CHECK (attempts < 1000)"); err != nil {
		t.Fatal(err)
	}
	run := newRun(t)
	bad := mkBatch(agent, run, 1, time.Now(),
		edge("ok", "10.0.0.1", 80, 5, 0, 0),
		edge("bad", "10.0.0.2", 81, 5000, 0, 0))

	dup, err := s.IngestBatch(ctx, agent, bad)
	if err == nil || dup {
		t.Fatalf("expected constraint failure, got dup=%v err=%v", dup, err)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("err = %v, want check_violation (23514)", err)
	}
	if got := count(t, s, "SELECT count(*) FROM batches"); got != 0 {
		t.Fatalf("batch row persisted after failed ingest: %d", got)
	}
	if got := count(t, s, "SELECT count(*) FROM edge_summaries"); got != 0 {
		t.Fatalf("edge rows persisted after failed ingest: %d", got)
	}
	// The same triple must still be insertable (nothing was left behind).
	good := mkBatch(agent, run, 1, time.Now(), edge("ok", "10.0.0.1", 80, 5, 0, 0))
	if dup, err := s.IngestBatch(ctx, agent, good); err != nil || dup {
		t.Fatalf("retry after rollback: dup=%v err=%v", dup, err)
	}
}

func TestIngestRangeRejection(t *testing.T) {
	t.Parallel()
	s := newStore(t, true)
	ctx := context.Background()
	agent, _ := newAgent(t, s)
	run := newRun(t)
	now := time.Now()

	mut := func(f func(e *batch.BatchEdge)) batch.Batch {
		e := edge("curl", "10.0.0.5", 443, 1, 0, 0)
		f(&e)
		return mkBatch(agent, run, 1, now, e)
	}
	tooBig := uint64(math.MaxInt64) + 1
	rangeCases := map[string]batch.Batch{
		"cgroup_id":      mut(func(e *batch.BatchEdge) { e.CgroupID = tooBig }),
		"tgid":           mut(func(e *batch.BatchEdge) { e.TGID = math.MaxInt32 + 1 }),
		"attempts":       mut(func(e *batch.BatchEdge) { e.Attempts = tooBig }),
		"established":    mut(func(e *batch.BatchEdge) { e.Established = math.MaxUint64 }),
		"failed":         mut(func(e *batch.BatchEdge) { e.Failed = tooBig }),
		"retransmits":    mut(func(e *batch.BatchEdge) { e.Retransmits = tooBig }),
		"duration_count": mut(func(e *batch.BatchEdge) { e.DurationCount = tooBig }),
	}
	sv := mut(func(*batch.BatchEdge) {})
	sv.SchemaVersion = math.MaxInt16 + 1
	rangeCases["schema_version"] = sv

	for name, b := range rangeCases {
		if _, err := s.IngestBatch(ctx, agent, b); !errors.Is(err, store.ErrValueOutOfRange) {
			t.Errorf("%s: err = %v, want ErrValueOutOfRange", name, err)
		}
	}

	invalidCases := map[string]batch.Batch{
		"nul_command":  mut(func(e *batch.BatchEdge) { e.Command = "a\x00b" }),
		"bad_utf8":     mut(func(e *batch.BatchEdge) { e.Command = "\xff\xfe" }),
		"bad_addr":     mut(func(e *batch.BatchEdge) { e.DestinationAddr = "not-an-ip" }),
		"zoned_addr":   mut(func(e *batch.BatchEdge) { e.DestinationAddr = "fe80::1%eth0" }),
		"empty_addr":   mut(func(e *batch.BatchEdge) { e.DestinationAddr = "" }),
		"counter_nul":  {},
		"bad_run_uuid": {},
	}
	cn := mut(func(*batch.BatchEdge) {})
	cn.AgentCounters = batch.AgentCounters{"a\x00b": 1}
	invalidCases["counter_nul"] = cn
	br := mut(func(*batch.BatchEdge) {})
	br.RunID = "nope"
	invalidCases["bad_run_uuid"] = br
	for name, b := range invalidCases {
		if _, err := s.IngestBatch(ctx, agent, b); !errors.Is(err, store.ErrInvalidBatch) {
			t.Errorf("%s: err = %v, want ErrInvalidBatch", name, err)
		}
	}

	if got := count(t, s, "SELECT count(*) FROM batches"); got != 0 {
		t.Fatalf("rejected batches wrote %d batch rows", got)
	}
	if got := count(t, s, "SELECT count(*) FROM edge_summaries"); got != 0 {
		t.Fatalf("rejected batches wrote %d edge rows", got)
	}

	// Boundary values are accepted, and nil counters are stored as {}.
	okB := mut(func(e *batch.BatchEdge) {
		e.CgroupID = math.MaxInt64
		e.TGID = math.MaxInt32
		e.Attempts = math.MaxInt64
		e.Established = 0
	})
	okB.AgentCounters = nil
	if dup, err := s.IngestBatch(ctx, agent, okB); err != nil || dup {
		t.Fatalf("boundary batch: dup=%v err=%v", dup, err)
	}
	var counters string
	if err := s.pool.QueryRow(ctx, "SELECT agent_counters::text FROM batches").Scan(&counters); err != nil {
		t.Fatal(err)
	}
	if counters != "{}" {
		t.Fatalf("nil agent_counters stored as %q, want {}", counters)
	}
}

func TestWindowTimestamps(t *testing.T) {
	t.Parallel()
	s := newStore(t, true)
	ctx := context.Background()
	agent, _ := newAgent(t, s)
	start := time.Date(2026, 9, 19, 12, 0, 0, 123456789, time.UTC)
	if _, err := s.IngestBatch(ctx, agent, mkBatch(agent, newRun(t), 1, start)); err != nil {
		t.Fatal(err)
	}
	var ws, we time.Time
	if err := s.pool.QueryRow(ctx, "SELECT window_start, window_end FROM batches").Scan(&ws, &we); err != nil {
		t.Fatal(err)
	}
	if want := start.Truncate(time.Microsecond); !ws.Equal(want) {
		t.Fatalf("window_start = %v, want %v (microsecond truncation)", ws, want)
	}
	if want := start.Add(5 * time.Second).Truncate(time.Microsecond); !we.Equal(want) {
		t.Fatalf("window_end = %v, want %v", we, want)
	}
}

func TestLastSeenUpdatedByIngest(t *testing.T) {
	t.Parallel()
	s := newStore(t, true)
	ctx := context.Background()
	agent, _ := newAgent(t, s)
	if _, err := s.pool.Exec(ctx, "UPDATE agents SET last_seen = NOW() - INTERVAL '1 hour'"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IngestBatch(ctx, agent, mkBatch(agent, newRun(t), 1, time.Now())); err != nil {
		t.Fatal(err)
	}
	agents, err := s.ListAgents(ctx)
	if err != nil || len(agents) != 1 {
		t.Fatalf("ListAgents: %v %v", agents, err)
	}
	if time.Since(agents[0].LastSeen) > time.Minute {
		t.Fatalf("last_seen not refreshed: %v", agents[0].LastSeen)
	}
	if agents[0].ID != agent || agents[0].Label != "test" {
		t.Fatalf("unexpected agent row: %+v", agents[0])
	}

	if _, err := s.pool.Exec(ctx, "UPDATE agents SET last_seen = NOW() - INTERVAL '1 hour'"); err != nil {
		t.Fatal(err)
	}
	if err := s.TouchAgent(ctx, agent); err != nil {
		t.Fatal(err)
	}
	agents, _ = s.ListAgents(ctx)
	if time.Since(agents[0].LastSeen) > time.Minute {
		t.Fatalf("TouchAgent did not refresh last_seen")
	}
	if err := s.TouchAgent(ctx, newRun(t)); !errors.Is(err, store.ErrUnknownAgent) {
		t.Fatalf("TouchAgent unknown: %v", err)
	}
}

func TestAgentByTokenHash(t *testing.T) {
	t.Parallel()
	s := newStore(t, true)
	ctx := context.Background()
	id, hash := newAgent(t, s)

	got, ok, err := s.AgentByTokenHash(ctx, hash)
	if err != nil || !ok || got != id {
		t.Fatalf("hit: id=%q ok=%v err=%v, want %q", got, ok, err, id)
	}
	miss := sha256.Sum256([]byte("no-such-token"))
	got, ok, err = s.AgentByTokenHash(ctx, miss[:])
	if err != nil || ok || got != "" {
		t.Fatalf("miss: id=%q ok=%v err=%v", got, ok, err)
	}

	// UNIQUE(token_hash): a second agent with the same hash must fail.
	err = s.CreateAgent(ctx, newRun(t), hash, "dup")
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		t.Fatalf("duplicate token_hash: err = %v, want unique_violation", err)
	}
}

func TestRotateToken(t *testing.T) {
	t.Parallel()
	s := newStore(t, true)
	ctx := context.Background()
	id, oldHash := newAgent(t, s)
	otherID, otherHash := newAgent(t, s)

	newHash := sha256.Sum256([]byte("rotated-" + randHex(t, 16)))
	if err := s.RotateToken(ctx, id, newHash[:]); err != nil {
		t.Fatalf("RotateToken: %v", err)
	}
	if _, ok, err := s.AgentByTokenHash(ctx, oldHash); err != nil || ok {
		t.Fatalf("old hash after rotate: ok=%v err=%v, want no match", ok, err)
	}
	if got, ok, err := s.AgentByTokenHash(ctx, newHash[:]); err != nil || !ok || got != id {
		t.Fatalf("new hash: id=%q ok=%v err=%v, want %q", got, ok, err, id)
	}
	if got, ok, err := s.AgentByTokenHash(ctx, otherHash); err != nil || !ok || got != otherID {
		t.Fatalf("other agent's token changed: id=%q ok=%v err=%v", got, ok, err)
	}

	if err := s.RotateToken(ctx, newRun(t), newHash[:]); !errors.Is(err, store.ErrUnknownAgent) {
		t.Fatalf("unknown id: err = %v, want ErrUnknownAgent", err)
	}
	if err := s.RotateToken(ctx, "not-a-uuid", newHash[:]); err == nil || errors.Is(err, store.ErrUnknownAgent) {
		t.Fatalf("malformed id: err = %v", err)
	}
	if err := s.RotateToken(ctx, id, nil); err == nil {
		t.Fatal("empty hash accepted")
	}
	// UNIQUE(token_hash) still holds: taking another agent's hash fails and
	// changes nothing.
	err := s.RotateToken(ctx, id, otherHash)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		t.Fatalf("hash of another agent: err = %v, want unique_violation", err)
	}
	if got, ok, _ := s.AgentByTokenHash(ctx, newHash[:]); !ok || got != id {
		t.Fatalf("failed rotate changed the token: id=%q ok=%v", got, ok)
	}
}

func TestQueryEdgeSummaries(t *testing.T) {
	t.Parallel()
	s := newStore(t, true)
	ctx := context.Background()
	agentA, _ := newAgent(t, s)
	agentB, _ := newAgent(t, s)
	now := time.Now().UTC().Truncate(time.Second)
	run := newRun(t)

	// Over two windows: X score 4, Y score 16 (retransmits only), Z score 10
	// (failures only). Same edges recur across batches and must be summed.
	x := func() batch.BatchEdge { return edge("x", "10.0.0.1", 80, 10, 1, 1) }
	y := func() batch.BatchEdge { return edge("y", "10.0.0.2", 81, 10, 0, 8) }
	z := func() batch.BatchEdge { return edge("z", "10.0.0.3", 82, 10, 5, 0) }
	// A window with no duration samples must not drag the min down to 0.
	noDur := edge("y", "10.0.0.2", 81, 1, 0, 0)
	noDur.DurationMinNS, noDur.DurationMaxNS, noDur.DurationSumNS, noDur.DurationCount = 0, 0, 0, 0

	mustIngest := func(agent string, b batch.Batch) {
		t.Helper()
		if _, err := s.IngestBatch(ctx, agent, b); err != nil {
			t.Fatal(err)
		}
	}
	mustIngest(agentA, mkBatch(agentA, run, 1, now.Add(-30*time.Minute), x(), y(), z()))
	mustIngest(agentA, mkBatch(agentA, run, 2, now.Add(-20*time.Minute), x(), y(), z(), noDur))
	// Outside the queried window: must be excluded.
	mustIngest(agentA, mkBatch(agentA, run, 3, now.Add(-3*time.Hour), y(), y()))
	// Another agent with much worse numbers: must not leak.
	mustIngest(agentB, mkBatch(agentB, newRun(t), 1, now.Add(-10*time.Minute),
		edge("evil", "10.9.9.9", 9, 999, 999, 999)))

	got, err := s.QueryEdgeSummaries(ctx, agentA, now.Add(-time.Hour), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d rows, want 3: %+v", len(got), got)
	}
	order := []string{got[0].Command, got[1].Command, got[2].Command}
	if order[0] != "y" || order[1] != "z" || order[2] != "x" {
		t.Fatalf("ranking = %v, want [y z x]", order)
	}
	gy := got[0]
	if gy.Score != 16 || gy.Retransmits != 16 || gy.Failed != 0 || gy.Attempts != 21 || gy.Established != 21 {
		t.Fatalf("y aggregate wrong: %+v", gy)
	}
	if gy.DurationMinNS != 100 || gy.DurationMaxNS != 900 || gy.DurationSumNS != 2000 || gy.DurationCount != 4 {
		t.Fatalf("y duration aggregate wrong: %+v", gy)
	}
	if gy.DestinationAddr != "10.0.0.2" || gy.DestinationPort != 81 || gy.AddressFamily != 2 || gy.CgroupID != 77 {
		t.Fatalf("y key wrong: %+v", gy)
	}
	if got[1].Score != 10 || got[1].Failed != 10 || got[2].Score != 4 {
		t.Fatalf("z aggregate wrong: %+v", got[1])
	}
	if want := now.Add(-20 * time.Minute).Add(5 * time.Second); !gy.LastWindowEnd.Equal(want) {
		t.Fatalf("LastWindowEnd = %v, want %v", gy.LastWindowEnd, want)
	}

	// limit is honored, worst first.
	top1, err := s.QueryEdgeSummaries(ctx, agentA, now.Add(-time.Hour), 1)
	if err != nil || len(top1) != 1 || top1[0].Command != "y" {
		t.Fatalf("limit 1: %+v %v", top1, err)
	}
	// Wider window picks up the old batch.
	wide, err := s.QueryEdgeSummaries(ctx, agentA, now.Add(-6*time.Hour), 10)
	if err != nil || wide[0].Command != "y" || wide[0].Attempts != 41 {
		t.Fatalf("wide window: %+v %v", wide, err)
	}
	// Agent B sees only its own data.
	b, err := s.QueryEdgeSummaries(ctx, agentB, now.Add(-time.Hour), 10)
	if err != nil || len(b) != 1 || b[0].Command != "evil" {
		t.Fatalf("agent B: %+v %v", b, err)
	}
	// Unknown agent: empty, not an error.
	none, err := s.QueryEdgeSummaries(ctx, newRun(t), now.Add(-time.Hour), 10)
	if err != nil || len(none) != 0 {
		t.Fatalf("unknown agent: %+v %v", none, err)
	}
}

func TestQueryEdgeSummariesClampsOverflow(t *testing.T) {
	t.Parallel()
	s := newStore(t, true)
	ctx := context.Background()
	agent, _ := newAgent(t, s)
	now := time.Now().UTC()
	run := newRun(t)
	huge := edge("h", "10.0.0.1", 80, 1, 0, 0)
	huge.Attempts, huge.Established, huge.Failed, huge.Retransmits = math.MaxInt64, 0, math.MaxInt64, math.MaxInt64
	for seq := int64(1); seq <= 2; seq++ {
		if _, err := s.IngestBatch(ctx, agent, mkBatch(agent, run, seq, now, huge)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.QueryEdgeSummaries(ctx, agent, now.Add(-time.Hour), 10)
	if err != nil || len(got) != 1 {
		t.Fatalf("query: %+v %v", got, err)
	}
	if got[0].Attempts != math.MaxInt64 || got[0].Score != math.MaxInt64 {
		t.Fatalf("expected clamp to MaxInt64: %+v", got[0])
	}
}

func TestDeleteOlderThan(t *testing.T) {
	t.Parallel()
	s := newStore(t, true)
	ctx := context.Background()
	agent, _ := newAgent(t, s)
	run := newRun(t)
	now := time.Now()

	const oldN, newN = 30, 3
	for seq := int64(1); seq <= oldN+newN; seq++ {
		b := mkBatch(agent, run, seq, now,
			edge("a", "10.0.0.1", 80, 1, 0, 0), edge("b", "10.0.0.2", 81, 1, 0, 0))
		if _, err := s.IngestBatch(ctx, agent, b); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.pool.Exec(ctx,
		"UPDATE batches SET received_at = NOW() - INTERVAL '48 hours' WHERE sequence <= $1", oldN); err != nil {
		t.Fatal(err)
	}

	// 30 old rows, chunk 10: four statements (10,10,10,0).
	deleted, err := s.DeleteOlderThan(ctx, now.Add(-24*time.Hour), 10, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if deleted != oldN {
		t.Fatalf("deleted = %d, want %d", deleted, oldN)
	}
	if got := count(t, s, "SELECT count(*) FROM batches"); got != newN {
		t.Fatalf("batches left = %d, want %d", got, newN)
	}
	if got := count(t, s, "SELECT count(*) FROM edge_summaries"); got != newN*2 {
		t.Fatalf("edge rows left = %d, want %d (cascade)", got, newN*2)
	}
	if got := count(t, s, "SELECT count(*) FROM batches WHERE sequence > $1", oldN); got != newN {
		t.Fatalf("wrong batches survived")
	}

	// Nothing left to delete; idempotent.
	if deleted, err := s.DeleteOlderThan(ctx, now.Add(-24*time.Hour), 10, 0); err != nil || deleted != 0 {
		t.Fatalf("second delete: %d %v", deleted, err)
	}
	if _, err := s.DeleteOlderThan(ctx, now, 0, 0); err == nil {
		t.Fatal("chunk 0 must be rejected")
	}
}

func TestDeleteOlderThanHonorsCancel(t *testing.T) {
	t.Parallel()
	s := newStore(t, true)
	agent, _ := newAgent(t, s)
	run := newRun(t)
	for seq := int64(1); seq <= 4; seq++ {
		if _, err := s.IngestBatch(context.Background(), agent, mkBatch(agent, run, seq, time.Now())); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	// chunk 1 with a long pause: first chunk deletes, then the pause is cut short.
	deleted, err := s.DeleteOlderThan(ctx, time.Now().Add(time.Hour), 1, time.Minute)
	if !errors.Is(err, context.DeadlineExceeded) || deleted != 1 {
		t.Fatalf("deleted=%d err=%v, want 1 and DeadlineExceeded", deleted, err)
	}
}

func TestMigrateIdempotent(t *testing.T) {
	t.Parallel()
	s := newStore(t, false)
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if err := s.Migrate(ctx); err != nil {
			t.Fatalf("migrate run %d: %v", i, err)
		}
	}
	if got := count(t, s, "SELECT count(*) FROM schema_migrations"); got != 1 {
		t.Fatalf("schema_migrations rows = %d, want 1", got)
	}
	// schema_migrations and the tables live in the connection's schema.
	got := count(t, s, `SELECT count(*) FROM information_schema.tables
		WHERE table_schema = current_schema()
		  AND table_name IN ('agents','batches','edge_summaries','schema_migrations')`)
	if got != 4 {
		t.Fatalf("tables in current schema = %d, want 4", got)
	}
}

func TestMigrateConcurrent(t *testing.T) {
	t.Parallel()
	s := newStore(t, false)
	ctx := context.Background()
	const n = 8
	errs := make(chan error, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		go func() {
			<-start
			errs <- s.Migrate(ctx)
		}()
	}
	close(start)
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Errorf("concurrent migrate: %v", err)
		}
	}
	if got := count(t, s, "SELECT count(*) FROM schema_migrations"); got != 1 {
		t.Fatalf("schema_migrations rows = %d, want 1", got)
	}
}

func TestMigrateIncremental(t *testing.T) {
	t.Parallel()
	s := newStore(t, false)
	ctx := context.Background()
	fsys := fstest.MapFS{
		"001_a.up.sql":   {Data: []byte("CREATE TABLE t1 (id INT); CREATE TABLE t2 (id INT);")},
		"001_a.down.sql": {Data: []byte("DROP TABLE t1;")},
	}
	if err := migrate(ctx, s.pool, fsys); err != nil {
		t.Fatal(err)
	}
	fsys["002_b.up.sql"] = &fstest.MapFile{Data: []byte("CREATE TABLE t3 (id INT);")}
	if err := migrate(ctx, s.pool, fsys); err != nil {
		t.Fatal(err)
	}
	if got := count(t, s, "SELECT count(*) FROM schema_migrations"); got != 2 {
		t.Fatalf("schema_migrations rows = %d, want 2", got)
	}
	if got := count(t, s, "SELECT count(*) FROM t3"); got != 0 {
		t.Fatalf("t3 rows = %d", got)
	}

	// A failing migration rolls back entirely and is not recorded.
	fsys["003_c.up.sql"] = &fstest.MapFile{Data: []byte("CREATE TABLE t4 (id INT); SELECT 1/0;")}
	if err := migrate(ctx, s.pool, fsys); err == nil {
		t.Fatal("expected failing migration to error")
	}
	if got := count(t, s, "SELECT count(*) FROM schema_migrations"); got != 2 {
		t.Fatalf("failed migration was recorded")
	}
	if got := count(t, s, "SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = 't4'"); got != 0 {
		t.Fatalf("failed migration left t4 behind")
	}
}

// No database needed.
func TestLoadMigrations(t *testing.T) {
	t.Parallel()
	fsys := fstest.MapFS{
		"010_late.up.sql":    {Data: []byte("x")},
		"002_mid.up.sql":     {Data: []byte("x")},
		"002_mid.down.sql":   {Data: []byte("x")},
		"001_first.up.sql":   {Data: []byte("x")},
		"README.md":          {Data: []byte("x")},
		"001_first.down.sql": {Data: []byte("x")},
	}
	migs, err := loadMigrations(fsys)
	if err != nil {
		t.Fatal(err)
	}
	if len(migs) != 3 || migs[0].version != 1 || migs[1].version != 2 || migs[2].version != 10 {
		t.Fatalf("unexpected order: %+v", migs)
	}
	if _, err := loadMigrations(fstest.MapFS{
		"001_a.up.sql": {Data: []byte("x")}, "001_b.up.sql": {Data: []byte("x")},
	}); err == nil {
		t.Fatal("duplicate version must error")
	}
	if _, err := loadMigrations(fstest.MapFS{"abc_a.up.sql": {Data: []byte("x")}}); err == nil {
		t.Fatal("non-numeric version must error")
	}
}

// No database needed: prepare() rejects before any I/O.
func TestPrepareRange(t *testing.T) {
	t.Parallel()
	agent := "11111111-1111-4111-8111-111111111111"
	e := edge("curl", "10.0.0.5", 443, 1, 0, 0)
	e.CgroupID = math.MaxInt64 + 1
	if _, err := prepare(mkBatch(agent, agent, 1, time.Now(), e)); !errors.Is(err, store.ErrValueOutOfRange) {
		t.Fatalf("err = %v", err)
	}
	e.CgroupID = 1
	e.TGID = math.MaxInt32 + 1
	if _, err := prepare(mkBatch(agent, agent, 1, time.Now(), e)); !errors.Is(err, store.ErrValueOutOfRange) {
		t.Fatalf("err = %v", err)
	}
}
