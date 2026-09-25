package collector

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"pathpulse/internal/batch"
	"pathpulse/internal/sender"
	"pathpulse/internal/store/postgres"
)

// Tests here run the real collector.ingestHandler against a real
// PostgreSQL, named by PATHPULSE_TEST_DSN, and skip when it is unset. Each
// test gets its own schema (random name, search_path pinned, dropped in
// cleanup), mirroring internal/store/postgres/postgres_test.go's isolation.

func testDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("PATHPULSE_TEST_DSN")
	if dsn == "" {
		t.Skip("PATHPULSE_TEST_DSN not set; skipping collector integration tests")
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

// testEnv wires a migrated postgres.Store on a private schema plus a
// verification connection used only to assert on raw row counts (the
// collector package cannot reach postgres.Store's unexported pool).
type testEnv struct {
	store  *postgres.Store
	dsn    string
	schema string
}

func newIntegrationStore(t *testing.T) *testEnv {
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
		admin.Close(ctx)
		t.Fatal(err)
	}
	cfg.MaxConns = 8
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	s, err := postgres.OpenConfig(ctx, cfg)
	if err != nil {
		admin.Close(ctx)
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() {
		s.Close()
		if _, err := admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
		admin.Close(context.Background())
	})
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return &testEnv{store: s, dsn: dsn, schema: schema}
}

// conn opens a fresh connection pinned to the test schema, for verification
// queries only; the handler under test never uses it.
func (e *testEnv) conn(t *testing.T) *pgx.Conn {
	t.Helper()
	ctx := context.Background()
	c, err := pgx.Connect(ctx, e.dsn)
	if err != nil {
		t.Fatalf("verification connect: %v", err)
	}
	if _, err := c.Exec(ctx, "SET search_path TO "+e.schema); err != nil {
		c.Close(ctx)
		t.Fatalf("set search_path: %v", err)
	}
	return c
}

func (e *testEnv) count(t *testing.T, query string, args ...any) int64 {
	t.Helper()
	c := e.conn(t)
	defer c.Close(context.Background())
	var n int64
	if err := c.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatalf("count %q: %v", query, err)
	}
	return n
}

// sequencesByInsertOrder returns the sequence numbers stored for agentID in
// the order the rows were inserted (by primary key), not by sequence value.
func (e *testEnv) sequencesByInsertOrder(t *testing.T, agentID string) []int64 {
	t.Helper()
	c := e.conn(t)
	defer c.Close(context.Background())
	rows, err := c.Query(context.Background(),
		"SELECT sequence FROM batches WHERE agent_id = $1 ORDER BY id", agentID)
	if err != nil {
		t.Fatalf("query sequences: %v", err)
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var seq int64
		if err := rows.Scan(&seq); err != nil {
			t.Fatalf("scan sequence: %v", err)
		}
		out = append(out, seq)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}
	return out
}

func newAgentWithToken(t *testing.T, s *postgres.Store) (agentID, token string) {
	t.Helper()
	id, err := batch.NewRunID() // any random v4 UUID
	if err != nil {
		t.Fatal(err)
	}
	tok, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateAgent(context.Background(), id, HashToken(tok), "test"); err != nil {
		t.Fatalf("create agent: %v", err)
	}
	return id, tok
}

func mustRunID(t *testing.T) string {
	t.Helper()
	id, err := batch.NewRunID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func intEdge(cmd, addr string, port uint16, attempts, failed, retx uint64) batch.BatchEdge {
	return batch.BatchEdge{
		CgroupID: 77, TGID: 1001, Command: cmd, DestinationAddr: addr,
		DestinationPort: port, AddressFamily: 2,
		Attempts: attempts, Established: attempts - failed, Failed: failed, Retransmits: retx,
		DurationMinNS: 100, DurationMaxNS: 900, DurationSumNS: 1000, DurationCount: 2,
	}
}

func intBatch(agentID, runID string, seq int64, start time.Time, edges ...batch.BatchEdge) batch.Batch {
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

// doIngest POSTs b through h with the given bearer token, exactly as a real
// client would.
func doIngest(t *testing.T, h http.Handler, token string, b batch.Batch) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, IngestPath, bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// TestIntegrationDuplicateDelivery: the same batch POSTed twice against the
// real handler wired to the real postgres.Store must persist exactly one
// batch row and one set of edge rows, and both requests must get the ADR's
// success status (204, fresh and duplicate alike).
func TestIntegrationDuplicateDelivery(t *testing.T) {
	env := newIntegrationStore(t)
	h := NewIngestHandler(env.store)
	agentID, token := newAgentWithToken(t, env.store)

	b := intBatch(agentID, mustRunID(t), 1, time.Now(),
		intEdge("curl", "10.0.0.5", 443, 10, 1, 3),
		intEdge("curl", "10.0.0.6", 443, 4, 0, 0))

	for i := 0; i < 2; i++ {
		w := doIngest(t, h, token, b)
		if w.Code != http.StatusNoContent {
			t.Fatalf("attempt %d: status = %d, body=%q", i, w.Code, w.Body.String())
		}
	}
	if got := env.count(t, "SELECT count(*) FROM batches"); got != 1 {
		t.Fatalf("batches = %d, want 1", got)
	}
	if got := env.count(t, "SELECT count(*) FROM edge_summaries"); got != 2 {
		t.Fatalf("edge rows = %d, want 2 (no duplicate summaries)", got)
	}
}

// TestIntegrationSenderEndToEnd wires the real internal/sender to an
// httptest.NewTLSServer running the real ingest handler on the real store,
// sends several batches through sender.Run, and confirms they all land, in
// order, via a store query.
func TestIntegrationSenderEndToEnd(t *testing.T) {
	env := newIntegrationStore(t)
	h := NewIngestHandler(env.store)
	srv := httptest.NewTLSServer(h)
	defer srv.Close()

	agentID, token := newAgentWithToken(t, env.store)
	runID := mustRunID(t)

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	snd, err := sender.New(sender.Config{
		URL:     srv.URL + IngestPath,
		Token:   token,
		RootCAs: pool,
	})
	if err != nil {
		t.Fatalf("sender.New: %v", err)
	}

	const n = 5
	in := make(chan batch.Batch, n)
	done := make(chan error, 1)
	go func() { done <- snd.Run(in) }()

	now := time.Now()
	for seq := int64(1); seq <= n; seq++ {
		in <- intBatch(agentID, runID, seq, now.Add(time.Duration(seq)*time.Second),
			intEdge("curl", "10.0.0.5", 443, 1, 0, 0))
	}
	close(in)
	snd.BeginDrain()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("sender.Run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("sender did not finish within 10s")
	}

	if c := snd.Counters(); c.BatchesSent != n || c.BatchesFailed != 0 || c.BatchesDrainAbandoned != 0 {
		t.Fatalf("unexpected counters: %+v", c)
	}

	got := env.sequencesByInsertOrder(t, agentID)
	if len(got) != n {
		t.Fatalf("sequences = %v, want %d entries", got, n)
	}
	for i, seq := range got {
		if seq != int64(i+1) {
			t.Fatalf("sequences = %v, want [1..%d] in order", got, n)
		}
	}
}

// TestIntegrationRestartNewRunID: a restart with the same agent_id and a new
// run_id resets sequence to 1, which must be accepted, not deduplicated
// against the first run's batches.
func TestIntegrationRestartNewRunID(t *testing.T) {
	env := newIntegrationStore(t)
	h := NewIngestHandler(env.store)
	agentID, token := newAgentWithToken(t, env.store)

	run1 := mustRunID(t)
	b1 := intBatch(agentID, run1, 1, time.Now(), intEdge("curl", "10.0.0.5", 443, 1, 0, 0))
	if w := doIngest(t, h, token, b1); w.Code != http.StatusNoContent {
		t.Fatalf("run1 seq1: status = %d, body=%q", w.Code, w.Body.String())
	}

	run2 := mustRunID(t)
	if run2 == run1 {
		t.Fatal("run ids collided")
	}
	b2 := intBatch(agentID, run2, 1, time.Now(), intEdge("curl", "10.0.0.6", 443, 1, 0, 0))
	if w := doIngest(t, h, token, b2); w.Code != http.StatusNoContent {
		t.Fatalf("run2 seq1: status = %d, body=%q", w.Code, w.Body.String())
	}

	if got := env.count(t, "SELECT count(*) FROM batches WHERE agent_id = $1", agentID); got != 2 {
		t.Fatalf("batches = %d, want 2 (new run_id must not be deduplicated)", got)
	}
	if got := env.count(t,
		"SELECT count(*) FROM batches WHERE agent_id = $1 AND run_id = $2 AND sequence = 1",
		agentID, run2); got != 1 {
		t.Fatalf("run2 sequence 1 was not stored as a fresh batch")
	}
}

// TestIntegrationIdentityBindingForbidden: agent A's valid token with agent
// B's agent_id in the request body must get 403 and must write nothing to
// the database (ADR 0006, "Agent identity binding").
func TestIntegrationIdentityBindingForbidden(t *testing.T) {
	env := newIntegrationStore(t)
	h := NewIngestHandler(env.store)
	_, tokenA := newAgentWithToken(t, env.store)
	agentB, _ := newAgentWithToken(t, env.store)

	b := intBatch(agentB, mustRunID(t), 1, time.Now(), intEdge("curl", "10.0.0.5", 443, 1, 0, 0))
	w := doIngest(t, h, tokenA, b)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %q)", w.Code, w.Body.String())
	}
	if got := env.count(t, "SELECT count(*) FROM batches"); got != 0 {
		t.Fatalf("batches written despite identity mismatch: %d", got)
	}
	if got := env.count(t, "SELECT count(*) FROM edge_summaries"); got != 0 {
		t.Fatalf("edge rows written despite identity mismatch: %d", got)
	}
}
