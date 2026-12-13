package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"pathpulse/internal/batch"
	"pathpulse/internal/collector"
	"pathpulse/internal/store/postgres"
)

const dashboardRole = "pathpulse_dashboard"

func TestOpenDashboardStoreUnset(t *testing.T) {
	t.Setenv(dashboardDSNEnv, "")
	var logs bytes.Buffer
	ingest := &postgres.Store{}
	got, err := openDashboardStore(context.Background(), ingest, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil || got != ingest {
		t.Fatalf("got store %p, err %v; want the ingest store %p", got, err, ingest)
	}
	if n := strings.Count(logs.String(), "level=WARN"); n != 1 || !strings.Contains(logs.String(), dashboardDSNEnv) {
		t.Errorf("want one warning naming %s, got %q", dashboardDSNEnv, logs.String())
	}
}

func TestOpenDashboardStoreBadDSN(t *testing.T) {
	t.Setenv(dashboardDSNEnv, "postgres://u:hunter2@127.0.0.1:notaport/db")
	got, err := openDashboardStore(context.Background(), &postgres.Store{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil || got != nil {
		t.Fatalf("got store %v, err %v; want an error and no store", got, err)
	}
	if !strings.Contains(err.Error(), dashboardDSNEnv) || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("error should name the variable and not the password: %v", err)
	}
}

// roleDB is a migrated database of its own with roles.sql applied. A separate
// database, not a schema, because roles.sql grants on schema public.
type roleDB struct {
	admin        *pgx.Conn // superuser, connected to the new database
	ingestDSN    string
	dashboardDSN string
}

// newRoleDB needs PostgreSQL, named by PATHPULSE_TEST_DSN, and skips without
// it. The dashboard role is server-wide: this resets its password and drops it
// at the end, so only one test may use it, on a throwaway server.
func newRoleDB(t *testing.T) roleDB {
	t.Helper()
	dsn := os.Getenv("PATHPULSE_TEST_DSN")
	if dsn == "" {
		t.Skip("PATHPULSE_TEST_DSN not set; skipping dashboard role test")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("PATHPULSE_TEST_DSN: %v", err)
	}
	if cfg.Port == 5432 {
		t.Fatal("refusing to run tests against port 5432")
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	dbname, password := "t_"+hex.EncodeToString(b[:8]), hex.EncodeToString(b[8:])
	dsnFor := func(user, pass string) string {
		return (&url.URL{
			Scheme: "postgres", User: url.UserPassword(user, pass), Path: "/" + dbname,
			RawQuery: url.Values{"host": {cfg.Host}, "port": {strconv.Itoa(int(cfg.Port))}}.Encode(),
		}).String()
	}
	db := roleDB{
		ingestDSN:    dsnFor(cfg.User, cfg.Password),
		dashboardDSN: dsnFor(dashboardRole, password),
	}

	ctx := context.Background()
	server, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("admin connect: %v", err)
	}
	t.Cleanup(func() { server.Close(ctx) })
	if _, err := server.Exec(ctx, "CREATE DATABASE "+dbname); err != nil {
		t.Fatalf("create database: %v", err)
	}
	t.Cleanup(func() {
		for _, sql := range []string{
			"DROP DATABASE " + dbname + " WITH (FORCE)",
			"DROP ROLE IF EXISTS " + dashboardRole,
		} {
			if _, err := server.Exec(ctx, sql); err != nil {
				t.Errorf("%s: %v", sql, err)
			}
		}
	})

	st, err := postgres.Open(ctx, db.ingestDSN)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if db.admin, err = pgx.Connect(ctx, db.ingestDSN); err != nil {
		t.Fatalf("admin connect to %s: %v", dbname, err)
	}
	t.Cleanup(func() { db.admin.Close(ctx) })
	applyRolesSQL(t, db.admin, map[string]string{"dash_password": password, "dbname": dbname})
	return db
}

// applyRolesSQL runs deploy/postgres/roles.sql without psql, supporting the
// two psql features it uses: :'name' variables, and \gexec, which executes
// every value a query returns. The values must need no SQL quoting.
func applyRolesSQL(t *testing.T, conn *pgx.Conn, vars map[string]string) {
	t.Helper()
	ctx := context.Background()
	raw, err := os.ReadFile("../../deploy/postgres/roles.sql")
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "--") {
			sb.WriteString(line + "\n")
		}
	}
	script := strings.ReplaceAll(sb.String(), `\gexec`, `\gexec;`)
	for name, v := range vars {
		script = strings.ReplaceAll(script, ":'"+name+"'", "'"+v+"'")
	}
	for _, stmt := range strings.Split(script, ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		run := []string{stmt}
		if query, ok := strings.CutSuffix(stmt, `\gexec`); ok {
			rows, err := conn.Query(ctx, query)
			if err != nil {
				t.Fatalf("roles.sql: %s: %v", query, err)
			}
			if run, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
				t.Fatalf("roles.sql: %s: %v", query, err)
			}
		}
		for _, sql := range run {
			if _, err := conn.Exec(ctx, sql); err != nil {
				t.Fatalf("roles.sql: %s: %v", sql, err)
			}
		}
	}
}

// writableByRole lists what the role could write in schema public: tables and
// columns it may change, sequences it may advance, and roles it could switch
// to. It asks the catalog because one failed INSERT proves little: a missing
// sequence grant also makes it fail.
func writableByRole(t *testing.T, conn *pgx.Conn, role string) []string {
	t.Helper()
	rows, err := conn.Query(context.Background(), `
SELECT oid::regclass::text FROM pg_class
WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
  AND CASE WHEN relkind = 'S' THEN has_sequence_privilege($1::regrole, oid, 'USAGE, UPDATE')
      ELSE has_table_privilege($1::regrole, oid, 'INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER')
           OR has_any_column_privilege($1::regrole, oid, 'INSERT, UPDATE') END
UNION ALL
SELECT 'member of ' || roleid::regrole::text FROM pg_auth_members WHERE member = $1::regrole`, role)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// With PATHPULSE_DASHBOARD_DSN on the role from roles.sql, the collector
// ingests and serves the page, the page really reads through that role, and
// nothing can be written through it.
func TestDashboardReadOnlyRoleIntegration(t *testing.T) {
	db := newRoleDB(t)
	ctx := context.Background()
	ingest, err := postgres.Open(ctx, db.ingestDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer ingest.Close()

	t.Setenv(dashboardDSNEnv, db.dashboardDSN)
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	id, err := batch.NewRunID()
	if err != nil {
		t.Fatal(err)
	}
	mux, dash, err := buildMux(ctx, ingest, log, id)
	if err != nil {
		t.Fatal(err)
	}
	defer dash.Close()
	if dash == ingest || logs.Len() != 0 {
		t.Fatalf("want a separate store and no warning; same store: %v, logs: %q", dash == ingest, logs.String())
	}

	token, err := collector.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := ingest.CreateAgent(ctx, id, collector.HashToken(token), "demo"); err != nil {
		t.Fatal(err)
	}
	start := time.Now().Add(-5 * time.Second)
	b := batch.Batch{
		SchemaVersion: batch.SchemaVersion, AgentID: id, RunID: id, Sequence: 1,
		WindowStartUTCNS: start.UnixNano(), WindowEndUTCNS: start.Add(5 * time.Second).UnixNano(),
		Edges: []batch.BatchEdge{{
			CgroupID: 1, TGID: 2, Command: "curl", DestinationAddr: "10.0.0.5",
			DestinationPort: 443, AddressFamily: 2, Attempts: 1, Established: 1,
		}},
	}

	post := func() int {
		body, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, collector.IngestPath, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code
	}
	page := func() (int, string) {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/agents/"+id, nil))
		return w.Code, w.Body.String()
	}
	if code := post(); code != http.StatusNoContent {
		t.Fatalf("ingest: status %d, want 204", code)
	}
	if code, body := page(); code != http.StatusOK || !strings.Contains(body, "10.0.0.5:443") {
		t.Fatalf("dashboard: status %d, want 200 with the ingested edge; body:\n%s", code, body)
	}

	if got := writableByRole(t, db.admin, dashboardRole); len(got) != 0 {
		t.Errorf("the dashboard role can write: %q", got)
	}

	// The role's read-only default rejects writes, and its grants reject them
	// even when a session turns that default off.
	const readOnly, denied = "25006", "42501" // SQLSTATEs
	writable, err := postgres.Open(ctx, db.dashboardDSN+"&default_transaction_read_only=off")
	if err != nil {
		t.Fatal(err)
	}
	defer writable.Close()
	for _, s := range []struct {
		name      string
		st        *postgres.Store
		wantWrite string
	}{
		{"default session", dash, readOnly},
		{"read-only default off", writable, denied},
	} {
		expect := func(op, want string, err error) {
			t.Helper()
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != want {
				t.Errorf("%s: %s: got error %v, want SQLSTATE %s", s.name, op, err, want)
			}
		}
		b.Sequence = 2
		_, err := s.st.IngestBatch(ctx, id, b)
		expect("insert batch", s.wantWrite, err)
		expect("insert agent", s.wantWrite, s.st.CreateAgent(ctx, b.RunID, []byte("hash"), ""))
		expect("update agent", s.wantWrite, s.st.TouchAgent(ctx, id))
		_, err = s.st.DeleteOlderThan(ctx, time.Now(), 10, 0)
		expect("delete batches", s.wantWrite, err)
		_, _, err = s.st.AgentByTokenHash(ctx, collector.HashToken(token))
		expect("read token_hash", denied, err)
	}

	// Taking the role's read grant away breaks the page and not ingest, so
	// the page is not going through the ingest role.
	if _, err := db.admin.Exec(ctx, "REVOKE SELECT ON batches FROM "+dashboardRole); err != nil {
		t.Fatal(err)
	}
	if code, _ := page(); code != http.StatusServiceUnavailable {
		t.Errorf("dashboard without its grant: status %d, want 503", code)
	}
	if code := post(); code != http.StatusNoContent {
		t.Errorf("ingest after the revoke: status %d, want 204", code)
	}
}
