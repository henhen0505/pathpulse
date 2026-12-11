package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"pathpulse/internal/batch"
	"pathpulse/internal/collector"
	"pathpulse/internal/store/postgres"
)

// runCaptured runs the command line and returns its exit code and stdout.
// It swaps os.Stdout, so tests that call it must not run in parallel.
func runCaptured(t *testing.T, args ...string) (int, string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	out := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		out <- string(b)
	}()
	orig := os.Stdout
	os.Stdout = w
	code := func() int {
		defer func() { os.Stdout = orig }()
		return run(args)
	}()
	w.Close()
	return code, <-out
}

const someAgentID = "123e4567-e89b-42d3-a456-426614174000"

// Flag errors exit 2 before any database work: the DSN is unset, so a run
// that got as far as connecting would exit 1 instead.
func TestAgentCommandFlags(t *testing.T) {
	t.Setenv(dsnEnv, "")
	cases := []struct {
		args []string
		want int
	}{
		{[]string{"rotate-token"}, 2},
		{[]string{"rotate-token", "--agent-id", ""}, 2},
		{[]string{"rotate-token", "--agent-id", "not-a-uuid"}, 2},
		{[]string{"rotate-token", "--agent-id", someAgentID + "0"}, 2},
		{[]string{"rotate-token", "--agent-id", someAgentID, "extra"}, 2},
		{[]string{"rotate-token", "--id", someAgentID}, 2},
		{[]string{"rotate-token", "--agent-id", someAgentID}, 1}, // valid; fails at the missing DSN
		{[]string{"list-agents", "extra"}, 2},
		{[]string{"list-agents", "--all"}, 2},
		{[]string{"list-agents"}, 1},
	}
	for _, tc := range cases {
		code, out := runCaptured(t, tc.args...)
		if code != tc.want {
			t.Errorf("%q: exit %d, want %d", tc.args, code, tc.want)
		}
		if out != "" {
			t.Errorf("%q: wrote %q to stdout", tc.args, out)
		}
	}
}

// Integration tests below need PostgreSQL, named by PATHPULSE_TEST_DSN, and
// skip without it. Each gets its own schema, and the subcommand under test
// reaches it through PATHPULSE_COLLECTOR_DSN with search_path set.

func testDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("PATHPULSE_TEST_DSN")
	if dsn == "" {
		t.Skip("PATHPULSE_TEST_DSN not set; skipping collector command integration tests")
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

// withSearchPath adds search_path to a URL or keyword/value DSN; pgx sends
// parameters it does not know as runtime parameters.
func withSearchPath(dsn, schema string) string {
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		return dsn + sep + "search_path=" + schema
	}
	return dsn + " search_path=" + schema
}

// newSchemaStore creates a migrated private schema, points the collector's
// DSN variable at it, and returns a store on it for setup and checks.
func newSchemaStore(t *testing.T) *postgres.Store {
	t.Helper()
	dsn := testDSN(t)
	ctx := context.Background()
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	schema := "t_" + hex.EncodeToString(b)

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
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	st, err := postgres.OpenConfig(ctx, cfg)
	if err != nil {
		admin.Close(ctx)
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() {
		st.Close()
		if _, err := admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
		admin.Close(context.Background())
	})
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	t.Setenv(dsnEnv, withSearchPath(dsn, schema))
	return st
}

func newAgent(t *testing.T, st *postgres.Store, label string) (id, token string) {
	t.Helper()
	id, err := batch.NewRunID()
	if err != nil {
		t.Fatal(err)
	}
	token, err = collector.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAgent(context.Background(), id, collector.HashToken(token), label); err != nil {
		t.Fatalf("create agent: %v", err)
	}
	return id, token
}

// ingest posts one small batch through h and returns the status code.
func ingest(t *testing.T, h http.Handler, token, agentID, runID string, seq int64) int {
	t.Helper()
	start := time.Now().Add(-5 * time.Second)
	body, err := json.Marshal(batch.Batch{
		SchemaVersion: batch.SchemaVersion, AgentID: agentID, RunID: runID, Sequence: seq,
		WindowStartUTCNS: start.UnixNano(), WindowEndUTCNS: start.Add(5 * time.Second).UnixNano(),
		Edges: []batch.BatchEdge{{
			CgroupID: 1, TGID: 2, Command: "curl", DestinationAddr: "10.0.0.5",
			DestinationPort: 443, AddressFamily: 2, Attempts: 1, Established: 1,
		}},
		AgentCounters: batch.AgentCounters{"go_events_processed": 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, collector.IngestPath, bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

// tokenLine returns the value of the "token:" line of create-agent or
// rotate-token output.
func tokenLine(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(line, "token:"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func TestRotateTokenIntegration(t *testing.T) {
	st := newSchemaStore(t)
	h := collector.NewIngestHandler(st)
	id, oldToken := newAgent(t, st, "demo")
	_, otherToken := newAgent(t, st, "other")
	runID, err := batch.NewRunID()
	if err != nil {
		t.Fatal(err)
	}
	if code := ingest(t, h, oldToken, id, runID, 1); code != http.StatusNoContent {
		t.Fatalf("before rotate: status %d, want 204", code)
	}

	code, out := runCaptured(t, "rotate-token", "--agent-id", id)
	if code != 0 {
		t.Fatalf("rotate-token: exit %d", code)
	}
	newToken := tokenLine(out)
	if len(newToken) != 43 || newToken == oldToken {
		t.Fatalf("rotate-token printed token %q (output %q)", newToken, out)
	}
	if !strings.Contains(out, "agent_id: "+id+"\n") {
		t.Fatalf("rotate-token output lacks the agent id: %q", out)
	}

	if code := ingest(t, h, oldToken, id, runID, 2); code != http.StatusUnauthorized {
		t.Fatalf("old token after rotate: status %d, want 401", code)
	}
	if code := ingest(t, h, newToken, id, runID, 2); code != http.StatusNoContent {
		t.Fatalf("new token after rotate: status %d, want 204", code)
	}

	// An unknown id fails without output and changes no token.
	unknown, err := batch.NewRunID()
	if err != nil {
		t.Fatal(err)
	}
	if code, out := runCaptured(t, "rotate-token", "--agent-id", unknown); code != 1 || out != "" {
		t.Fatalf("unknown id: exit %d, stdout %q; want 1 and nothing", code, out)
	}
	if code := ingest(t, h, newToken, id, runID, 3); code != http.StatusNoContent {
		t.Fatalf("token after a failed rotate: status %d, want 204", code)
	}
	otherID, ok, err := st.AgentByTokenHash(context.Background(), collector.HashToken(otherToken))
	if err != nil || !ok || otherID == id {
		t.Fatalf("other agent's token: id=%q ok=%v err=%v", otherID, ok, err)
	}
}

// A token holder's oversized batches get 422 through the real handler and
// store nothing.
func TestIngestLimitsIntegration(t *testing.T) {
	st := newSchemaStore(t)
	h := collector.NewIngestHandler(st)
	id, token := newAgent(t, st, "demo")
	runID, err := batch.NewRunID()
	if err != nil {
		t.Fatal(err)
	}
	post := func(body string) int {
		r := httptest.NewRequest(http.MethodPost, collector.IngestPath, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	now := time.Now()
	batchJSON := func(start, end time.Time, edges string) string {
		return `{"schema_version":1,"agent_id":"` + id + `","run_id":"` + runID + `","sequence":1,` +
			`"window_start_utc_ns":` + strconv.FormatInt(start.UnixNano(), 10) +
			`,"window_end_utc_ns":` + strconv.FormatInt(end.UnixNano(), 10) +
			`,"edges":` + edges + `,"agent_counters":{}}`
	}
	edge := func(command string) string {
		return `[{"command":"` + command + `","destination_addr":"10.0.0.5","destination_port":443,"address_family":2}]`
	}
	cases := map[string]string{
		"a million empty edges": batchJSON(now.Add(-5*time.Second), now,
			"["+strings.TrimSuffix(strings.Repeat("{},", 1_000_000), ",")+"]"),
		"65-byte command": batchJSON(now.Add(-5*time.Second), now, edge(strings.Repeat("c", 65))),
		"window from 2h":  batchJSON(now.Add(-2*time.Hour), now, edge("curl")),
		"end 1h from now": batchJSON(now.Add(time.Hour), now.Add(time.Hour+5*time.Second), edge("curl")),
	}
	for name, body := range cases {
		if code := post(body); code != http.StatusUnprocessableEntity {
			t.Errorf("%s: status %d, want 422", name, code)
		}
	}
	var n int
	c, err := pgx.Connect(context.Background(), os.Getenv(dsnEnv))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	if err := c.QueryRow(context.Background(), "SELECT count(*) FROM batches").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("%d batches stored, want 0", n)
	}
	// The same batch within the limits is accepted.
	if code := post(batchJSON(now.Add(-5*time.Second), now, edge("curl"))); code != http.StatusNoContent {
		t.Fatalf("batch within the limits: status %d, want 204", code)
	}
}

func TestListAgentsIntegration(t *testing.T) {
	st := newSchemaStore(t)
	idA, _ := newAgent(t, st, "lab-vm")
	idB, _ := newAgent(t, st, "demo")

	code, out := runCaptured(t, "list-agents")
	if code != 0 {
		t.Fatalf("list-agents: exit %d", code)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "AGENT_ID") {
		t.Fatalf("want a header and two rows, got %q", out)
	}
	for _, want := range []string{idA, idB, "lab-vm", "demo"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q: %q", want, out)
		}
	}
}
