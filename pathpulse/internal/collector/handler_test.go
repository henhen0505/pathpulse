package collector

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"pathpulse/internal/batch"
	"pathpulse/internal/store"
)

const (
	testAgentID = "11111111-1111-4111-8111-111111111111"
	otherAgent  = "22222222-2222-4222-8222-222222222222"
	testRunID   = "33333333-3333-4333-8333-333333333333"
	testToken   = "test-token-abcdefghijklmnopqrstuvwxyz0123456789"
)

// fakeStore implements store.Store. Only AgentByTokenHash and IngestBatch do
// anything; the rest satisfy the interface.
type fakeStore struct {
	mu sync.Mutex

	agents    map[string]string // hex(token hash) -> agent id
	lookupErr error

	ingestDup bool
	ingestErr error

	ingestCalls  int
	lastAgentID  string
	lastBatch    batch.Batch
	lastCtxHasDL bool
	lookupHashes [][]byte
}

func newFake() *fakeStore {
	return &fakeStore{agents: map[string]string{hex.EncodeToString(HashToken(testToken)): testAgentID}}
}

func (f *fakeStore) AgentByTokenHash(ctx context.Context, h []byte) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookupHashes = append(f.lookupHashes, append([]byte(nil), h...))
	if f.lookupErr != nil {
		return "", false, f.lookupErr
	}
	id, ok := f.agents[hex.EncodeToString(h)]
	return id, ok, nil
}

func (f *fakeStore) IngestBatch(ctx context.Context, agentID string, b batch.Batch) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ingestCalls++
	f.lastAgentID = agentID
	f.lastBatch = b
	_, f.lastCtxHasDL = ctx.Deadline()
	return f.ingestDup, f.ingestErr
}

func (f *fakeStore) TouchAgent(context.Context, string) error { return nil }
func (f *fakeStore) ListAgents(context.Context) ([]store.AgentInfo, error) {
	return nil, nil
}
func (f *fakeStore) QueryEdgeSummaries(context.Context, string, time.Time, int) ([]store.EdgeSummary, error) {
	return nil, nil
}
func (f *fakeStore) DeleteOlderThan(context.Context, time.Time, int, time.Duration) (int64, error) {
	return 0, nil
}

func goodBatch() batch.Batch {
	start := time.Now().UnixNano()
	return batch.Batch{
		SchemaVersion:    batch.SchemaVersion,
		AgentID:          testAgentID,
		RunID:            testRunID,
		Sequence:         1,
		WindowStartUTCNS: start,
		WindowEndUTCNS:   start + 5e9,
		Edges: []batch.BatchEdge{{
			CgroupID: 1, TGID: 2, Command: "curl", DestinationAddr: "10.0.0.5",
			DestinationPort: 443, AddressFamily: 2, Attempts: 3, Established: 2, Failed: 1,
		}},
		AgentCounters: batch.AgentCounters{"go_events_processed": 5},
	}
}

func post(t *testing.T, h http.Handler, body []byte, mut func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, IngestPath, bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+testToken)
	r.Header.Set("Content-Type", "application/json")
	if mut != nil {
		mut(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestStatusCodes(t *testing.T) {
	sqlErr := errors.New(`ERROR: syntax error at or near "SELECT * FROM agents WHERE token_hash = $1" (SQLSTATE 42601)`)

	cases := []struct {
		name       string
		setup      func(f *fakeStore)
		body       func() []byte
		mut        func(*http.Request)
		want       int
		wantIngest int
	}{
		{name: "fresh 204", want: 204, wantIngest: 1},
		{name: "duplicate 204", setup: func(f *fakeStore) { f.ingestDup = true }, want: 204, wantIngest: 1},
		{name: "uppercase agent id matches", body: func() []byte {
			b := goodBatch()
			b.AgentID = strings.ToUpper(b.AgentID)
			return marshal(t, b)
		}, want: 204, wantIngest: 1},
		{name: "401 no header", mut: func(r *http.Request) { r.Header.Del("Authorization") }, want: 401},
		{name: "401 wrong token", mut: func(r *http.Request) { r.Header.Set("Authorization", "Bearer nope-nope-nope") }, want: 401},
		{name: "401 wrong scheme", mut: func(r *http.Request) { r.Header.Set("Authorization", "Basic "+testToken) }, want: 401},
		{name: "401 empty bearer", mut: func(r *http.Request) { r.Header.Set("Authorization", "Bearer ") }, want: 401},
		{name: "401 two headers", mut: func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+testToken) }, want: 401},
		{name: "401 store says unknown agent", setup: func(f *fakeStore) { f.ingestErr = store.ErrUnknownAgent }, want: 401, wantIngest: 1},
		{name: "403 agent id mismatch", body: func() []byte {
			b := goodBatch()
			b.AgentID = otherAgent
			return marshal(t, b)
		}, want: 403},
		{name: "405 GET", mut: func(r *http.Request) { r.Method = http.MethodGet }, want: 405},
		{name: "405 PUT", mut: func(r *http.Request) { r.Method = http.MethodPut }, want: 405},
		{name: "413 oversize body", body: func() []byte {
			b := goodBatch()
			b.Edges[0].Command = strings.Repeat("a", DefaultMaxBodyBytes+10)
			return marshal(t, b)
		}, want: 413},
		{name: "413 oversize chunked", body: func() []byte {
			b := goodBatch()
			b.Edges[0].Command = strings.Repeat("a", DefaultMaxBodyBytes+10)
			return marshal(t, b)
		}, mut: func(r *http.Request) { r.ContentLength = -1 }, want: 413},
		{name: "415 wrong content type", mut: func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, want: 415},
		{name: "content type with charset ok", mut: func(r *http.Request) {
			r.Header.Set("Content-Type", "application/json; charset=utf-8")
		}, want: 204, wantIngest: 1},
		{name: "400 malformed json", body: func() []byte { return []byte(`{"schema_version":`) }, want: 400},
		{name: "400 trailing data", body: func() []byte { return append(marshal(t, goodBatch()), []byte(` {}`)...) }, want: 400},
		{name: "422 port overflows uint16", body: func() []byte {
			return bytes.Replace(marshal(t, goodBatch()), []byte(`"destination_port":443`), []byte(`"destination_port":70000`), 1)
		}, want: 422},
		{name: "422 invalid batch", body: func() []byte {
			b := goodBatch()
			b.Sequence = 0
			return marshal(t, b)
		}, want: 422},
		{name: "422 bad run id", body: func() []byte {
			b := goodBatch()
			b.RunID = "not-a-uuid"
			return marshal(t, b)
		}, want: 422},
		{name: "422 unsupported schema_version", body: func() []byte {
			b := goodBatch()
			b.SchemaVersion = 2
			return marshal(t, b)
		}, want: 422},
		{name: "422 value out of range", setup: func(f *fakeStore) { f.ingestErr = fmt.Errorf("%w: attempts", store.ErrValueOutOfRange) }, want: 422, wantIngest: 1},
		{name: "422 invalid batch from store", setup: func(f *fakeStore) { f.ingestErr = fmt.Errorf("%w: NUL in command", store.ErrInvalidBatch) }, want: 422, wantIngest: 1},
		{name: "503 store error", setup: func(f *fakeStore) { f.ingestErr = sqlErr }, want: 503, wantIngest: 1},
		{name: "503 lookup error", setup: func(f *fakeStore) { f.lookupErr = sqlErr }, want: 503},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			if tc.setup != nil {
				tc.setup(f)
			}
			h := NewIngestHandler(f)
			body := marshal(t, goodBatch())
			if tc.body != nil {
				body = tc.body()
			}
			w := post(t, h, body, tc.mut)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d (body %q)", w.Code, tc.want, w.Body.String())
			}
			if f.ingestCalls != tc.wantIngest {
				t.Errorf("IngestBatch calls = %d, want %d", f.ingestCalls, tc.wantIngest)
			}
			if w.Code == 204 {
				if w.Body.Len() != 0 {
					t.Errorf("204 has a body: %q", w.Body.String())
				}
				return
			}
			out := w.Body.String()
			if w.Code != 405 || true {
				low := strings.ToLower(out)
				for _, bad := range []string{
					"select", "sqlstate", "syntax error", "token_hash", "agents", "goroutine",
					testToken, hex.EncodeToString(HashToken(testToken)),
				} {
					if strings.Contains(low, strings.ToLower(bad)) {
						t.Errorf("error body leaks %q: %q", bad, out)
					}
				}
			}
			if len(out) > 200 {
				t.Errorf("error body unexpectedly long (%d bytes)", len(out))
			}
			if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
				t.Errorf("Content-Type = %q", ct)
			}
		})
	}
}

func TestMethodNotAllowedSetsAllow(t *testing.T) {
	w := post(t, NewIngestHandler(newFake()), nil, func(r *http.Request) { r.Method = http.MethodGet })
	if got := w.Header().Get("Allow"); got != "POST" {
		t.Errorf("Allow = %q", got)
	}
}

func TestUnauthenticatedDoesNotReadBody(t *testing.T) {
	f := newFake()
	r := &countingReader{}
	req := httptest.NewRequest(http.MethodPost, IngestPath, r)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	NewIngestHandler(f).ServeHTTP(w, req)
	if w.Code != 401 {
		t.Fatalf("status = %d", w.Code)
	}
	if r.n != 0 {
		t.Errorf("body was read %d times before authentication", r.n)
	}
}

type countingReader struct{ n int }

func (c *countingReader) Read([]byte) (int, error) { c.n++; return 0, io.EOF }

func TestServerDerivedAgentIDAndTimeout(t *testing.T) {
	f := newFake()
	b := goodBatch()
	b.AgentID = strings.ToUpper(testAgentID)
	w := post(t, NewIngestHandler(f), marshal(t, b), nil)
	if w.Code != 204 {
		t.Fatalf("status = %d", w.Code)
	}
	if f.lastAgentID != testAgentID {
		t.Errorf("store got agent id %q, want the token-derived %q", f.lastAgentID, testAgentID)
	}
	if !f.lastCtxHasDL {
		t.Error("store call has no deadline")
	}
	if want := HashToken(testToken); !bytes.Equal(f.lookupHashes[0], want) {
		t.Error("lookup used a hash other than SHA-256(token)")
	}
}

func TestSmallBodyLimitOption(t *testing.T) {
	w := post(t, NewIngestHandler(newFake(), WithMaxBodyBytes(64)), marshal(t, goodBatch()), nil)
	if w.Code != 413 {
		t.Fatalf("status = %d, want 413", w.Code)
	}
}

func TestNewTokenAndHash(t *testing.T) {
	a, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewToken()
	if a == b {
		t.Error("two tokens are equal")
	}
	if len(a) != 43 {
		t.Errorf("token length = %d, want 43", len(a))
	}
	if strings.ContainsAny(a, "+/=") {
		t.Errorf("token is not URL-safe: %q", a)
	}
	if h := HashToken(a); len(h) != 32 || !bytes.Equal(h, HashToken(a)) {
		t.Errorf("bad hash")
	}
	if !sameAgentID(testAgentID, strings.ToUpper(testAgentID)) || sameAgentID(testAgentID, otherAgent) {
		t.Error("sameAgentID wrong")
	}
}
