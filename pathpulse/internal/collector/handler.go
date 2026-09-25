// Package collector is the HTTP ingest side of the PathPulse collector
// (ADR 0006): bearer authentication, agent identity binding, request limits,
// and the mapping from store outcomes to HTTP status codes.
package collector

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"time"

	"pathpulse/internal/batch"
	"pathpulse/internal/store"
)

// Defaults (ADR 0006: MaxBytesReader 4 MB, to be calibrated).
const (
	DefaultMaxBodyBytes = 4 << 20
	DefaultStoreTimeout = 10 * time.Second
)

// IngestPath is the route of the ingest endpoint.
const IngestPath = "/api/v1/ingest"

// Option configures the ingest handler.
type Option func(*ingestHandler)

// WithMaxBodyBytes overrides the request body limit (default 4 MB).
func WithMaxBodyBytes(n int64) Option { return func(h *ingestHandler) { h.maxBody = n } }

// WithStoreTimeout overrides the per-request database timeout (default 10s).
func WithStoreTimeout(d time.Duration) Option { return func(h *ingestHandler) { h.storeTimeout = d } }

// WithLogger sets the logger for server-side diagnostics (default discards).
// Bearer tokens and token hashes are never logged.
func WithLogger(l *slog.Logger) Option { return func(h *ingestHandler) { h.log = l } }

type ingestHandler struct {
	store        store.Store
	maxBody      int64
	storeTimeout time.Duration
	log          *slog.Logger
}

// NewIngestHandler returns the handler for POST /api/v1/ingest.
func NewIngestHandler(st store.Store, opts ...Option) http.Handler {
	h := &ingestHandler{
		store:        st,
		maxBody:      DefaultMaxBodyBytes,
		storeTimeout: DefaultStoreTimeout,
		log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	for _, o := range opts {
		o(h)
	}
	return h
}

// reply writes a short plain-text error. Bodies are fixed strings chosen
// here, never store or driver error text.
func reply(w http.ResponseWriter, status int, msg string) {
	hd := w.Header()
	hd.Set("Content-Type", "text/plain; charset=utf-8")
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, msg+"\n")
}

func (h *ingestHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		reply(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	// Authenticate before reading the body so an unauthenticated caller
	// cannot make the server read up to 4 MB.
	authCtx, cancelAuth := context.WithTimeout(r.Context(), h.storeTimeout)
	agentID, ok, err := authenticate(authCtx, h.store, r)
	cancelAuth()
	if err != nil {
		h.log.Error("ingest: token lookup failed", "err", err)
		reply(w, http.StatusServiceUnavailable, "temporarily unavailable")
		return
	}
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="pathpulse"`)
		reply(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	if !isJSONContentType(r.Header.Get("Content-Type")) {
		reply(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if r.ContentLength > h.maxBody {
		reply(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}

	body := http.MaxBytesReader(w, r.Body, h.maxBody)
	var b batch.Batch
	dec := json.NewDecoder(body)
	if err := dec.Decode(&b); err != nil {
		h.decodeError(w, err)
		return
	}
	// Exactly one JSON value: anything after it (other than whitespace) is
	// malformed. Reading here also surfaces an oversize tail as 413.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			reply(w, http.StatusBadRequest, "trailing data after JSON body")
			return
		}
		h.decodeError(w, err)
		return
	}

	if err := b.Validate(); err != nil {
		// Validate messages are fixed text plus numbers; safe to return.
		reply(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if !sameAgentID(b.AgentID, agentID) {
		reply(w, http.StatusForbidden, "agent_id does not match credentials")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), h.storeTimeout)
	defer cancel()
	// agentID is the token-derived id; the store never sees b.AgentID.
	dup, err := h.store.IngestBatch(ctx, agentID, b)
	switch {
	case err == nil:
		h.log.Debug("ingest: accepted", "agent", agentID, "run", b.RunID, "sequence", b.Sequence, "duplicate", dup)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent) // fresh and duplicate alike
	case errors.Is(err, store.ErrValueOutOfRange):
		reply(w, http.StatusUnprocessableEntity, "a value is out of range")
	case errors.Is(err, store.ErrInvalidBatch):
		reply(w, http.StatusUnprocessableEntity, "batch contains an unstorable value")
	case errors.Is(err, store.ErrUnknownAgent):
		reply(w, http.StatusUnauthorized, "unauthorized")
	default:
		h.log.Error("ingest: store failed", "agent", agentID, "sequence", b.Sequence, "err", err)
		reply(w, http.StatusServiceUnavailable, "temporarily unavailable")
	}
}

// decodeError maps a JSON decode failure to a status: 413 when the size
// limit tripped, 422 for well-formed JSON with a wrong type or an
// unrepresentable value (e.g. a port that does not fit uint16), else 400.
func (h *ingestHandler) decodeError(w http.ResponseWriter, err error) {
	var tooBig *http.MaxBytesError
	var typeErr *json.UnmarshalTypeError
	switch {
	case errors.As(err, &tooBig):
		reply(w, http.StatusRequestEntityTooLarge, "request body too large")
	case errors.As(err, &typeErr):
		reply(w, http.StatusUnprocessableEntity, "invalid value for field "+sanitizeField(typeErr.Field))
	default:
		reply(w, http.StatusBadRequest, "malformed JSON body")
	}
}

// sanitizeField keeps only characters safe to echo from a JSON field path.
func sanitizeField(f string) string {
	out := make([]byte, 0, len(f))
	for i := 0; i < len(f) && len(out) < 64; i++ {
		c := f[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' {
			out = append(out, c)
		}
	}
	return string(out)
}

func isJSONContentType(v string) bool {
	mt, _, err := mime.ParseMediaType(v)
	return err == nil && mt == "application/json"
}
