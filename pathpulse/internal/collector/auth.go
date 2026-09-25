package collector

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"

	"pathpulse/internal/store"
)

// maxTokenLen bounds how much of the Authorization header is hashed. Real
// tokens are 43 characters (32 random bytes, base64url).
const maxTokenLen = 512

// HashToken returns the SHA-256 of token, the value stored in agents.token_hash.
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// NewToken returns a fresh bearer token: 32 random bytes, base64url without
// padding (43 characters). The caller stores HashToken(token) and hands the
// token to the agent once; it cannot be recovered afterwards.
func NewToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("collector: generating token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// bearerToken extracts the token from "Authorization: Bearer <token>". The
// scheme is matched case-insensitively (RFC 7235). Exactly one header value,
// a single non-empty token with no whitespace, is accepted.
func bearerToken(r *http.Request) (string, bool) {
	vals := r.Header.Values("Authorization")
	if len(vals) != 1 {
		return "", false
	}
	scheme, tok, ok := strings.Cut(vals[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	if tok == "" || len(tok) > maxTokenLen {
		return "", false
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] <= 0x20 || tok[i] >= 0x7f {
			return "", false
		}
	}
	return tok, true
}

// authenticate resolves the request's bearer token to the agent id via the
// store. ok is false for a missing, malformed, or unknown token (HTTP 401).
// A non-nil err is a store failure (HTTP 503).
//
// There is deliberately no Go-side constant-time compare of the token hash
// here: the lookup is a database equality query on the hash, so this process
// never holds two hashes to compare, and a Go-side ConstantTimeCompare
// against the value the database just matched on would be vacuous. The hash
// is of a 256-bit random token, so index-lookup timing leaks nothing useful.
// The constant-time compare that IS meaningful in this process is the
// agent-id binding check (sameAgentID).
func authenticate(ctx context.Context, st store.Store, r *http.Request) (agentID string, ok bool, err error) {
	tok, present := bearerToken(r)
	if !present {
		return "", false, nil
	}
	return st.AgentByTokenHash(ctx, HashToken(tok))
}

// sameAgentID reports whether two UUID strings are equal, ignoring case, in
// constant time (ADR 0006: identity binding uses crypto/subtle).
func sameAgentID(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(strings.ToLower(a)), []byte(strings.ToLower(b))) == 1
}
