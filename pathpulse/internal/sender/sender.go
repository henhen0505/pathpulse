// Package sender is the agent-side batch sender (senderG, ADR 0006). It POSTs
// each batch.Batch from a bounded input channel to the collector, one
// in-flight batch at a time in channel order, retrying transient failures
// with jittered exponential backoff.
//
// Shutdown design (ADR 0005/0006: no ctx.Done() in senderG). A channel
// receiver cannot observe close(in) while buffered items remain, and while
// the sender is retrying batch N it is not receiving at all. So closure of
// the input channel alone cannot bound shutdown when the collector is down.
// The owner therefore calls BeginDrain() right after closing the channel
// (Engine step 8/9). BeginDrain starts ONE drain deadline (real time,
// DrainDeadline) that cancels the sender's private run context; every HTTP
// request derives from that context, so an in-flight request is cancelled at
// the deadline. It also wakes a backoff sleep once so the current batch is
// retried immediately instead of waiting out the remaining backoff. Batches
// unsent at the deadline are counted in BatchesDrainAbandoned and discarded.
// Run returns when the channel is closed and drained.
package sender

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"pathpulse/internal/batch"
)

// Default parameters (ADR 0006: to be calibrated).
const (
	DefaultRequestTimeout = 10 * time.Second
	DefaultBackoffMin     = 1 * time.Second
	DefaultBackoffMax     = 15 * time.Second
	DefaultDrainDeadline  = 5 * time.Second
)

// maxRespSnippet bounds how much of a rejection body is logged.
const maxRespSnippet = 256

// Config configures a Sender. Zero-valued durations take the defaults.
type Config struct {
	// URL is the full ingest endpoint, e.g.
	// https://collector.example.com/api/v1/ingest. Must be https unless
	// AllowInsecureHTTP is set.
	URL string
	// Token is the bearer token. It is never logged or put in errors.
	Token string

	// RootCAs optionally replaces the system roots (dev/self-signed certs).
	RootCAs *x509.CertPool
	// TLSConfig optionally supplies a base TLS config (cloned). It must not
	// set InsecureSkipVerify.
	TLSConfig *tls.Config
	// AllowInsecureHTTP permits an http:// URL. For tests only.
	AllowInsecureHTTP bool

	RequestTimeout time.Duration
	BackoffMin     time.Duration
	BackoffMax     time.Duration
	DrainDeadline  time.Duration

	// Logger receives operational log lines; nil discards them.
	Logger *slog.Logger

	// Jitter returns a value in [0,1). Nil uses math/rand/v2. Test hook.
	Jitter func() float64
	// NewTimer starts a backoff timer. Nil uses time.NewTimer. Test hook.
	NewTimer func(d time.Duration) (fire <-chan time.Time, stop func() bool)
}

// String and GoString keep the token out of any %v / %+v / %#v dump.
func (c Config) String() string {
	return fmt.Sprintf("sender.Config{URL:%q Token:[redacted]}", c.URL)
}

// GoString implements fmt.GoStringer; see String.
func (c Config) GoString() string { return c.String() }

// Counters is a snapshot of the sender's counters.
type Counters struct {
	BatchesSent           uint64 // 204 received
	BatchesFailed         uint64 // permanent rejection (non-retryable status) or unserializable
	SenderRetries         uint64 // retry attempts made after a transient failure
	BatchesDrainAbandoned uint64 // discarded because the drain deadline fired
}

// Sender delivers batches to the collector. Create with New; call Run once.
type Sender struct {
	cfg    Config
	token  string
	client *http.Client
	log    *slog.Logger

	sent, failed, retries, abandoned atomic.Uint64

	started atomic.Bool

	// runCtx is private (not the daemon's ctx). It is cancelled only by the
	// drain deadline or when Run returns.
	runCtx    context.Context
	runCancel context.CancelFunc

	drainOnce  sync.Once
	drainCh    chan struct{} // closed by BeginDrain
	drainTimer *time.Timer

	wake <-chan struct{} // Run goroutine only: drainCh until consumed once
}

// New validates cfg and returns a Sender.
func New(cfg Config) (*Sender, error) {
	if cfg.RequestTimeout == 0 {
		cfg.RequestTimeout = DefaultRequestTimeout
	}
	if cfg.BackoffMin == 0 {
		cfg.BackoffMin = DefaultBackoffMin
	}
	if cfg.BackoffMax == 0 {
		cfg.BackoffMax = DefaultBackoffMax
	}
	if cfg.DrainDeadline == 0 {
		cfg.DrainDeadline = DefaultDrainDeadline
	}
	if cfg.RequestTimeout < 0 || cfg.BackoffMin < 0 || cfg.BackoffMax < 0 || cfg.DrainDeadline < 0 {
		return nil, errors.New("sender: durations must be positive")
	}
	if cfg.BackoffMax < cfg.BackoffMin {
		return nil, errors.New("sender: BackoffMax must be >= BackoffMin")
	}
	if err := validateURL(cfg.URL, cfg.AllowInsecureHTTP); err != nil {
		return nil, err
	}
	if err := validateToken(cfg.Token); err != nil {
		return nil, err
	}
	if cfg.TLSConfig != nil && cfg.TLSConfig.InsecureSkipVerify {
		return nil, errors.New("sender: TLSConfig.InsecureSkipVerify is not allowed; use RootCAs for dev certificates")
	}
	if cfg.Jitter == nil {
		cfg.Jitter = rand.Float64
	}
	if cfg.NewTimer == nil {
		cfg.NewTimer = func(d time.Duration) (<-chan time.Time, func() bool) {
			t := time.NewTimer(d)
			return t.C, t.Stop
		}
	}

	var tlsCfg *tls.Config
	if cfg.TLSConfig != nil {
		tlsCfg = cfg.TLSConfig.Clone()
	} else {
		tlsCfg = &tls.Config{}
	}
	if tlsCfg.MinVersion == 0 {
		tlsCfg.MinVersion = tls.VersionTLS12
	}
	if cfg.RootCAs != nil {
		tlsCfg.RootCAs = cfg.RootCAs
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg

	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s := &Sender{
		cfg:   cfg,
		token: cfg.Token,
		client: &http.Client{
			Transport: tr,
			// Never follow redirects: the bearer token must only go to the
			// configured URL, and a redirect is not a success.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		log:     log,
		drainCh: make(chan struct{}),
	}
	s.runCtx, s.runCancel = context.WithCancel(context.Background())
	return s, nil
}

func validateURL(raw string, allowHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("sender: collector URL is not a valid URL")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowHTTP {
			return errors.New("sender: collector URL must be https")
		}
	default:
		return errors.New("sender: collector URL must be https")
	}
	if u.Hostname() == "" {
		return errors.New("sender: collector URL has no host")
	}
	if u.User != nil {
		return errors.New("sender: collector URL must not contain credentials")
	}
	if u.Fragment != "" {
		return errors.New("sender: collector URL must not contain a fragment")
	}
	return nil
}

func validateToken(tok string) error {
	// The minimum length keeps log redaction (substring replace) meaningful.
	if len(tok) < 8 {
		return errors.New("sender: bearer token is empty or too short (min 8 chars)")
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] <= 0x20 || tok[i] >= 0x7f {
			return errors.New("sender: bearer token contains invalid characters")
		}
	}
	return nil
}

// Counters returns a snapshot of the counters.
func (s *Sender) Counters() Counters {
	return Counters{
		BatchesSent:           s.sent.Load(),
		BatchesFailed:         s.failed.Load(),
		SenderRetries:         s.retries.Load(),
		BatchesDrainAbandoned: s.abandoned.Load(),
	}
}

// BeginDrain starts the drain deadline. The owner of the input channel must
// call it (once is enough; later calls are no-ops) immediately after closing
// the channel. See the package comment.
func (s *Sender) BeginDrain() {
	s.drainOnce.Do(func() {
		s.drainTimer = time.AfterFunc(s.cfg.DrainDeadline, s.runCancel)
		close(s.drainCh)
	})
}

// Run sends batches from in until in is closed and drained, then returns.
// Call it at most once. It returns a non-nil error only for misuse.
func (s *Sender) Run(in <-chan batch.Batch) error {
	if in == nil {
		return errors.New("sender: nil input channel")
	}
	if !s.started.CompareAndSwap(false, true) {
		return errors.New("sender: Run called more than once")
	}
	defer s.finish()
	s.wake = s.drainCh

	for b := range in {
		if s.runCtx.Err() != nil {
			s.abandoned.Add(1)
			s.log.Warn("sender: batch abandoned at drain deadline", "sequence", b.Sequence)
			continue
		}
		s.deliver(b)
	}
	return nil
}

func (s *Sender) finish() {
	s.BeginDrain() // no-op unless the owner forgot; guarantees drainTimer is set
	s.drainTimer.Stop()
	s.runCancel()
	s.client.CloseIdleConnections()
	if n := s.abandoned.Load(); n > 0 {
		s.log.Warn("sender: exited with abandoned batches", "abandoned", n)
	}
}

// deliver sends one batch, retrying transient failures until it is accepted,
// permanently rejected, or the drain deadline fires.
func (s *Sender) deliver(b batch.Batch) {
	body, err := json.Marshal(b)
	if err != nil {
		s.failed.Add(1)
		s.log.Error("sender: batch dropped: cannot serialize", "sequence", b.Sequence, "err", s.redact(err.Error()))
		return
	}
	for attempt := 0; ; attempt++ {
		status, snippet, err := s.post(body)
		switch {
		case err == nil && status == http.StatusNoContent:
			s.sent.Add(1)
			return
		case err == nil && !retryableStatus(status):
			s.failed.Add(1)
			s.log.Error("sender: batch rejected by collector, dropped (not retried)",
				"sequence", b.Sequence, "status", status, "body", snippet)
			return
		}
		if s.runCtx.Err() != nil {
			s.abandoned.Add(1)
			s.log.Warn("sender: batch abandoned at drain deadline", "sequence", b.Sequence)
			return
		}
		wait := s.backoff(attempt)
		if err != nil {
			s.log.Warn("sender: send failed, will retry", "sequence", b.Sequence, "err", s.sanitize(err.Error()), "backoff", wait)
		} else {
			s.log.Warn("sender: collector unavailable, will retry", "sequence", b.Sequence, "status", status, "backoff", wait)
		}
		s.sleep(wait)
		if s.runCtx.Err() != nil {
			s.abandoned.Add(1)
			s.log.Warn("sender: batch abandoned at drain deadline", "sequence", b.Sequence)
			return
		}
		s.retries.Add(1)
	}
}

// retryableStatus: 429 and 5xx retry; everything else that is not 204 is
// permanent (ADR 0006: 4xx except 429 is permanent, 422 is a hard stop).
func retryableStatus(code int) bool { return code == http.StatusTooManyRequests || code >= 500 }

// post performs one request under a context derived from the drain-aware run
// context. A non-nil err means no HTTP response was obtained.
func (s *Sender) post(body []byte) (status int, snippet string, err error) {
	ctx, cancel := context.WithTimeout(s.runCtx, s.cfg.RequestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return 0, "", errors.New(s.sanitize(err.Error()))
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, "", errors.New(s.sanitize(err.Error()))
	}
	defer resp.Body.Close()
	head, _ := io.ReadAll(io.LimitReader(resp.Body, maxRespSnippet))
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // allow conn reuse
	return resp.StatusCode, s.sanitize(string(head)), nil
}

// backoff returns the jittered delay before retry number attempt+1.
func (s *Sender) backoff(attempt int) time.Duration {
	j := s.cfg.Jitter()
	if !(j >= 0) { // also catches NaN
		j = 0
	}
	if j >= 1 {
		j = 0.999999
	}
	return backoffFor(attempt, j, s.cfg.BackoffMin, s.cfg.BackoffMax)
}

// backoffFor is min*2^attempt scaled by a jitter factor in [0.75,1.25),
// clamped to [min,max].
func backoffFor(attempt int, j float64, minD, maxD time.Duration) time.Duration {
	base := float64(maxD)
	if attempt < 30 {
		if b := float64(minD) * float64(uint64(1)<<uint(attempt)); b < base {
			base = b
		}
	}
	d := time.Duration(base * (0.75 + 0.5*j))
	if d < minD {
		d = minD
	}
	if d > maxD {
		d = maxD
	}
	return d
}

// sleep waits for the backoff timer, the drain deadline, or (once per Run)
// the first BeginDrain, whichever comes first.
func (s *Sender) sleep(d time.Duration) {
	fire, stop := s.cfg.NewTimer(d)
	defer stop()
	select {
	case <-fire:
	case <-s.wake:
		s.wake = nil // retry now, once; later sleeps only end at timer or deadline
	case <-s.runCtx.Done():
	}
}

// sanitize redacts the token and reduces s to printable ASCII.
func (s *Sender) sanitize(str string) string {
	str = s.redact(str)
	var sb strings.Builder
	for i := 0; i < len(str) && sb.Len() < maxRespSnippet; i++ {
		c := str[i]
		if c < 0x20 || c > 0x7e {
			c = '?'
		}
		sb.WriteByte(c)
	}
	return sb.String()
}

func (s *Sender) redact(str string) string {
	return strings.ReplaceAll(str, s.token, "[redacted]")
}
