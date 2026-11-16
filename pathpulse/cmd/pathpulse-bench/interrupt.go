package main

// Interrupt handling. The root context main creates is canceled by SIGINT or
// SIGTERM and carries a handle that says so. A failed run asks that handle,
// never the error chain, whether it was interrupted: a context error can come
// from a client's own timeout, and an interrupt can surface as any error.

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"sync"
)

// rootInterrupt is the handle on the root context. It is set through the
// context's value, so every context derived from the root carries it.
type rootInterrupt struct {
	ctx context.Context
	mu  sync.Mutex
	sig string
}

type rootInterruptKey struct{}

// newRootContext returns a cancelable context under parent and the function
// that interrupts it, recording the signal's name. Only canceling the context
// through interrupt, or through the returned cancel, makes the root done.
func newRootContext(parent context.Context) (ctx context.Context, interrupt func(name string), cancel context.CancelFunc) {
	inner, cancel := context.WithCancel(parent)
	h := &rootInterrupt{ctx: inner}
	ctx = context.WithValue(inner, rootInterruptKey{}, h)
	interrupt = func(name string) {
		h.mu.Lock()
		if h.sig == "" {
			h.sig = name
		}
		h.mu.Unlock()
		cancel()
	}
	return ctx, interrupt, cancel
}

// notifyRoot is the root context of the process: canceled by the given
// signals, with the first one recorded by name.
func notifyRoot(parent context.Context, sigs ...os.Signal) (context.Context, context.CancelFunc) {
	ctx, interrupt, cancel := newRootContext(parent)
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, sigs...)
	stopped := make(chan struct{})
	go func() {
		select {
		case s := <-ch:
			interrupt(s.String())
		case <-stopped:
		}
	}()
	// The registration outlives the first signal: a second one during the
	// fail path is dropped on the full channel instead of killing the process
	// through the default disposition.
	return ctx, func() {
		signal.Stop(ch)
		close(stopped)
		cancel()
	}
}

// interruptedBy reports whether the root context under ctx is done, and the
// name of the signal that did it ("" when it was canceled another way). A
// context with no root handle is never interrupted.
func interruptedBy(ctx context.Context) (sig string, interrupted bool) {
	h, ok := ctx.Value(rootInterruptKey{}).(*rootInterrupt)
	if !ok || h.ctx.Err() == nil {
		return "", false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sig, true
}

// Fail codes: why a run ended without a complete report.
const (
	// failInterrupted: the root context was done (a deliberate signal).
	failInterrupted = "interrupted"
	// failPrecheckFailed: a pre-arm check refused to let an arm start.
	failPrecheckFailed = "precheck_failed"
	// failRunError: every other fatal error.
	failRunError = "run_error"
)

// preCheckError marks an error from the checks run before an arm.
type preCheckError struct{ err error }

func (e *preCheckError) Error() string { return e.err.Error() }
func (e *preCheckError) Unwrap() error { return e.err }

// failCodeFor classifies a run's fatal error. It is interrupted if and only if
// the root context is done, whatever the error says; a wrapped pre-check error
// is precheck_failed; anything else is run_error. A deadline error is not an
// interrupt: the daemon clients carry their own timeouts.
func failCodeFor(ctx context.Context, err error) (code, sig string) {
	if sig, done := interruptedBy(ctx); done {
		return failInterrupted, sig
	}
	var pe *preCheckError
	if errors.As(err, &pe) {
		return failPrecheckFailed, ""
	}
	return failRunError, ""
}
