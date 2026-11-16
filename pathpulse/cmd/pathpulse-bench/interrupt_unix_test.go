//go:build unix

package main

import (
	"context"
	"syscall"
	"testing"
	"time"
)

// A second signal during the fail path must neither kill the process nor
// replace the recorded first signal.
func TestSecondSignalIsDropped(t *testing.T) {
	ctx, stop := notifyRoot(context.Background(), syscall.SIGUSR1, syscall.SIGUSR2)
	defer stop()

	if err := syscall.Kill(syscall.Getpid(), syscall.SIGUSR1); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the first signal did not cancel the root")
	}
	first, ok := interruptedBy(ctx)
	if !ok || first == "" {
		t.Fatalf("interruptedBy = %q, %v after the first signal", first, ok)
	}

	// With the default disposition restored, either signal would end the test
	// binary here.
	for _, sig := range []syscall.Signal{syscall.SIGUSR2, syscall.SIGUSR1} {
		if err := syscall.Kill(syscall.Getpid(), sig); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(200 * time.Millisecond)

	if got, _ := interruptedBy(ctx); got != first {
		t.Errorf("FailSignal %q after a second signal, want the first, %q", got, first)
	}
}
