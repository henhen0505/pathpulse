//go:build linux

package main

import (
	"flag"
	"io"
	"testing"
	"time"

	"pathpulse/internal/agent"
)

func TestRingPollFlag(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		args    []string
		want    time.Duration
		wantErr bool
	}{
		{"default", nil, agent.DefaultRingPollInterval, false},
		{"zero", []string{"--ring-poll-interval", "0"}, 0, false},
		{"sub-millisecond", []string{"--ring-poll-interval", "500us"}, 0, true},
		{"min", []string{"--ring-poll-interval", "1ms"}, time.Millisecond, false},
		{"explicit default", []string{"--ring-poll-interval", "50ms"}, 50 * time.Millisecond, false},
		{"max", []string{"--ring-poll-interval", "250ms"}, 250 * time.Millisecond, false},
		{"negative", []string{"--ring-poll-interval=-1ms"}, 0, true},
		{"over max", []string{"--ring-poll-interval", "251ms"}, 0, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fs := flag.NewFlagSet("run", flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			get := ringPollFlag(fs)
			if err := fs.Parse(tc.args); err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			got, err := get()
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}
