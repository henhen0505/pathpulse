package main

import (
	"strings"
	"testing"
)

func TestNormalizeTarget(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string
		wantErr string
	}{
		{name: "numeric", in: "127.0.0.1:9000", want: "127.0.0.1:9000"},
		{name: "localhost", in: "localhost:9000", want: "127.0.0.1:9000"},
		{name: "other address", in: "10.1.2.3:443", want: "10.1.2.3:443"},
		{name: "bad port text", in: "127.0.0.1:http-nope", wantErr: "--target"},
		{name: "port out of range", in: "127.0.0.1:70000", wantErr: "--target"},
		{name: "port zero", in: "127.0.0.1:0", wantErr: "port must be"},
		{name: "no port", in: "127.0.0.1", wantErr: "--target"},
		{name: "ipv6 literal", in: "[::1]:9000", wantErr: "--target"},
		{name: "unresolvable", in: "no-such-host.invalid:9000", wantErr: "--target"},
		{name: "empty host", in: ":9000", wantErr: "no destination address"},
		{name: "unspecified", in: "0.0.0.0:9000", wantErr: "no destination address"},
		{name: "empty", in: "", wantErr: "--target"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := normalizeTarget(tt.in)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("normalizeTarget(%q) = %q, %v; want error containing %q", tt.in, got, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("normalizeTarget(%q): %v", tt.in, err)
			}
			if got != tt.want {
				t.Errorf("normalizeTarget(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestRejectDaemonTarget(t *testing.T) {
	tests := []struct {
		name    string
		target  string
		daemon  string
		wantErr bool
	}{
		{"same address", "127.0.0.1:7780", "http://127.0.0.1:7780", true},
		{"same after normalizing the host name", "127.0.0.1:7780", "http://localhost:7780/", true},
		{"other port", "127.0.0.1:9000", "http://127.0.0.1:7780", false},
		{"other host", "127.0.0.2:7780", "http://127.0.0.1:7780", false},
		{"daemon url without port", "127.0.0.1:80", "http://127.0.0.1", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := rejectDaemonTarget(tt.target, tt.daemon)
			if (err != nil) != tt.wantErr {
				t.Errorf("rejectDaemonTarget(%q, %q) = %v, wantErr %v", tt.target, tt.daemon, err, tt.wantErr)
			}
		})
	}
}

func TestDaemonEndpoint(t *testing.T) {
	for _, tt := range []struct {
		base, want string
	}{
		{"http://127.0.0.1:7780", "127.0.0.1:7780"},
		{"http://127.0.0.1:7780/", "127.0.0.1:7780"},
		{"http://127.0.0.1", "127.0.0.1:80"},
		{"http://localhost:7780", ""},
		{"http://[::1]:7780", ""},
		{"127.0.0.1:7780", ""},
		{"", ""},
	} {
		if got := daemonEndpoint(tt.base); got != tt.want {
			t.Errorf("daemonEndpoint(%q) = %q, want %q", tt.base, got, tt.want)
		}
	}
}
