package main

import (
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"pathpulse/internal/aggregate"
)

func TestBuildFlatteningCheck(t *testing.T) {
	const mib = uint64(1 << 20)
	capLevel := aggregate.DefaultMaxEdges
	tol := uint64(flatteningToleranceBytes)

	pt := func(card int, rss uint64, overflow int64) cardinalityPointResult {
		return cardinalityPointResult{Cardinality: card, RSSUserspacePeakBytes: rss, DeltaEdgeCardinalityOverflow: overflow}
	}

	tests := []struct {
		name         string
		points       []cardinalityPointResult
		complete     bool
		applicable   bool
		atCap        uint64
		atHighest    uint64
		delta        int64
		within       bool
		noteContains string
	}{
		{
			name:         "no runs",
			complete:     true,
			noteContains: "comparison skipped",
		},
		{
			name:         "quick levels below cap",
			points:       []cardinalityPointResult{pt(2000, 50*mib, 0), pt(5000, 60*mib, 0)},
			complete:     true,
			atHighest:    60 * mib,
			noteContains: "not above aggregate.DefaultMaxEdges",
		},
		{
			name:         "levels above cap but none at it",
			points:       []cardinalityPointResult{pt(15000, 90*mib, 100), pt(20000, 95*mib, 200)},
			complete:     true,
			atHighest:    95 * mib,
			noteContains: "no level at exactly",
		},
		{
			name:         "cap is the highest level",
			points:       []cardinalityPointResult{pt(5000, 60*mib, 0), pt(capLevel, 80*mib, 0)},
			complete:     true,
			atHighest:    80 * mib,
			noteContains: "not above aggregate.DefaultMaxEdges",
		},
		{
			name:         "sweep died after the cap level",
			points:       []cardinalityPointResult{pt(5000, 60*mib, 0), pt(capLevel, 80*mib, 5)},
			complete:     false,
			atHighest:    80 * mib,
			noteContains: "did not complete",
		},
		{
			name:         "incomplete sweep above cap",
			points:       []cardinalityPointResult{pt(capLevel, 80*mib, 0), pt(15000, 81*mib, 9)},
			complete:     false,
			atHighest:    81 * mib,
			noteContains: "did not complete",
		},
		{
			name:         "cap never hit at highest level",
			points:       []cardinalityPointResult{pt(capLevel, 80*mib, 0), pt(20000, 81*mib, 0)},
			complete:     true,
			atHighest:    81 * mib,
			noteContains: "cap was never hit",
		},
		{
			name:       "flattens above cap",
			points:     []cardinalityPointResult{pt(5000, 60*mib, 0), pt(capLevel, 80*mib, 0), pt(15000, 81*mib, 40), pt(20000, 82*mib, 90)},
			complete:   true,
			applicable: true,
			atCap:      80 * mib,
			atHighest:  82 * mib,
			delta:      int64(2 * mib),
			within:     true,
		},
		{
			name:       "points out of order",
			points:     []cardinalityPointResult{pt(20000, 82*mib, 90), pt(capLevel, 80*mib, 0)},
			complete:   true,
			applicable: true,
			atCap:      80 * mib,
			atHighest:  82 * mib,
			delta:      int64(2 * mib),
			within:     true,
		},
		{
			name:       "growth exactly at tolerance passes",
			points:     []cardinalityPointResult{pt(capLevel, 80*mib, 0), pt(20000, 80*mib+tol, 1)},
			complete:   true,
			applicable: true,
			atCap:      80 * mib,
			atHighest:  80*mib + tol,
			delta:      int64(tol),
			within:     true,
		},
		{
			name:       "growth one byte over tolerance fails",
			points:     []cardinalityPointResult{pt(capLevel, 80*mib, 0), pt(20000, 80*mib+tol+1, 1)},
			complete:   true,
			applicable: true,
			atCap:      80 * mib,
			atHighest:  80*mib + tol + 1,
			delta:      int64(tol + 1),
			within:     false,
		},
		{
			name:       "rss shrank above cap",
			points:     []cardinalityPointResult{pt(capLevel, 80*mib, 0), pt(20000, 77*mib, 1)},
			complete:   true,
			applicable: true,
			atCap:      80 * mib,
			atHighest:  77 * mib,
			delta:      -int64(3 * mib),
			within:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := append([]cardinalityPointResult(nil), tt.points...)

			got := buildFlatteningCheck(tt.points, tt.complete)

			if got.Applicable != tt.applicable {
				t.Errorf("Applicable = %v, want %v", got.Applicable, tt.applicable)
			}
			if got.RSSAtCapBytes != tt.atCap {
				t.Errorf("RSSAtCapBytes = %d, want %d", got.RSSAtCapBytes, tt.atCap)
			}
			if got.RSSAtHighestBytes != tt.atHighest {
				t.Errorf("RSSAtHighestBytes = %d, want %d", got.RSSAtHighestBytes, tt.atHighest)
			}
			if got.DeltaBytes != tt.delta {
				t.Errorf("DeltaBytes = %d, want %d", got.DeltaBytes, tt.delta)
			}
			if got.WithinTolerance != tt.within {
				t.Errorf("WithinTolerance = %v, want %v", got.WithinTolerance, tt.within)
			}
			if got.ToleranceBytes != flatteningToleranceBytes {
				t.Errorf("ToleranceBytes = %d, want %d", got.ToleranceBytes, flatteningToleranceBytes)
			}
			if got.Note == "" {
				t.Error("Note is empty")
			}
			if tt.noteContains != "" && !strings.Contains(got.Note, tt.noteContains) {
				t.Errorf("Note = %q, want it to contain %q", got.Note, tt.noteContains)
			}
			if !reflect.DeepEqual(tt.points, before) {
				t.Errorf("input mutated: got %v, want %v", tt.points, before)
			}
		})
	}
}

func TestLowAchievedRateWarning(t *testing.T) {
	// 10000 edges / 5s window = 2000 attempts/s needed.
	tests := []struct {
		name     string
		card     int
		achieved float64
		window   float64
		warn     bool
	}{
		{"above cap, too slow", 20000, 1500, 5, true},
		{"above cap, fast enough", 20000, 2000, 5, false},
		{"at cap level is not checked", aggregate.DefaultMaxEdges, 10, 5, false},
		{"below cap is not checked", 5000, 10, 5, false},
		{"zero window", 20000, 1, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := cardinalityPointResult{Cardinality: tt.card, AchievedAttemptsPerSec: tt.achieved}
			got := lowAchievedRateWarning(p, tt.window)
			if (got != "") != tt.warn {
				t.Errorf("lowAchievedRateWarning = %q, want warning=%v", got, tt.warn)
			}
		})
	}
}

func TestBuildDestinationList(t *testing.T) {
	tests := []struct {
		name     string
		numIPs   int
		basePort int
		n        int
		want     []string
	}{
		{"zero", 4, 20000, 0, []string{}},
		{"one", 4, 20000, 1, []string{"127.0.0.1:20000"}},
		{
			// portsPerIP = 10/4 + 1 = 3: fill each IP's ports before moving on.
			name: "spread across ips", numIPs: 4, basePort: 20000, n: 10,
			want: []string{
				"127.0.0.1:20000", "127.0.0.1:20001", "127.0.0.1:20002",
				"127.0.0.2:20000", "127.0.0.2:20001", "127.0.0.2:20002",
				"127.0.0.3:20000", "127.0.0.3:20001", "127.0.0.3:20002",
				"127.0.0.4:20000",
			},
		},
		{"zero ips treated as one", 0, 30000, 3, []string{"127.0.0.1:30000", "127.0.0.1:30001", "127.0.0.1:30002"}},
		{"negative ips treated as one", -3, 30000, 2, []string{"127.0.0.1:30000", "127.0.0.1:30001"}},
		{
			// Port space runs out: the list comes back short and the caller
			// rejects any level larger than len(list).
			name: "port exhaustion returns a short list", numIPs: 2, basePort: 65534, n: 10,
			want: []string{"127.0.0.1:65534", "127.0.0.1:65535", "127.0.0.2:65534", "127.0.0.2:65535"},
		},
		{"more ips than destinations", 8, 40000, 3, []string{"127.0.0.1:40000", "127.0.0.2:40000", "127.0.0.3:40000"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := buildDestinationList(tt.numIPs, tt.basePort, tt.n)
			if got == nil {
				t.Fatal("buildDestinationList returned nil, want non-nil slice")
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("buildDestinationList(%d, %d, %d) = %v, want %v", tt.numIPs, tt.basePort, tt.n, got, tt.want)
			}
		})
	}
}

// The default cardinality-sweep invocation must produce exactly
// maxCardinality distinct, dialable loopback destinations.
func TestBuildDestinationListDefaults(t *testing.T) {
	maxCardinality := 0
	for _, c := range defaultCardinalities {
		if c > maxCardinality {
			maxCardinality = c
		}
	}
	const numIPs, basePort = 4, 20000

	got := buildDestinationList(numIPs, basePort, maxCardinality)
	if len(got) != maxCardinality {
		t.Fatalf("len = %d, want %d", len(got), maxCardinality)
	}
	seen := make(map[string]bool, len(got))
	for _, dest := range got {
		if seen[dest] {
			t.Fatalf("duplicate destination %q", dest)
		}
		seen[dest] = true

		host, portStr, err := net.SplitHostPort(dest)
		if err != nil {
			t.Fatalf("%q: %v", dest, err)
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is4() || !addr.IsLoopback() {
			t.Fatalf("%q: host is not an IPv4 loopback address (err=%v)", dest, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < basePort || port > 65535 {
			t.Fatalf("%q: port out of range [%d, 65535] (err=%v)", dest, basePort, err)
		}
	}
}

func TestDetectWindowDurationNS(t *testing.T) {
	tests := []struct {
		name    string
		reply   fakeReply
		want    uint64
		wantErr string
	}{
		{
			name:  "default 5s window",
			reply: okReply(topBody(1_000_000)),
			want:  testWindowNS,
		},
		{
			name:  "operator-chosen 2s window",
			reply: okReply(topBounds(7_000_000_000, 9_000_000_000)),
			want:  uint64(2 * time.Second),
		},
		{
			// A daemon that has observed no connection yet returns the
			// zero Window from Aggregator.Current().
			name:    "no window open yet",
			reply:   okReply(topBody(0)),
			wantErr: "unexpected window bounds",
		},
		{
			name:    "end before start",
			reply:   okReply(topBounds(10, 5)),
			wantErr: "unexpected window bounds",
		},
		{
			name:    "daemon error",
			reply:   errReply(http.StatusServiceUnavailable),
			wantErr: "status 503",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := newFakeDaemon(t, nil, script(t, "top", tt.reply))
			got, err := detectWindowDurationNS(d.srv.Client(), d.URL())
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("detectWindowDurationNS: %v", err)
			}
			if got != tt.want {
				t.Errorf("detectWindowDurationNS = %d, want %d", got, tt.want)
			}
		})
	}
}
