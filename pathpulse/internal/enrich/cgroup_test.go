package enrich

import (
	"testing"
	"time"
)

type canned struct {
	info  EnrichedInfo
	found bool
}

type fakeResolver struct {
	results map[uint64]canned
	calls   map[uint64]int
}

func newFakeResolver() *fakeResolver {
	return &fakeResolver{
		results: make(map[uint64]canned),
		calls:   make(map[uint64]int),
	}
}

func (f *fakeResolver) Resolve(cgroupID uint64, tgid uint32) (EnrichedInfo, bool) {
	f.calls[cgroupID]++
	c := f.results[cgroupID]
	return c.info, c.found
}

func fakeClock(start time.Time) (func() time.Time, *time.Time) {
	current := start
	return func() time.Time { return current }, &current
}

func TestCachingEnricherCacheHitAvoidsReresolve(t *testing.T) {
	resolver := newFakeResolver()
	resolver.results[1] = canned{info: EnrichedInfo{CgroupID: 1, SystemdUnit: "foo.service"}, found: true}

	c := NewCachingEnricher(resolver, time.Minute, 10)

	info, ok := c.Resolve(1, 100)
	if !ok || info.SystemdUnit != "foo.service" {
		t.Fatalf("Resolve() = %+v, %v; want foo.service, true", info, ok)
	}
	info, ok = c.Resolve(1, 100)
	if !ok || info.SystemdUnit != "foo.service" {
		t.Fatalf("second Resolve() = %+v, %v; want foo.service, true", info, ok)
	}

	if got := resolver.calls[1]; got != 1 {
		t.Errorf("underlying calls = %d, want 1 (second Resolve should hit cache)", got)
	}
}

func TestCachingEnricherTTLExpiry(t *testing.T) {
	resolver := newFakeResolver()
	resolver.results[1] = canned{info: EnrichedInfo{CgroupID: 1, SystemdUnit: "foo.service"}, found: true}

	c := NewCachingEnricher(resolver, 10*time.Second, 10)
	clock, set := fakeClock(time.Unix(0, 0))
	c.clock = clock

	if _, ok := c.Resolve(1, 100); !ok {
		t.Fatal("expected first Resolve to succeed")
	}
	if got := resolver.calls[1]; got != 1 {
		t.Fatalf("underlying calls = %d, want 1", got)
	}

	*set = set.Add(5 * time.Second)
	if _, ok := c.Resolve(1, 100); !ok {
		t.Fatal("expected Resolve within TTL to succeed")
	}
	if got := resolver.calls[1]; got != 1 {
		t.Errorf("underlying calls after within-TTL Resolve = %d, want 1 (still cached)", got)
	}

	*set = set.Add(10 * time.Second)
	if _, ok := c.Resolve(1, 100); !ok {
		t.Fatal("expected Resolve after TTL expiry to succeed")
	}
	if got := resolver.calls[1]; got != 2 {
		t.Errorf("underlying calls after TTL expiry = %d, want 2 (re-resolved)", got)
	}
}

func TestCachingEnricherMaxEntriesEviction(t *testing.T) {
	resolver := newFakeResolver()
	for id := uint64(1); id <= 3; id++ {
		resolver.results[id] = canned{info: EnrichedInfo{CgroupID: id}, found: true}
	}

	c := NewCachingEnricher(resolver, time.Minute, 2)

	c.Resolve(1, 100)
	c.Resolve(2, 100)
	c.Resolve(3, 100) // evicts key 1, the oldest insertion

	if got := resolver.calls[3]; got != 1 {
		t.Fatalf("underlying calls for key 3 = %d, want 1", got)
	}

	c.Resolve(2, 100)
	if got := resolver.calls[2]; got != 1 {
		t.Errorf("underlying calls for key 2 = %d, want 1 (should still be cached)", got)
	}

	c.Resolve(1, 100)
	if got := resolver.calls[1]; got != 2 {
		t.Errorf("underlying calls for key 1 = %d, want 2 (evicted, must re-resolve)", got)
	}
}

func TestCachingEnricherMissCounting(t *testing.T) {
	resolver := newFakeResolver() // no canned results: every id reports not found

	c := NewCachingEnricher(resolver, time.Minute, 10)

	if _, ok := c.Resolve(1, 100); ok {
		t.Fatal("expected Resolve to report failure for an unresolvable id")
	}
	if _, ok := c.Resolve(1, 100); ok {
		t.Fatal("expected repeated Resolve to keep reporting failure")
	}

	if got := c.Misses(); got != 2 {
		t.Errorf("Misses() = %d, want 2", got)
	}
	if got := resolver.calls[1]; got != 1 {
		t.Errorf("underlying calls = %d, want 1 (negative result should be cached too)", got)
	}
}

func TestCachingEnricherHitDoesNotCountAsMiss(t *testing.T) {
	resolver := newFakeResolver()
	resolver.results[1] = canned{info: EnrichedInfo{CgroupID: 1, SystemdUnit: "foo.service"}, found: true}

	c := NewCachingEnricher(resolver, time.Minute, 10)
	c.Resolve(1, 100)
	c.Resolve(1, 100)

	if got := c.Misses(); got != 0 {
		t.Errorf("Misses() = %d, want 0", got)
	}
}
