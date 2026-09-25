// Package enrich resolves a kernel cgroup ID (a cgroup v2 directory inode
// number, as returned by bpf_get_current_cgroup_id()) to a human-readable
// systemd unit name for the daemon's event-enrichment step.
package enrich

import (
	"sync"
	"sync/atomic"
	"time"
)

// EnrichedInfo is the resolved, human-readable view of a cgroup ID.
type EnrichedInfo struct {
	CgroupID uint64
	// SystemdUnit is the last path component of the resolved cgroup path
	// (e.g. "foo.service"), or "" if the path had no meaningful component
	// (the cgroup root) or resolution failed.
	SystemdUnit string
	// CgroupPath is the full resolved path relative to the cgroup v2 root
	// (e.g. "/system.slice/foo.service"), kept for debugging.
	CgroupPath string
}

// Enricher resolves a cgroup ID, plus the TGID the event was captured
// against, to its human-readable form. The TGID is required because the
// fast-path resolution strategy reads /proc/<tgid>/cgroup; callers have
// both fields available on every bpf.Event. ok is false when resolution
// failed; callers degrade to the raw numeric cgroup ID rather than
// fabricating a name.
type Enricher interface {
	Resolve(cgroupID uint64, tgid uint32) (info EnrichedInfo, ok bool)
}

// Resolver is the uncached resolution strategy that CachingEnricher wraps.
// Its method set matches Enricher; it is named separately to distinguish
// the raw platform-specific strategy (cgroup_linux.go's ProcCgroupResolver)
// from the caching layer built around it.
type Resolver interface {
	Resolve(cgroupID uint64, tgid uint32) (info EnrichedInfo, ok bool)
}

type cacheEntry struct {
	info      EnrichedInfo
	found     bool
	expiresAt time.Time
	seq       uint64
}

// queuedKey records the insertion order of a cache write so the oldest
// entry can be evicted without scanning the whole map. Because every entry
// shares the same TTL, insertion order and expiry order coincide.
type queuedKey struct {
	cgroupID uint64
	seq      uint64
}

// CachingEnricher wraps a Resolver with a bounded, TTL-based cache so the
// hot path (pipelineG, per ADR 0005) does not re-resolve every event, while
// still re-resolving after a cgroup ID is reused by a restarted unit.
type CachingEnricher struct {
	underlying Resolver
	ttl        time.Duration
	maxEntries int
	// clock is swapped by cgroup_test.go (same package) to control TTL
	// expiry in tests; NewCachingEnricher's public signature intentionally
	// has no clock parameter, so injection happens via the unexported field.
	clock func() time.Time

	mu      sync.Mutex
	entries map[uint64]*cacheEntry
	order   []queuedKey
	seq     uint64

	misses atomic.Uint64
}

var _ Enricher = (*CachingEnricher)(nil)

// NewCachingEnricher wraps underlying with a cache of at most maxEntries
// live entries, each valid for ttl before it must be re-resolved.
func NewCachingEnricher(underlying Resolver, ttl time.Duration, maxEntries int) *CachingEnricher {
	return &CachingEnricher{
		underlying: underlying,
		ttl:        ttl,
		maxEntries: maxEntries,
		clock:      time.Now,
		entries:    make(map[uint64]*cacheEntry),
	}
}

// Resolve returns the cached result for cgroupID if present and unexpired,
// otherwise resolves via the underlying Resolver and caches the outcome
// (including a negative one, to avoid repeatedly paying the underlying
// resolver's cost for a cgroup ID that never resolves). Every call that
// reports ok == false counts toward Misses(), whether served from a cached
// negative result or a fresh one, since it reflects one enrichment miss the
// caller must degrade to the numeric ID for.
func (c *CachingEnricher) Resolve(cgroupID uint64, tgid uint32) (EnrichedInfo, bool) {
	now := c.clock()

	c.mu.Lock()
	if entry, ok := c.entries[cgroupID]; ok && now.Before(entry.expiresAt) {
		info, found := entry.info, entry.found
		c.mu.Unlock()
		if !found {
			c.misses.Add(1)
		}
		return info, found
	}
	c.mu.Unlock()

	info, found := c.underlying.Resolve(cgroupID, tgid)

	c.mu.Lock()
	c.insertLocked(cgroupID, info, found, now)
	c.mu.Unlock()

	if !found {
		c.misses.Add(1)
	}
	return info, found
}

// Misses returns the running count of Resolve calls that failed to
// resolve, exposed by the daemon as go_enrichment_misses (ADR 0005).
func (c *CachingEnricher) Misses() uint64 {
	return c.misses.Load()
}

func (c *CachingEnricher) insertLocked(cgroupID uint64, info EnrichedInfo, found bool, now time.Time) {
	c.pruneStaleOrderLocked()
	if _, exists := c.entries[cgroupID]; !exists && len(c.entries) >= c.maxEntries {
		c.evictOldestLocked()
	}
	c.seq++
	c.entries[cgroupID] = &cacheEntry{
		info:      info,
		found:     found,
		expiresAt: now.Add(c.ttl),
		seq:       c.seq,
	}
	c.order = append(c.order, queuedKey{cgroupID: cgroupID, seq: c.seq})
}

// pruneStaleOrderLocked drops leading order entries that a later refresh of
// the same key has already superseded. Without this, a workload with
// stable cgroup cardinality (cache never reaches maxEntries, so
// evictOldestLocked is never triggered) would grow order without bound as
// entries are refreshed past their TTL indefinitely.
func (c *CachingEnricher) pruneStaleOrderLocked() {
	for len(c.order) > 0 {
		front := c.order[0]
		if entry, ok := c.entries[front.cgroupID]; ok && entry.seq == front.seq {
			return
		}
		c.order = c.order[1:]
	}
}

func (c *CachingEnricher) evictOldestLocked() {
	c.pruneStaleOrderLocked()
	if len(c.order) == 0 {
		return
	}
	front := c.order[0]
	c.order = c.order[1:]
	delete(c.entries, front.cgroupID)
}
