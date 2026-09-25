//go:build linux

package enrich

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// DefaultCgroupRoot is the cgroup v2 unified hierarchy mount point. doctor
// already requires cgroup v2 (internal/doctor/doctor_linux.go); this package
// does not support the v1 hybrid layout.
const DefaultCgroupRoot = "/sys/fs/cgroup"

// ProcCgroupResolver implements Resolver via the two strategies from ADR
// 0005: a per-call /proc/<tgid>/cgroup read (fast, but only works while the
// originating process is still alive), falling back to a periodically
// refreshed inode->path map built by walking cgroupRoot (covers the process
// having already exited by the time enrichment runs).
type ProcCgroupResolver struct {
	cgroupRoot string

	mu    sync.RWMutex
	byIno map[uint64]string
}

var _ Resolver = (*ProcCgroupResolver)(nil)

// NewProcCgroupResolver builds a resolver rooted at cgroupRoot. An empty
// string defaults to DefaultCgroupRoot; tests override it with t.TempDir()
// to exercise the scan/match logic without root or a real cgroup fs.
func NewProcCgroupResolver(cgroupRoot string) *ProcCgroupResolver {
	if cgroupRoot == "" {
		cgroupRoot = DefaultCgroupRoot
	}
	return &ProcCgroupResolver{
		cgroupRoot: cgroupRoot,
		byIno:      make(map[uint64]string),
	}
}

// Resolve tries the fast /proc/<tgid>/cgroup path first, then the scan
// cache built by Scan/StartScanning.
func (r *ProcCgroupResolver) Resolve(cgroupID uint64, tgid uint32) (EnrichedInfo, bool) {
	if info, ok := r.resolveViaProc(cgroupID, tgid); ok {
		return info, true
	}
	return r.resolveViaScanCache(cgroupID)
}

func (r *ProcCgroupResolver) resolveViaProc(cgroupID uint64, tgid uint32) (EnrichedInfo, bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", tgid))
	if err != nil {
		return EnrichedInfo{}, false
	}
	cgroupPath, err := parseCgroupV2Path(data)
	if err != nil {
		return EnrichedInfo{}, false
	}

	fullPath := filepath.Join(r.cgroupRoot, cgroupPath)
	fi, err := os.Stat(fullPath)
	if err != nil {
		return EnrichedInfo{}, false
	}
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return EnrichedInfo{}, false
	}
	// A process can move cgroups between when the BPF event was captured
	// and when enrichment runs, so the tgid->cgroup mapping is only
	// trusted once its inode is confirmed to match the cgroup_id the
	// kernel actually recorded, not blindly assumed current.
	if stat.Ino != cgroupID {
		return EnrichedInfo{}, false
	}

	return EnrichedInfo{
		CgroupID:    cgroupID,
		SystemdUnit: unitNameFromPath(cgroupPath),
		CgroupPath:  cgroupPath,
	}, true
}

func (r *ProcCgroupResolver) resolveViaScanCache(cgroupID uint64) (EnrichedInfo, bool) {
	r.mu.RLock()
	path, ok := r.byIno[cgroupID]
	r.mu.RUnlock()
	if !ok {
		return EnrichedInfo{}, false
	}
	return EnrichedInfo{
		CgroupID:    cgroupID,
		SystemdUnit: unitNameFromPath(path),
		CgroupPath:  path,
	}, true
}

// Scan walks cgroupRoot and rebuilds the inode->path map used by the
// fallback resolution path. It is exported so callers can force an initial
// scan synchronously (e.g. before serving the first event) independent of
// StartScanning's periodic ticks.
func (r *ProcCgroupResolver) Scan() error {
	newMap := make(map[uint64]string)

	err := filepath.WalkDir(r.cgroupRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// The root itself failing (unmounted, wrong path) must
			// propagate so the caller keeps the previous good map instead
			// of replacing it with an empty one; a subtree failing deeper
			// in the walk (a unit stopping mid-scan, permission denied) is
			// non-fatal and just skipped.
			if path == r.cgroupRoot {
				return err
			}
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}
		rel, err := filepath.Rel(r.cgroupRoot, path)
		if err != nil {
			return nil
		}
		if rel == "." {
			rel = "/"
		} else {
			rel = "/" + rel
		}
		newMap[stat.Ino] = rel
		return nil
	})
	if err != nil {
		return fmt.Errorf("scan cgroup tree %s: %w", r.cgroupRoot, err)
	}

	r.mu.Lock()
	r.byIno = newMap
	r.mu.Unlock()
	return nil
}

// StartScanning runs an initial Scan, then re-scans every interval (default
// 30s per ADR 0005) until ctx is canceled. The caller starts this as its
// own goroutine (this package never spawns one itself), consistent with
// bpf.Source not driving its own read loop either.
func (r *ProcCgroupResolver) StartScanning(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}

	_ = r.Scan()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = r.Scan()
		}
	}
}

// parseCgroupV2Path extracts the path after the "0::" prefix from a
// /proc/<pid>/cgroup file's contents. Cgroup v2 (the only mode PathPulse
// supports) always has exactly one such line.
func parseCgroupV2Path(data []byte) (string, error) {
	const prefix = "0::"
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, prefix) {
			return strings.TrimPrefix(line, prefix), nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("no cgroup v2 (0::) line found")
}

// unitNameFromPath takes the last path component as a best-effort label
// when it is not shaped like a systemd unit (e.g. an unrecognized cgroup
// layout), and "" for the root cgroup ("/"), per ADR 0005.
func unitNameFromPath(path string) string {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return ""
	}
	parts := strings.Split(trimmed, "/")
	return parts[len(parts)-1]
}
