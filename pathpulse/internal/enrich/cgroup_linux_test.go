//go:build linux

package enrich

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestParseCgroupV2Path(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    string
		wantErr bool
	}{
		{"systemd service", "0::/system.slice/foo.service\n", "/system.slice/foo.service", false},
		{"nested user scope", "0::/user.slice/user-1000.slice/session-1.scope\n", "/user.slice/user-1000.slice/session-1.scope", false},
		{"root cgroup", "0::/\n", "/", false},
		{"no trailing newline", "0::/system.slice/foo.service", "/system.slice/foo.service", false},
		{"missing 0:: line", "1:name=systemd:/system.slice/foo.service\n", "", true},
		{"empty file", "", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseCgroupV2Path([]byte(tt.content))
			if (err != nil) != tt.wantErr {
				t.Fatalf("parseCgroupV2Path(%q) error = %v, wantErr %v", tt.content, err, tt.wantErr)
			}
			if err == nil && got != tt.want {
				t.Errorf("parseCgroupV2Path(%q) = %q, want %q", tt.content, got, tt.want)
			}
		})
	}
}

func TestUnitNameFromPath(t *testing.T) {
	tests := []struct {
		path string
		want string
	}{
		{"/system.slice/foo.service", "foo.service"},
		{"/user.slice/user-1000.slice/session-1.scope", "session-1.scope"},
		{"/", ""},
		{"", ""},
		{"/unrecognized", "unrecognized"},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			if got := unitNameFromPath(tt.path); got != tt.want {
				t.Errorf("unitNameFromPath(%q) = %q, want %q", tt.path, got, tt.want)
			}
		})
	}
}

// nonexistentTgid is never a valid /proc pid, so resolveViaProc always fails
// and Resolve exercises the fallback scan-cache path, the same fallback
// the daemon relies on once the originating process has already exited.
const nonexistentTgid = uint32(math.MaxUint32)

func inodeOf(t *testing.T, path string) uint64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("stat %s: not a syscall.Stat_t", path)
	}
	return stat.Ino
}

func TestScanAndResolveFallback(t *testing.T) {
	root := t.TempDir()
	dirs := []string{
		"system.slice/foo.service",
		"system.slice/bar.service",
		"user.slice/user-1000.slice/session-1.scope",
	}
	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatalf("MkdirAll(%s): %v", d, err)
		}
	}

	r := NewProcCgroupResolver(root)
	if err := r.Scan(); err != nil {
		t.Fatalf("Scan() error = %v", err)
	}

	fooIno := inodeOf(t, filepath.Join(root, "system.slice/foo.service"))
	info, ok := r.Resolve(fooIno, nonexistentTgid)
	if !ok {
		t.Fatal("expected foo.service to resolve via scan cache")
	}
	if info.SystemdUnit != "foo.service" {
		t.Errorf("SystemdUnit = %q, want foo.service", info.SystemdUnit)
	}
	if info.CgroupPath != "/system.slice/foo.service" {
		t.Errorf("CgroupPath = %q, want /system.slice/foo.service", info.CgroupPath)
	}
	if info.CgroupID != fooIno {
		t.Errorf("CgroupID = %d, want %d", info.CgroupID, fooIno)
	}

	sessionIno := inodeOf(t, filepath.Join(root, "user.slice/user-1000.slice/session-1.scope"))
	info, ok = r.Resolve(sessionIno, nonexistentTgid)
	if !ok {
		t.Fatal("expected session-1.scope to resolve via scan cache")
	}
	if info.SystemdUnit != "session-1.scope" {
		t.Errorf("SystemdUnit = %q, want session-1.scope", info.SystemdUnit)
	}

	if _, ok := r.Resolve(999999999, nonexistentTgid); ok {
		t.Error("expected an unknown inode to fail to resolve")
	}
}

func TestScanRootCgroup(t *testing.T) {
	root := t.TempDir()

	r := NewProcCgroupResolver(root)
	if err := r.Scan(); err != nil {
		t.Fatalf("Scan() error = %v", err)
	}

	rootIno := inodeOf(t, root)
	info, ok := r.Resolve(rootIno, nonexistentTgid)
	if !ok {
		t.Fatal("expected the cgroup root itself to resolve via scan cache")
	}
	if info.SystemdUnit != "" {
		t.Errorf("SystemdUnit = %q, want empty for the cgroup root", info.SystemdUnit)
	}
	if info.CgroupPath != "/" {
		t.Errorf("CgroupPath = %q, want /", info.CgroupPath)
	}
}

func TestScanPreservesPreviousMapOnFailure(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "system.slice/foo.service"), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	r := NewProcCgroupResolver(root)
	if err := r.Scan(); err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	fooIno := inodeOf(t, filepath.Join(root, "system.slice/foo.service"))

	r.cgroupRoot = filepath.Join(root, "does-not-exist")
	if err := r.Scan(); err == nil {
		t.Fatal("expected Scan() against a missing root to return an error")
	}

	if _, ok := r.Resolve(fooIno, nonexistentTgid); !ok {
		t.Error("expected the previous successful scan's data to survive a failed re-scan")
	}
}

func TestStartScanningRunsInitialScanAndStopsOnCancel(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "system.slice/foo.service"), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	fooIno := inodeOf(t, filepath.Join(root, "system.slice/foo.service"))

	r := NewProcCgroupResolver(root)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		r.StartScanning(ctx, time.Hour) // long interval: only the initial scan should matter here
		close(done)
	}()

	// The initial scan runs inside the goroutine above, concurrently with
	// this test; poll instead of asserting immediately to avoid a race
	// against its completion.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, ok := r.Resolve(fooIno, nonexistentTgid); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("StartScanning's initial scan did not populate the cache in time")
		}
		time.Sleep(5 * time.Millisecond)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("StartScanning did not return after context cancellation")
	}
}
