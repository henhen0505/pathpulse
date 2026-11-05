package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"unsafe"
)

// fakePATH replaces PATH with a fresh directory holding one /bin/sh script
// per entry in tools (name -> script body). An empty map gives an empty
// PATH, so every exec.Command lookup fails. Tests using it cannot run in
// parallel (t.Setenv).
func fakePATH(t *testing.T, tools map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, body := range tools {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatalf("write fake %s: %v", name, err)
		}
	}
	t.Setenv("PATH", dir)
}

// missingPID is above the kernel's maximum pid_max (2^22), so no process can
// ever have it.
const missingPID = 1 << 30

// startZombie starts a child that exits immediately and waits for it to
// exit without reaping it, leaving /proc/<pid> in place for a process that
// no longer has an address space. The child is reaped at cleanup.
func startZombie(t *testing.T) int {
	t.Helper()
	proc, err := os.StartProcess("/bin/sh", []string{"sh", "-c", "exit 0"}, &os.ProcAttr{})
	if err != nil {
		t.Skipf("start child: %v", err)
	}
	t.Cleanup(func() { _, _ = proc.Wait() })

	const pPID = 1             // idtype_t P_PID
	const wNOWAIT = 0x01000000 // leave the child waitable (unreaped)
	var info [16]uint64        // siginfo_t is 128 bytes
	for {
		_, _, errno := syscall.Syscall6(syscall.SYS_WAITID, pPID, uintptr(proc.Pid),
			uintptr(unsafe.Pointer(&info)), syscall.WEXITED|wNOWAIT, 0, 0)
		if errno == 0 {
			return proc.Pid
		}
		if !errors.Is(errno, syscall.EINTR) {
			t.Skipf("waitid: %v", errno)
		}
	}
}
