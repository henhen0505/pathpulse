package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

const preconnectHelperEnv = "PATHPULSE_BENCH_PRECONNECT_HELPER"

// TestPreConnectHelper runs only inside the subprocess started by
// TestPreConnectEMFILEShape. With the descriptor limit lowered and every
// descriptor used up, a real dial fails at socket(2); the helper prints the
// error's concrete shape and what isPreConnectError says about it.
func TestPreConnectHelper(t *testing.T) {
	if os.Getenv(preconnectHelperEnv) != "1" {
		t.Skip("subprocess helper")
	}
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		t.Fatalf("getrlimit: %v", err)
	}
	lim.Cur = 32
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		t.Fatalf("setrlimit: %v", err)
	}
	var held []*os.File
	for {
		f, err := os.Open("/dev/null")
		if err != nil {
			break
		}
		held = append(held, f)
	}
	_, err := net.DialTimeout("tcp4", "127.0.0.1:9", time.Second)
	for _, f := range held {
		_ = f.Close()
	}

	var se *os.SyscallError
	if !errors.As(err, &se) {
		t.Fatalf("dial error %T %v does not wrap *os.SyscallError", err, err)
	}
	var opErr *net.OpError
	if !errors.As(err, &opErr) {
		t.Fatalf("dial error %T %v does not wrap *net.OpError", err, err)
	}
	if !errors.Is(err, syscall.EMFILE) {
		t.Fatalf("dial error %v does not wrap EMFILE", err)
	}
	t.Logf("HELPER syscall=%s pre_connect=%v", se.Syscall, isPreConnectError(err))
}

// Pins the error shape the generator classifies on: a dial that runs out of
// descriptors fails at socket(2), wrapped as *net.OpError -> *os.SyscallError
// with Syscall "socket", and counts as pre-connect, while a refused connect
// does not.
func TestPreConnectEMFILEShape(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestPreConnectHelper$", "-test.v")
	cmd.Env = append(os.Environ(), preconnectHelperEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "HELPER syscall=socket pre_connect=true") {
		t.Errorf("helper output missing the socket/pre-connect line:\n%s", out)
	}

	_, refused := net.DialTimeout("tcp4", closedAddr(t), time.Second)
	if refused == nil || isPreConnectError(refused) {
		t.Errorf("refused dial %v classified pre-connect = %v, want an error that is not pre-connect", refused, isPreConnectError(refused))
	}
}

// TestGeneratorPreconnectHelper runs only inside the subprocess started by
// TestGeneratorCountsPreconnect: with every descriptor used up, each dial of
// a real generator run fails at socket(2).
func TestGeneratorPreconnectHelper(t *testing.T) {
	if os.Getenv(preconnectHelperEnv) != "2" {
		t.Skip("subprocess helper")
	}
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		t.Fatalf("getrlimit: %v", err)
	}
	lim.Cur = 32
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		t.Fatalf("setrlimit: %v", err)
	}
	var held []*os.File
	for {
		f, err := os.Open("/dev/null")
		if err != nil {
			break
		}
		held = append(held, f)
	}
	gen := newRateGenerator("127.0.0.1:9")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	gen.Run(ctx, 100)
	cancel()
	gen.Wait(5 * time.Second)
	for _, f := range held {
		_ = f.Close()
	}
	_, errs := gen.Snapshot()
	t.Logf("HELPER errors=%d preconnect=%d", errs, gen.PreconnectErrors())
}

// Every dial that fails at socket(2) must be counted as pre-connect, so the
// hook-gap subtraction and its blocker see it.
func TestGeneratorCountsPreconnect(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestGeneratorPreconnectHelper$", "-test.v")
	cmd.Env = append(os.Environ(), preconnectHelperEnv+"=2")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper failed: %v\n%s", err, out)
	}
	var errs, pre uint64
	if _, err := fmt.Sscanf(helperLine(string(out), "HELPER errors="), "HELPER errors=%d preconnect=%d", &errs, &pre); err != nil {
		t.Fatalf("no helper result line: %v\n%s", err, out)
	}
	if errs == 0 || pre != errs {
		t.Errorf("errors = %d, preconnect = %d, want both equal and above 0", errs, pre)
	}
}

func helperLine(out, prefix string) string {
	for _, l := range strings.Split(out, "\n") {
		if i := strings.Index(l, prefix); i >= 0 {
			return l[i:]
		}
	}
	return ""
}
