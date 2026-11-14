package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// Package vars so tests can shorten the daemon waits.
var (
	readyLimit      = 30 * time.Second
	readyPoll       = 100 * time.Millisecond
	daemonStopLimit = 15 * time.Second
	dialWaitLimit   = 5 * time.Second
)

// daemonSpec is how one on arm starts the daemon. Window and RingPoll are
// empty for the daemon's defaults; CollectorURL empty means collector off.
type daemonSpec struct {
	Bin          string
	HTTPAddr     string
	SocketPath   string
	Window       string
	RingPoll     string
	CollectorURL string
	LogPath      string
}

// args returns the `pathpulse run` arguments, so the recorded flags are the
// ones used.
func (s daemonSpec) args() []string {
	a := []string{"run", "--http", s.HTTPAddr, "--socket", s.SocketPath}
	if s.Window != "" {
		a = append(a, "--window", s.Window)
	}
	if s.RingPoll != "" {
		a = append(a, "--ring-poll-interval", s.RingPoll)
	}
	if s.CollectorURL != "" {
		a = append(a, "--collector-url", s.CollectorURL)
	}
	return a
}

// daemonHandle is a started daemon. Exited is closed when the process has
// ended. Stop sends SIGTERM and requires a clean exit within limit; Kill is
// the unconditional cleanup and is safe after Stop.
type daemonHandle interface {
	PID() int
	Exited() <-chan struct{}
	Stop(limit time.Duration) error
	Kill()
}

type daemonStarter func(spec daemonSpec) (daemonHandle, error)

// execDaemon is the daemonStarter that execs the binary directly (no sudo
// wrapper), so the PID is the daemon's own.
func execDaemon(spec daemonSpec) (daemonHandle, error) {
	log, err := os.OpenFile(spec.LogPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return nil, fmt.Errorf("create daemon log: %w", err)
	}
	defer func() { _ = log.Close() }()
	cmd := exec.Command(spec.Bin, spec.args()...)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", spec.Bin, err)
	}
	d := &execHandle{cmd: cmd, exited: make(chan struct{})}
	go func() {
		d.waitErr = cmd.Wait()
		close(d.exited)
	}()
	return d, nil
}

type execHandle struct {
	cmd     *exec.Cmd
	exited  chan struct{}
	waitErr error
}

func (d *execHandle) PID() int                { return d.cmd.Process.Pid }
func (d *execHandle) Exited() <-chan struct{} { return d.exited }

func (d *execHandle) Stop(limit time.Duration) error {
	select {
	case <-d.exited:
		return fmt.Errorf("daemon had already exited: %v", d.waitErr)
	default:
	}
	if err := d.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		return fmt.Errorf("SIGTERM: %w", err)
	}
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-d.exited:
	case <-timer.C:
		_ = d.cmd.Process.Kill()
		<-d.exited
		return fmt.Errorf("daemon did not exit within %v of SIGTERM; killed", limit)
	}
	if d.waitErr != nil {
		return fmt.Errorf("daemon did not exit cleanly: %w", d.waitErr)
	}
	return nil
}

func (d *execHandle) Kill() {
	select {
	case <-d.exited:
		return
	default:
	}
	_ = d.cmd.Process.Kill()
	<-d.exited
}

// freeLoopbackAddr returns a loopback ip:port nothing listens on, for the
// daemon's private --http.
func freeLoopbackAddr() (string, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("reserve daemon http port: %w", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		return "", fmt.Errorf("release daemon http port: %w", err)
	}
	return addr, nil
}

// waitReady polls base/readyz until it answers 200, the daemon exits, or
// limit passes.
func waitReady(ctx context.Context, client *http.Client, base string, exited <-chan struct{}, limit time.Duration, sleep func(context.Context, time.Duration) error) error {
	deadline := time.Now().Add(limit)
	for {
		resp, err := client.Get(base + "/readyz")
		if err == nil {
			code := resp.StatusCode
			drainAndClose(resp.Body)
			if code == http.StatusOK {
				return nil
			}
		}
		select {
		case <-exited:
			return errors.New("daemon exited before it became ready")
		default:
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("daemon not ready within %v", limit)
		}
		if err := sleep(ctx, readyPoll); err != nil {
			return err
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
