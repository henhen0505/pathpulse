//go:build integration && linux

package integration_test

import (
	"fmt"
	"math/rand"
	"net"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// netnsLab is a client/server network-namespace pair linked by a veth pair,
// per docs/ARCHITECTURE.md's testing strategy. The test process (and the
// eBPF hooks it loads) stay in the default namespace and dial the peer
// namespace's veth address; the peer namespace holds a listener reached
// only through that veth link, so tc netem on the link can inject delay or
// loss on genuine TCP traffic.
type netnsLab struct {
	t        *testing.T
	name     string
	hostVeth string
	peerVeth string
	hostAddr string
	peerAddr string
}

// newNetnsLab creates the namespace and veth pair. Teardown is safe to call
// even if setup partially failed: deleting the namespace cascades to both
// veth ends (destroying either end of a veth pair destroys its peer), and
// every step here tolerates "already gone" on cleanup.
func newNetnsLab(t *testing.T) *netnsLab {
	t.Helper()
	requireRoot(t)
	requireTool(t, "ip")

	suffix := rand.Intn(1_000_000)
	lab := &netnsLab{
		t:        t,
		name:     fmt.Sprintf("pp-test-%d", suffix),
		hostVeth: fmt.Sprintf("pp-h-%d", suffix),
		peerVeth: fmt.Sprintf("pp-p-%d", suffix),
		hostAddr: fmt.Sprintf("10.%d.%d.1", 200+(suffix%50), suffix%250),
		peerAddr: fmt.Sprintf("10.%d.%d.2", 200+(suffix%50), suffix%250),
	}

	t.Cleanup(lab.teardown)

	run(t, "ip", "netns", "add", lab.name)
	run(t, "ip", "link", "add", lab.hostVeth, "type", "veth", "peer", "name", lab.peerVeth)
	run(t, "ip", "link", "set", lab.peerVeth, "netns", lab.name)

	run(t, "ip", "addr", "add", lab.hostAddr+"/30", "dev", lab.hostVeth)
	run(t, "ip", "link", "set", lab.hostVeth, "up")

	runInNS(t, lab.name, "ip", "addr", "add", lab.peerAddr+"/30", "dev", lab.peerVeth)
	runInNS(t, lab.name, "ip", "link", "set", lab.peerVeth, "up")
	runInNS(t, lab.name, "ip", "link", "set", "lo", "up")

	waitForLink(t, lab.hostAddr, lab.peerAddr)

	return lab
}

// teardown removes the namespace (which cascades to both veth ends). It
// tolerates the namespace already being gone so it is safe to call after a
// partial setup failure or twice.
func (l *netnsLab) teardown() {
	_ = exec.Command("ip", "netns", "del", l.name).Run()
	_ = exec.Command("ip", "link", "del", l.hostVeth).Run()
}

// applyNetem replaces any existing netem qdisc on the host-side veth with
// the given one, e.g. applyNetem(t, "delay", "200ms") or
// applyNetem(t, "loss", "30%").
func (l *netnsLab) applyNetem(t *testing.T, args ...string) {
	t.Helper()
	_ = exec.Command("tc", "qdisc", "del", "dev", l.hostVeth, "root").Run()
	full := append([]string{"qdisc", "add", "dev", l.hostVeth, "root", "netem"}, args...)
	run(t, "tc", full...)
}

// startListener starts a TCP listener inside the peer namespace bound to
// its veth address and returns the dialable "host:port" string and a
// cleanup func. Uses python3's stdlib http.server: it is preinstalled on
// the Ubuntu 24.04 target and only its TCP accept behavior is exercised.
func (l *netnsLab) startListener(t *testing.T, port int) (addr string, cleanup func()) {
	t.Helper()
	requireTool(t, "python3")

	addr = fmt.Sprintf("%s:%d", l.peerAddr, port)
	cmd := exec.Command("ip", "netns", "exec", l.name,
		"python3", "-m", "http.server", fmt.Sprintf("%d", port), "--bind", l.peerAddr)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start listener in netns %s: %v", l.name, err)
	}

	if !waitForListener(addr, 5*time.Second) {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		t.Fatalf("listener at %s did not become reachable", addr)
	}

	return addr, func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			_, _ = cmd.Process.Wait()
		}
	}
}

func waitForListener(addr string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp4", addr, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// waitForLink confirms the veth pair actually forwards traffic before a
// test relies on it, since interface "up" does not guarantee the peer
// namespace has finished configuring its side.
func waitForLink(t *testing.T, hostAddr, peerAddr string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if exec.Command("ping", "-c", "1", "-W", "1", peerAddr).Run() == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("veth link %s <-> %s did not come up", hostAddr, peerAddr)
}

func run(t *testing.T, name string, args ...string) {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
}

func runInNS(t *testing.T, ns, name string, args ...string) {
	t.Helper()
	full := append([]string{"netns", "exec", ns, name}, args...)
	run(t, "ip", full...)
}

func requireTool(t *testing.T, name string) {
	t.Helper()
	if _, err := exec.LookPath(name); err != nil {
		t.Skipf("required tool %q not found: %v", name, err)
	}
}

func requireRoot(t *testing.T) {
	t.Helper()
	if syscall.Geteuid() != 0 {
		t.Skip("network namespace tests require root")
	}
}
