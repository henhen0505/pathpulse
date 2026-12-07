# Development

PathPulse targets Ubuntu 24.04 on x86-64. WSL2 is useful for the M0 learning
slice, but the public compatibility claim will come from a normal Ubuntu VM.
PathPulse running under WSL observes Linux processes inside WSL, not Windows.

## Pinned toolchain

- Go 1.27.1 (the module remains compatible with the Go 1.25 minimum required
  by `cilium/ebpf`)
- `github.com/cilium/ebpf` and `bpf2go` v0.22.0
- Clang/LLVM 18
- Ubuntu `libbpf-dev`, `linux-tools-common`, `make`, and `build-essential`

Generated Go and BPF object files are committed. Building the CLI therefore
needs only Go; changing the C program requires the full toolchain.

## Generate the kernel type header

Generate `internal/bpf/include/vmlinux.h` from the supported development
kernel's BTF:

```bash
bpftool btf dump file /sys/kernel/btf/vmlinux format c \
  > internal/bpf/include/vmlinux.h
```

Then generate the embedded BPF object:

```bash
go generate ./internal/bpf
```

Never run generation or ordinary Go builds with `sudo`; doing so leaves
root-owned files and caches. Privilege is needed only to load/attach the built
program on hosts whose BPF policy requires it.

## Build and test

```bash
go test ./...
go test -race ./...
go vet ./...
CGO_ENABLED=0 go build -trimpath -o bin/pathpulse ./cmd/pathpulse
```

Run the privileged integration binary without invoking the Go tool as root.
Build the test binary and the dial-helper fixture it execs unprivileged, then
run only the test binary with `sudo`, from the repository root:

```bash
go build -buildvcs=false -o bin/pathpulse-dial-helper ./test/integration/cmd/dial-helper
go test -c -tags=integration -o bin/pathpulse-integration ./test/integration
sudo ./bin/pathpulse-integration -test.v
```

The test binary looks for `pathpulse-dial-helper` in its own directory;
set `PATHPULSE_DIAL_HELPER` to override that. `make integration` runs the
same steps (it calls `sudo` itself, so run it as your normal user).

### Ring drain pacing

`pathpulse run` drains the BPF ring buffer in paced bursts rather than waking
once per event (ADR 0007). `--ring-poll-interval` sets the longest pause
between drains:

```bash
sudo ./bin/pathpulse run --ring-poll-interval 50ms   # default
sudo ./bin/pathpulse run --ring-poll-interval 0      # pacing off
```

Accepted values are `0` (pacing off: drain continuously while data is pending,
block when the ring is empty) or `1ms` to `250ms`. Anything else is a usage
error. Live events arrive up to the interval late; `top` and
`/metrics?sync=1` are synced and unaffected, while plain `/metrics` `go_*`
counters can trail `bpf_*` by up to the interval. The effective value is
exposed as the `ring_poll_interval_ms` gauge in `/metrics`. Use `0` for an
unpaced baseline when comparing CPU.

## First real event

`live` and `top` are root-free thin clients: they talk to `pathpulse run`'s
Unix socket rather than attaching programs themselves, so the daemon must
already be running.

In one terminal, start the privileged daemon:

```bash
sudo ./bin/pathpulse run
```

In a second terminal:

```bash
./bin/pathpulse live --max-events 1
```

In a third terminal:

```bash
curl -4 https://example.com/
```

The output is newline-delimited JSON. A `connect_started` event means the
local IPv4 socket reached `tcp_v4_connect`; a following `connect_outcome`
event reports whether the handshake established, failed immediately, or
closed before establishing. `retransmit` events report retransmission
activity on already-tracked sockets.

## Local ranked view

With `pathpulse run` already running (see above):

```bash
./bin/pathpulse top --window 5s
```

Prints a ranked workload/destination table once per window, sorted by
failures plus retransmissions. `--limit N` bounds rows printed per window
(default 10; 0 means unlimited).

## Shutdown contract

The source detaches its five tracing links in reverse attach order, fentry
first: fentry and fexit on `tcp_v4_connect`, two identical tp_btf programs on
`inet_sock_set_state`, and the tp_btf program on `tcp_retransmit_skb` that
matches the kernel's tracepoint signature. It then flushes the ring-buffer
reader and wakes the reader, which returns every record committed before the
flush and then `ErrDrained`. `Close` releases the reader, programs, and maps.
This minimizes shutdown loss but does not turn a ring buffer into
exactly-once delivery.

