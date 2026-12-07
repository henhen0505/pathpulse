# Technical architecture

This document records the intended design. Hook availability and event ordering
must be validated during the first kernel spike before they become a compatibility
promise.

## System view

```text
Linux host
┌─────────────────────────────────────────────────────────────────────┐
│ TCP connect/state/retransmit hooks                                  │
│          │                                                          │
│          v                                                          │
│ C/eBPF: bounded socket metadata + counters + ring buffer             │
│          │ fixed-width events                                       │
│          v                                                          │
│ Go agent: decode -> enrich -> bounded windows                        │
│          ├── local Unix socket: live/top/windows/census             │
│          ├── 127.0.0.1:PORT: health/readiness/metrics/top JSON      │
│          └── bounded summary batches                                │
└───────────────────────────────────────┬─────────────────────────────┘
                                        │ HTTPS
                                        v
                              Go collector API
                                        │ transaction + dedupe
                                        v
                                   PostgreSQL
                                        │
                                        v
                            read-only hosted dashboard
```

The kernel side performs only work that needs kernel context: capture, correlate,
filter, and emit compact records. Naming, policy, aggregation, storage, and UI
belong in Go/user space.

## Toolchain decision

- Kernel programs: restricted C compiled ahead of time by Clang.
- Loader/agent/collector: Go.
- Go eBPF library: `github.com/cilium/ebpf`.
- Generation: `bpf2go`, including generated Go types for the event ABI.
- Portability: BTF and CO-RE for accessed kernel fields.
- Kernel-to-user transport: `BPF_MAP_TYPE_RINGBUF`.
- Runtime packaging: static Go binary with embedded BPF objects; no target-host
  libbpf or CGo dependency.

This preserves genuine C/eBPF work while keeping the deployable agent idiomatic
and testable in Go.

## Planned kernel hooks

| Purpose | Planned hook | Reason |
|---|---|---|
| Capture the opener | `fentry/tcp_v4_connect` and `fentry/tcp_v6_connect` | Runs in initiating task context and provides the socket plus requested endpoint. |
| Immediate setup result | matching `fexit` hooks | Negative return identifies a local/protocol setup error; zero means initiation, not handshake success. |
| Handshake outcome | `tracepoint/sock/inet_sock_set_state` | Provides socket identity, tuple, and old/new TCP states. |
| Retransmission evidence | `tracepoint/tcp/tcp_retransmit_skb` | Provides socket identity, tuple, and state without tracing every packet. |

For the M0 learning slice, `fentry/tcp_connect` may be used first because it is a
smaller example already demonstrated by `cilium/ebpf`. V1 should use the paired
IPv4/IPv6 entry/exit design only after event ordering and immediate-error cases
are tested.

Fentry targets are internal kernel functions, not a stable kernel ABI. CO-RE can
relocate structure fields; it cannot repair a renamed function or incompatible
prototype. `pathpulse doctor` and a published compatibility matrix are therefore
part of correctness, not optional polish. A kprobe fallback is post-V1.

## Socket correlation

Retransmissions often occur in kernel or softirq context, where the current PID
may be zero or unrelated. PathPulse must capture attribution at connection start
and recover it later by socket identity.

Planned maps:

```text
connections: BPF_MAP_TYPE_HASH
  key:   u64 kernel socket address (never emitted)
  value: start timestamp, socket cookie, TGID/TID, UID, cgroup ID, command,
         lifecycle flags (80 bytes; ADR 0004, ADR 0008)
  cap:   initially 65,536 entries; measured and configurable later

events: BPF_MAP_TYPE_RINGBUF
  size:  initially 1 MiB; benchmark before making a support claim

stats: BPF_MAP_TYPE_PERCPU_ARRAY
  connect_started_emitted, ring_reserve_failed, metadata_insert_ok,
  metadata_insert_fail, metadata_miss, outcome_emitted, outcome_dropped,
  retransmit_emitted and the stale-entry,
  insert-failure, delete and fentry counters (35 in all; ADR 0004)
```

The raw kernel pointer is an in-kernel lookup key only. A user-visible connection
identity is derived from non-pointer data such as host boot ID, TGID, and monotonic
start timestamp.

The metadata state machine needs `return_seen`, `close_seen`, `established`, and
`outcome_emitted` flags. A socket can transition to `CLOSE` inside a connect
function before its fexit program observes the return. Entry, state, and exit
events must therefore converge on exactly one emitted outcome rather than assume
a convenient ordering. Final close removes metadata. The map is a plain hash
with no expiry; ADR 0008 covers entries whose cleanup hook was skipped.

## Event ABI

Use a versioned, fixed-width C structure and let `bpf2go` generate the matching
Go type. Do not maintain independent hand-written layouts.

Candidate `event_v1` fields:

```text
schema_version
event_kind                 established | failed | retransmit
old_state / new_state
monotonic_timestamp_ns
connection_start_ns
cgroup_id
optional_network_namespace_id
tgid / tid / uid
positive_errno_or_zero
address_family
source_port / destination_port
source_address[16] / destination_address[16]
command[16]
```

All padding, byte order, errno normalization, enum values, and IPv4-in-16-byte
representation must be specified and tested. `command` is the kernel's bounded
task name, not an executable path.

## Go host agent

One V1 binary should expose subcommands:

- `pathpulse doctor`: diagnose OS/architecture, kernel/BTF, hooks, ring-buffer
  support, cgroup mode, and privileges with actionable errors;
- `pathpulse run`: load/attach programs and run the daemon;
- `pathpulse live`: stream recent normalized events through a local Unix socket;
- `pathpulse top --window 30s`: query bounded local aggregates;
- `pathpulse version`: display build and event-schema versions.

Internal flow:

```text
ring reader -> decoder -> bounded channel -> enrichment -> TTL/LRU windows
```

Each boundary has a capacity, overflow policy, counter, and shutdown behavior.
Aggregation keys begin with:

```text
(cgroup_id, tgid/command, address_family, destination_address, destination_port)
```

The agent also keeps the last 24 completed windows (at most 20,000 edges in
total) in memory and serves them read-only on the Unix socket (`windows`
request). It is always on and costs one append per window; the benchmark reads
it as the ground truth for CPU arms.

The human/JSON view may show these high-cardinality keys. Prometheus exposes
agent health only by default (events, drops, misses, queue depth, attach status,
upload failures, CPU, and RSS) rather than unbounded IP/PID labels.

Cgroup/systemd names are best-effort user-space enrichment. Numeric IDs and the
original kernel event remain authoritative when the originating process exits
before enrichment.

## Collector and SQL design

Agents send five-second aggregate windows, not raw kernel events. A batch carries:

```text
agent_id, run_id, sequence, window_start, window_end, edge summaries,
agent loss/health counters, schema version
```

The agent retries with exponential backoff into a bounded memory queue. V1 has no
durable disk spool: after the documented outage capacity, it drops the newest
batch (the just-completed window) and increments a visible counter.

The collector performs one transaction:

1. insert the batch under unique `(agent_id, run_id, sequence)`;
2. only if that insert is new, insert its edge summaries;
3. commit and acknowledge.

Initial PostgreSQL entities:

- `agents`: identity, token hash, label, created/last-seen timestamps;
- `batches`: idempotency key, source window, receive timestamp, loss counters;
- `edge_summaries`: workload identity, PostgreSQL `inet` destination, port,
  attempts, established, failed, retransmissions, and establishment statistics.

Indexes and retention must be justified with `EXPLAIN (ANALYZE, BUFFERS)` against
the benchmark dataset. Partitioning is introduced only if measurements justify
it.

## Local API and exposure

Default bindings are local-only:

- `/healthz`: process is alive;
- `/readyz`: probes are attached and the reader/aggregator is operational;
- `/metrics`: agent self-health;
- `/api/v1/top`: bounded diagnostic view.

The hosted dashboard is read-only. It must never provide a control path back to
the privileged agent.

## Security and privacy

- Never capture packet payloads.
- Treat IP addresses, process names, cgroup names, and host identity as sensitive.
- Use only synthetic/sanitized data in public demos.
- Bind local HTTP to loopback by default.
- Start development as root, then measure and document the exact capability set;
  modern kernels commonly separate BPF/performance capabilities, while distro
  lockdown or policy can still change what works.
- The test harness needs network administration privileges for namespaces and
  `tc`; that does not imply the runtime agent should retain them.
- Document denial-of-service risks from high connection/destination cardinality
  and enforce hard bounds.

## Compatibility contract

Development target: Ubuntu 24.04 x86-64 in a dedicated Linux VM with BTF and
cgroup v2. Compatibility goal after the first release: Linux 5.15+ with BTF,
validated on explicitly listed kernels.

PathPulse running in WSL observes the WSL Linux VM, not Windows processes or the
Windows kernel. WSL may be used for learning, but a normal Ubuntu VM is the
release/demo oracle.

Known V1 limitations:

- connections that predate agent startup are unattributed;
- agent restart loses in-kernel correlation state;
- only locally initiated TCP is covered;
- cgroup-path enrichment races process exit;
- metadata map capacity exhaustion becomes a counted miss;
- metadata entries have no expiry: a skipped fexit or `TCP_CLOSE` hook (BPF
  recursion protection, or another tool updating the `tcp_v4_connect`
  trampoline) can leave a stale entry. Entries carry the socket cookie, so a
  later socket on the same kernel pointer never inherits it: the entry is
  replaced or discarded and counted (ADR 0008). Two same-socket patterns that
  need a skipped fentry remain, so attribution is clean unless fentry/fexit is
  skipped;
- NAT can change the on-wire tuple;
- IPv4-mapped IPv6 must be explicitly tested before support is claimed;
- retransmission is evidence, not root cause.

## Testing strategy

### Unprivileged tests

- decoder/event ABI and endianness;
- lifecycle classification and exactly-one-outcome state machine;
- aggregation windows and top ranking;
- TTL/LRU/cardinality bounds and overflow counters;
- collector batch idempotency and SQL constraints;
- cancellation, graceful shutdown, retry, and queue saturation;
- fuzz malformed user-space wire/API records;
- Go race detector.

All user-space processing begins behind an event-source interface so a fake
source can test the agent without root or eBPF.

### Privileged integration tests

Create client/server network namespaces linked with a veth pair:

1. healthy server: assert correct opener/endpoint and establishment;
2. closed port: assert failure classification where the kernel exposes it;
3. `tc netem delay`: assert the establishment histogram shifts;
4. temporary loss during a known transfer: assert one or more retransmission
   events correlate to the same connection/workload;
5. teardown: assert links/maps/namespaces are cleaned up.

The initial privileged suite runs locally/on a known VM. CI later prints its
kernel and feature evidence and runs on explicitly supported kernels; a container
alone cannot provide a different or representative host kernel.

## Primary technical references

- [Getting started with eBPF in Go](https://github.com/cilium/ebpf/blob/main/docs/ebpf/guides/getting-started.md)
- [Cilium eBPF TCP fentry example](https://github.com/cilium/ebpf/blob/main/examples/fentry/fentry.c)
- [Linux `inet_sock_set_state` tracepoint definition](https://github.com/torvalds/linux/blob/master/include/trace/events/sock.h)
- [Linux `tcp_retransmit_skb` tracepoint definition](https://github.com/torvalds/linux/blob/master/include/trace/events/tcp.h)
- [Linux BPF ring-buffer design](https://docs.kernel.org/bpf/ringbuf.html)
- [Linux libbpf/CO-RE overview](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html)
- [Linux BPF design Q&A](https://docs.kernel.org/bpf/bpf_design_QA.html)
- [`tc netem` manual](https://man7.org/linux/man-pages/man8/tc-netem.8.html)

