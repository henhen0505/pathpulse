# Project scope

## Product thesis

PathPulse tells a Linux operator which locally running workload is having TCP
trouble with which remote IP and port. It does this from kernel signals, without
requiring code changes or an application tracing SDK.

This is not intended to be a new general-purpose observability platform. Its
defensible value is a narrow diagnostic workflow for ordinary Linux hosts:

- correlate connection outcomes, establishment time, and retransmissions into
  one workload-to-destination view;
- retain the identity captured when a socket is opened, because later kernel
  work may execute outside the originating process context;
- report uncertainty, event loss, and compatibility limitations explicitly;
- provide a reproducible fault lab and measured overhead;
- work without Kubernetes or packet-payload capture.

## Intended outcomes

### User outcome

During a synthetic or real incident, narrow the unhealthy dependency to one
`workload -> IP:port` edge in under one minute.

### Engineering outcome

Gain practical experience with:

- Linux processes, sockets, TCP state, cgroups, namespaces, and capabilities;
- C under eBPF verifier constraints and a versioned kernel/user-space ABI;
- Go concurrency, bounded queues, HTTP services, graceful shutdown, and
  packaging;
- fault injection, correctness oracles, profiling, and overhead measurement;
- idempotent network ingestion, PostgreSQL schema/index design, deployment,
  and operational recovery.

### Portfolio outcome

Ship an installable Linux agent and a live hosted service, accompanied by a
two-minute fault demo, reproducible benchmarks, a compatibility matrix, a
threat model, and an operations runbook. Resume claims must use measured results.

## Target user

A backend developer, SRE, or infrastructure engineer with SSH and administrative
access to an Ubuntu VM or bare-metal Linux host, especially one without a full
Kubernetes observability stack.

## Scope ladder

### M0: first vertical slice

Support one exact Ubuntu 24.04 x86-64 development VM. A known `curl` or Go test
client must produce one correctly decoded outbound TCP event in a Go CLI.

This milestone proves only the build/load/attach/read path. It is not a product
release.

### MVP: trustworthy local diagnostic

Initial support contract:

- Ubuntu 24.04 x86-64 on a documented kernel with BTF;
- outbound IPv4 TCP connections created after the agent starts;
- run as root during development;
- a single host, with no hosted dependency.

Included behavior:

- capture initiating TGID/TID, command name, UID, cgroup ID, timestamp, and
  requested remote endpoint;
- distinguish immediate connection setup errors, established handshakes, and
  pre-establishment closes where the chosen hooks permit it;
- calculate TCP establishment duration;
- count retransmission events for tracked outbound sockets;
- aggregate into bounded five-second workload/destination windows;
- provide `pathpulse doctor`, `pathpulse live`, and
  `pathpulse top --window 30s`;
- expose loss/miss/overflow counters so missing data is never silent;
- reproduce healthy, refused, delayed, and retransmitting paths using Linux
  network namespaces and `tc netem`;
- detach cleanly on shutdown without leaving pinned kernel objects.

MVP exit criterion:

> On the supported VM, a repeatable test degrades one of two destinations and
> `pathpulse top` identifies the correct workload/destination edge and signal.

### V1: public portfolio release

Add:

- cgroup/systemd-service enrichment;
- bounded cardinality and documented eviction behavior;
- loopback-only health, readiness, JSON, and Prometheus endpoints;
- systemd installation and a versioned Linux amd64 release;
- interval-summary batching from agent to collector;
- TLS and per-agent bearer credentials;
- bounded retry behavior and visible overflow during collector outages;
- idempotent Go/PostgreSQL ingestion using `(agent_id, boot_id, sequence)`;
- migrations, constraints, indexes, retention, and measured query plans;
- a small read-only, server-rendered incident dashboard;
- a benchmark report, compatibility matrix, security/threat notes, runbook,
  architecture explanation, and recorded demo;
- two successful installations by people other than the author.

V1 exit criterion:

> A person unfamiliar with the repository can install the agent on a supported
> VM, run the fault lab, see the diagnosis locally and in the hosted history,
> and understand both the measurements and limitations.

### V2 candidates

Only select these after V1 and actual feedback:

- IPv6 and IPv4-mapped IPv6;
- durable on-disk agent spool;
- ARM64 and more distributions/kernels;
- containers and Kubernetes workload naming;
- DNS or static service-name correlation;
- OpenTelemetry export and alerting;
- mTLS/agent enrollment and multi-host fleet comparisons;
- richer RTT/congestion signals.

## Explicit non-goals for V1

- Packet payloads or application content.
- UDP/QUIC, DNS latency, TLS latency, HTTP semantics, or inbound-server health.
- A complete service graph, APM system, or Kubernetes platform.
- Packet filtering, blocking, or any remote control of the privileged agent.
- Machine-learning anomaly detection.
- Kafka, Kubernetes, gRPC, or microservices added only to inflate the stack.
- Universal Linux compatibility.
- Definitive root-cause or physical packet-loss-location claims.
- Retransmission percentages without a valid sent-segment denominator.
- Raw destination IPs or PIDs as unbounded Prometheus labels.

## Signal semantics and honest language

- **TCP establishment duration** starts at the selected kernel connect hook and
  ends at `SYN_SENT -> ESTABLISHED`. It excludes DNS, TLS, and request time.
- **Connection failure** means an immediate protocol setup error or a tracked
  socket leaving pre-establishment state without establishing. Some closes may
  remain `unknown_or_canceled` when the kernel does not expose a reliable errno.
- **Retransmission** means the local TCP stack invoked its retransmission path.
  It is evidence of recovery activity, not proof of packet loss or its location.
- **Workload identity** is the task/cgroup that initiated the active open. It may
  not remain the current socket owner after descriptor passing.
- **Destination** is the kernel socket endpoint at the selected hook. NAT may
  make it differ from the address observed on the wire.

## Demonstration

```text
checkout workload ──> inventory endpoint (healthy)
                  └─> payments endpoint  (fault injected)
```

1. Generate steady connections to both endpoints.
2. Inject latency or temporary loss only on the payments path.
3. Show application symptoms.
4. Show `pathpulse top` rank `checkout -> payments` first while inventory stays
   healthy.
5. Show the incident arrive in hosted history.
6. Remove the fault and show recovery.
7. Stop the collector briefly; show bounded retry/recovery and honest drop
   counters rather than memory growth.

Only synthetic or explicitly sanitized metadata belongs on a public dashboard.

## Acceptance targets

Targets are hypotheses until measured. Missing a target and publishing the
profiling and improvement work is acceptable; fabricating a favorable number is
not.

### Correctness

- A low-rate controlled run of 1,000 connections reconciles generator attempts
  with observed outcomes, with every discrepancy explained by an exposed drop
  or documented scope limitation.
- The injected bad dependency ranks first in 10 consecutive fault trials.
- The local view reflects a fault within one five-second aggregation window.
- Ring-buffer loss, map misses/evictions, and user-space queue drops are counted
  separately.
- Unit tests cover byte order, event decoding, lifecycle classification,
  windows, cardinality bounds, and idempotency.

### Performance

- Measure agent-on versus agent-off CPU, memory, and workload throughput on a
  documented two-vCPU VM.
- Initial stretch budget at 1,000 new connections/second: less than 3% of one
  CPU, less than 75 MiB RSS, and no unexplained event loss.
- Publish the event-loss curve above the supported load instead of claiming
  unlimited throughput.
- Keep memory bounded under a high-cardinality destination test.
- Initial SQL target: the 24-hour unhealthy-edge query completes within 250 ms
  over one million summary rows on the documented database size.

### Reliability and usability

- Duplicate batch delivery produces no duplicate summaries.
- A 60-second collector outage neither crashes the agent nor grows memory
  without bound.
- A fresh supported VM can install the release and run the demo in 15 minutes.
- Two outside users successfully follow the installation/demo instructions.

## Scope protection

If time slips, cut in this order:

1. visual polish;
2. richer endpoint naming;
3. multi-host dashboard views;
4. hosted history complexity.

Do not cut attribution correctness, explicit loss accounting, the fault harness,
or measured overhead. Those are the central systems-engineering evidence.

