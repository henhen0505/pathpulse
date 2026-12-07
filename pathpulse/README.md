# PathPulse (working title)

> A Linux TCP flight recorder that shows which workload is struggling to reach
> which remote endpoint, without application instrumentation.

PathPulse is being built as an installable C/eBPF and Go system. A host agent
observes outbound TCP connection lifecycle and retransmission signals, attributes
them to the process or cgroup that opened the socket, and presents a bounded
workload-to-destination health view. An optional hosted Go/PostgreSQL control
plane stores interval summaries for historical inspection.

PathPulse has a complete local agent: BPF-based tracking of TCP connection
attempts, outcomes, and retransmits; bounded in-process aggregation; and a
`doctor`/`live`/`top` CLI. The agent runs as a resident daemon (`pathpulse
run`) exposing Unix socket and HTTP transports to its thin-client
subcommands. An optional hosted collector adds TLS ingest, idempotent
PostgreSQL storage, and a minimal read-only dashboard for fleet-wide
history.

## North-star question

When a Linux service starts timing out, can an operator identify within one
minute:

1. which workload is affected;
2. which destination IP and port degraded; and
3. whether the evidence is failed connection establishment, slow TCP
   establishment, or retransmission activity?

Example local output:

```text
WORKLOAD         DESTINATION           ATTEMPTS    ESTAB   FAIL  RETRANS MEAN CONNECT
checkout.service 10.20.0.8:443              150      132     18       53        740ms
```

## Status

- **M0, vertical slice (done):** one outbound IPv4 TCP event crosses from an
  eBPF program into a Go CLI.
- **MVP, local diagnostic (done):** connection outcomes, TCP establishment
  latency, retransmissions, bounded aggregation, `doctor`, `live`, and `top`,
  plus a reproducible network-fault lab.
- **V1 (in progress):** systemd units, `/metrics` self-observability, the
  collector (TLS ingest, PostgreSQL history, read-only dashboard) and an
  indicative SQL benchmark are in place. The overhead benchmark harness
  (`cmd/pathpulse-bench`) is built but has not run on the benchmark VM yet, so
  no CPU, memory or event-loss numbers are published.

## Documents

- [Project scope](docs/PROJECT_SCOPE.md)
- [Technical architecture](docs/ARCHITECTURE.md)
- [Development guide](docs/DEVELOPMENT.md)
- [Deployment](docs/DEPLOY.md)
- [Operational runbook](docs/runbook.md)
- [SQL benchmark](docs/benchmark-sql.md)
- [Architecture decisions](docs/adr/)

## Naming note

PathPulse is a working name. Unrelated products already use it, so the public
repository should receive a distinct name before launch.
