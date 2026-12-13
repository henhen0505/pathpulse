# Changelog

All notable changes to PathPulse. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- `pathpulse-collector rotate-token --agent-id ID` replaces an agent's token,
  and `list-agents` shows the ids. See "Replacing an agent token" in
  `docs/DEPLOY.md`.

### Changed
- The collector rejects a batch with 422 when it has too many edges or
  counters, an overlong command or counter name, or a window that is longer
  than an hour or ends more than 10 minutes ahead of the collector's clock.
  It stops decoding edges past the limit. See "Batch limits" in
  `docs/DEPLOY.md`.
- Built with Go 1.27.5, which fixes four vulnerabilities `govulncheck` found
  reachable in the standard library under Go 1.27.4 (three in `net/http`, one
  in `encoding/json`, which the collector uses to decode request bodies).
  v0.9.0-rc1 was built with Go 1.27.4.

### Release and testing
- CI runs the collector's PostgreSQL tests against PostgreSQL 16. They were
  skipped before, because CI had no database.
- CI runs the fault lab against the agent it builds and fails unless `top`
  shows the expected diagnosis: retransmits on payments during the fault
  only, inventory clean throughout (`test/fault-lab-check.sh`).
- The fault lab's snapshots show up to 10 rows instead of 5, leaving room for
  the host's own failing or retransmitting connections, which rank above
  `checkout`'s healthy rows.

## [0.9.0-rc1]

First tagged release: a candidate for V1. It contains the local agent, the
hosted collector and the release tooling. No overhead numbers are published
yet; see "Known limitations".

### Agent (`pathpulse`)
- eBPF programs (CO-RE, built with `bpf2go`) on `tcp_v4_connect` (fentry and
  fexit), `inet_sock_set_state` and `tcp_retransmit_skb` (tp_btf) record
  outbound IPv4 TCP connect attempts, their outcome (established, failed, or
  closed before establishing), establishment latency and retransmits. Each is
  attributed to the process, TGID and cgroup that opened the socket. The
  retransmit program matching the kernel's tracepoint signature is picked
  from BTF (two arguments before Linux 6.17, three from 6.17).
- `pathpulse run` is a resident daemon with a bounded pipeline: five-second
  windows, a cap on distinct workload/destination edges, and the last 24
  completed windows kept for queries (ADR 0005).
- `pathpulse live` and `pathpulse top` are thin clients over the daemon's
  Unix socket and load no BPF programs. `top` ranks edges by failures plus
  retransmits.
- Loopback HTTP endpoints: `/healthz`, `/readyz`, `/api/v1/top` and
  Prometheus `/metrics`, with ring-buffer, queue and map losses counted
  separately.
- `pathpulse doctor` checks the kernel (BTF, program load and attach,
  retransmit program selection, socket cookies from the fentry hook,
  recursion misses) and the running daemon.
- Optional delivery of window summaries to a collector over HTTPS, with
  bounded retry and backoff (ADR 0006).

### Collector (`pathpulse-collector`)
- HTTPS ingest with per-agent bearer tokens. Only the token's SHA-256 is
  stored, and the agent's identity comes from the token, not the request
  body.
- Idempotent PostgreSQL storage keyed on agent, run and sequence, with
  embedded migrations and retention.
- A read-only, server-rendered dashboard that shows one designated demo
  agent; other agent ids return 404.

### Fixed
- Programs attach with fentry last, so a connection can no longer be
  attributed to stale metadata written before every hook was in place.
- Connection metadata carries the socket cookie, checked in every hook. A
  stale entry is replaced at connect instead of being inherited by the next
  socket, and every entry is accounted for exactly, with a census the
  daemon can run on demand (ADR 0008).
- Connects made under `TCP_REPAIR` (CRIU restores) are left untracked
  instead of producing false outcomes.

### Changed
- The daemon drains the ring buffer in paced batches instead of waking once
  per event (ADR 0007). `--ring-poll-interval` sets the longest pause
  (default 50ms; 0 turns pacing off). `top` and `/metrics?sync=1` wait for a
  full drain before answering, so pacing does not delay them.
- Hardened systemd units. The agent runs as user `pathpulse` with only
  `CAP_BPF` and `CAP_PERFMON`; the collector runs with no capabilities. The
  agent reads its collector settings from `/etc/pathpulse/env` (root, mode
  0600), so the token never appears on a command line.
- Built with Go 1.27.4 and `golang.org/x/text` v0.41.0, which fix
  vulnerabilities `govulncheck` found reachable in the standard library and
  `x/text` under Go 1.27.1, including crashes of the collector's HTTP server.

### Release and testing
- Static linux/amd64 binaries for the agent and the collector, `SHA256SUMS`
  and an SPDX SBOM per archive.
- `scripts/fault-lab.sh`: a two-destination fault lab (tc netem loss or
  delay on one destination) that runs against an installed agent.
- CI runs build, vet, gofmt, shellcheck, unit tests with `-race`, and
  `govulncheck` on every pull request, plus the privileged BPF, agent,
  integration and benchmark-tool suites as root on a GitHub-hosted Ubuntu
  24.04 runner (Linux 7.0). Four timing- or kernel-specific tests run only
  locally; the workflow says why.
- Tested on WSL2 (Linux 6.6) and GitHub's Ubuntu 24.04 runners (Linux 7.0
  aws and azure kernels).

### Known limitations
- IPv4 only. IPv6 connects are not traced.
- `pathpulse top` always shows the five-second window in progress. Its
  `--window` flag is accepted but has no effect, and a window counts each
  event when it arrives, so near a window edge ESTAB can exceed ATTEMPTS.
- No CPU, memory or event-loss numbers are published yet. The benchmark
  harness (`cmd/pathpulse-bench`, not part of the release) has not run on
  the benchmark VM.
- Ubuntu 24.04 with its GA 6.8 kernel, the supported target, is not yet
  tested.
- The agent's loopback HTTP API answers any local user.
- Needs a kernel with BTF. The systemd unit's capability set assumes
  Linux 5.11 or later.
