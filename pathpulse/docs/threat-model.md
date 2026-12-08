# PathPulse threat model

This covers V1: the agent (`pathpulse`), the collector and its dashboard
(`pathpulse-collector`), PostgreSQL, and the install scripts and systemd units
in `deploy/`. To report a vulnerability, see [SECURITY.md](../../SECURITY.md).

## What needs protecting

- **Connection metadata.** For each locally initiated IPv4 TCP connection the
  agent records the process name, PID, UID, cgroup ID, destination address and
  port, connect outcome and latency, and retransmits. It never captures
  payloads. Taken together this shows which programs on a host talk to which
  services, so it is treated as sensitive.
- **The monitored host's kernel.** The agent holds CAP_BPF and CAP_PERFMON.
- **Credentials.** Agent bearer tokens, the collector's database DSNs, and its
  TLS private key.
- **The public demo.** What the dashboard shows, and that it stays up.

## Components and trust boundaries

```
monitored host                                    collector host
  kernel <- BPF programs (verifier-checked)
    | ring buffer, maps
  pathpulse run  --- HTTPS, bearer token ----->  pathpulse-collector  <--- internet
    user pathpulse, CAP_BPF + CAP_PERFMON          ingest (token required)
    Unix socket /run/pathpulse (root, pathpulse)   dashboard (read-only, public)
    HTTP 127.0.0.1:7780 (any local user)           PostgreSQL on localhost
```

1. **Kernel and agent.** BPF programs pass the kernel verifier and run in
   kernel context.
2. **Local users and agent.** The Unix socket and the loopback HTTP API.
3. **Agent and collector.** HTTPS across the network.
4. **Internet and collector.** The ingest endpoint and the public dashboard.
5. **Collector and database.** PostgreSQL on localhost, reached with a DSN.
6. **Operator and install path.** Scripts that run as root.

Data flows one way. The collector never sends control messages back to an
agent, so the hosted side has no control path to a privileged process.

## Attackers

| Attacker | Has | Can reach |
|---|---|---|
| Internet | no credentials | the ingest endpoint and the dashboard |
| Token holder | a leaked agent token | ingest, as that agent |
| Local user | an unprivileged account on a monitored host, or a web page open in a browser there | the agent's socket path and loopback port |
| Network | a position between agent and collector | the TLS connection |

Out of scope: root on a monitored host (it already controls the kernel),
compromise of the collector host's OS or cloud account, bugs in the kernel or
the BPF verifier, malicious Go modules or toolchains, and physical access.

## Threats and mitigations

| Threat | Mitigation | Status |
|---|---|---|
| Forged batches from the internet | Every ingest request needs a per-agent bearer token of 32 random bytes, sent only over TLS. The collector stores only its SHA-256 hash and looks it up on every request, before reading the body. | Mitigated |
| One agent writing as another | The agent ID comes from the token. A body `agent_id` that differs gets 403, and stored rows use the token's ID. So does the idempotency key `(agent_id, run_id, sequence)`, so one agent cannot overwrite another's batches. | Mitigated |
| Leaked agent token | The token is never logged and is sent only to the configured URL; redirects are not followed. The agent unit reads it from `/etc/pathpulse/env` (root, 0600), not the command line. `pathpulse-collector rotate-token --agent-id ID` replaces it; to revoke a token, rotate it and discard the new one. A request already authenticated with the old token can still finish. Until a leaked demo-agent token is rotated, its holder can put arbitrary text on the public page, escaped and within the batch limits below. | Mitigated by rotation |
| Token read from `/proc` | `--collector-token` puts the token in `/proc/PID/cmdline`, which every local user can read, and the agent warns when it is used. The environment variable is readable only by the `pathpulse` user and root. | Mitigated by the unit; avoid the flag |
| Eavesdropping or tampering in transit | TLS 1.2 or later on both ends, with certificate verification against the system roots or a CA file (`--collector-ca`). The agent refuses `http://` URLs and has no option to skip verification. No mutual TLS. | Mitigated |
| SQL injection | Every query is parameterized; identifiers are constants. Text with NUL bytes or invalid UTF-8, and numbers out of column range, are rejected before insert. | Mitigated |
| HTML injection on the dashboard | `html/template` escapes agent-supplied strings such as process names in context. No raw HTML is inserted. Dashboard responses also carry a Content-Security-Policy that allows no scripts, no framing and no form submissions, plus `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`. | Mitigated |
| Exposing real hosts' data | The dashboard serves one configured demo agent; any other ID gets the same 404 as an unknown one. It shows at most 200 rows over at most 24 hours. With `PATHPULSE_DASHBOARD_DSN` set, it reads through its own connection pool as the `pathpulse_dashboard` role from `deploy/postgres/roles.sql`: SELECT only, read-only transactions, and no access to token hashes. Without it the collector logs a warning and the dashboard uses the collector's role. The demo agent publishes every outbound TCP connection on its host, so it must run on a VM used only for the fault lab. | Mitigated when `PATHPULSE_DASHBOARD_DSN` is set |
| Denial of service on the collector | Bodies over 4 MB are refused and headers are capped at about 16 KB; header, read, write and idle timeouts; a 10 s database timeout per request; `MemoryMax=256M` in the unit. Each batch is limited to 10,000 connection rows, 64-byte process names, 256 counters with names of at most 64 bytes, and a window of at most an hour that ends no more than 10 minutes past the collector's clock. Decoding stops past the row limit, so a single request can't exhaust the collector's memory. With its own DSN, the dashboard has a separate database pool, so page loads can't use up ingest's connections. There is no rate limiting: many parallel maximum-size requests from a token holder can still push the collector to its memory limit and a restart, and a flood can slow ingest; agents retry with backoff. | Accepted for V1 |
| Collector credentials | Both DSNs come only from `/etc/pathpulse-collector/env` (root:pathpulse-collector, 0640), never a flag, and DSN parse errors, which could echo a password, are replaced. The TLS key belongs in a 0750 directory, mode 0640. The collector runs migrations at startup, so its database role owns the schema; that role must not be a superuser. | Mitigated; a separate migration role is later work |
| Expired certificate | The collector loads its certificate once, at startup, so each renewal must be followed by a restart. The dashboard sends HSTS, so a browser that has visited it offers no way past an expired certificate. | Deploy requirement |
| Local users reading the agent | The Unix socket is mode 0700 in a 0750 directory: only root and `pathpulse` can connect. The HTTP API binds loopback only but answers any local user and does not check the `Host` header, so a web page in a browser on the same host could read it through DNS rebinding. `/api/v1/top` shows process names, cgroups and destinations for every user's connections. | Accepted for V1: run the agent on single-tenant hosts, not shared hosts or desktops |
| Code execution in the agent | CAP_BPF and CAP_PERFMON allow loading tracing programs that read kernel memory, so control of the agent is close to root on that host. Its inputs are few: the Unix socket, query parameters on loopback HTTP, `/proc`, its own BPF records, and the status and first 256 bytes of each collector response. The unit runs it as an unprivileged user with only those two capabilities, `NoNewPrivileges`, a read-only file system, a system call allow list, no new namespaces and no writable executable memory. | Mitigated |
| Kernel safety of the BPF programs | Programs are fentry, fexit and tp_btf only. They read kernel structures through CO-RE (`bpf_probe_read_kernel`), otherwise use only map, ring buffer, clock, current-task and socket-cookie helpers, and write neither kernel nor user memory. Kernel socket addresses are map keys: the agent reads them during a census but never logs, serves or sends them. Maps are fixed size (65,536 metadata entries, 1 MiB ring buffer); overflow is counted. | Mitigated |
| Tampered install | Each release is a static build of the tagged commit, published with `SHA256SUMS` and SBOMs, and the install steps in the release notes check the archive against `SHA256SUMS` before unpacking it. The install scripts download nothing. They run as root, install the binary from the archive or checkout, create a no-login system user, and set modes on units (0644), the collector's config directories (0750) and env files (0600 for the agent, 0640 for the collector). Releases are not signed, so the checksums show only that an archive matches its release page. | Partly mitigated |
| Vulnerable dependencies | The Go toolchain and modules are pinned in `go.mod` and `go.sum`. CI runs `govulncheck` on every pull request and every push to `main`, and checks that it builds with the toolchain in `go.mod`; releases are built with the same toolchain. | Mitigated |
| Data kept on the collector | Batches, including process names and destinations, are deleted after `--retention` (7 days by default). Whoever runs a collector can read all data agents send to it. | By design |

## Hardening in the systemd units

Both units in `deploy/systemd/` run as dedicated users with `NoNewPrivileges`,
`ProtectSystem=strict`, private `/tmp` and devices, read-only kernel tunables,
modules, logs and cgroups, a system call allow list, `UMask=0077` and a memory
limit. The agent keeps CAP_BPF and CAP_PERFMON only; the collector has no
capabilities and also hides other processes (`ProtectProc=invisible`). The agent
cannot hide `/proc`: it reads other processes' entries to name them.

## Later work

Mutual TLS or agent enrollment, a `Host` check or socket-only access for the
agent's local API, rate limiting, signed releases, and a separate migration
role.
