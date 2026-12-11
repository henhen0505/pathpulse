# PathPulse deployment guide

## Binaries and trust boundaries

| Binary | Role | Privilege | Runs on |
|---|---|---|---|
| `pathpulse` | Agent: eBPF flight recorder | CAP_BPF, CAP_PERFMON (local daemon) | Each monitored host |
| `pathpulse-collector` | Collector: HTTPS ingest, dashboard, Postgres storage | Unprivileged network service | A single server |

The agent and collector are in different trust domains. The agent sends
batches to the collector over HTTPS; the collector never sends control
messages back (ADR 0006).

## Collector environment

### Required

- **`PATHPULSE_COLLECTOR_DSN`** (env var, set in `/etc/pathpulse-collector/env`):
  PostgreSQL connection string. The environment file must be
  `root:pathpulse-collector` owned, mode `0640`, and never committed to the
  repository.
- **TLS certificate and key** (`--tls-cert`, `--tls-key`): TLS is mandatory.
  Use Let's Encrypt or your organization's CA. The systemd unit expects
  `/etc/pathpulse-collector/tls/cert.pem` and `key.pem` by default; edit
  `ExecStart` in the unit if your paths differ.

### Optional flags

- `--listen` (default `127.0.0.1:8443`): listen address.
- `--retention` (default `168h` / 7 days): delete batches older than this.
- `--retention-interval` (default `1h`): how often the retention loop runs.
- `--demo-agent-id`: agent UUID shown on the public dashboard. When unset,
  the dashboard 404s every agent detail page.

## One-time setup

### 1. Database

Create a PostgreSQL database. Migrations run automatically on collector
startup (advisory-locked, idempotent). No manual `migrate` step is needed.

After the first successful startup, run the read-only dashboard role
recipe as a superuser:

```sh
psql "$ADMIN_DSN" -v ON_ERROR_STOP=1 \
     -v dash_password="$PATHPULSE_DASHBOARD_DB_PASSWORD" \
     -v dbname=pathpulse -f deploy/postgres/roles.sql
```

### 2. Agent provisioning

```sh
pathpulse-collector create-agent --label <descriptive-name>
```

This prints the `agent_id` and a bearer `token`. The token is shown once
and cannot be recovered (only its SHA-256 hash is stored).

Configure the agent with the printed token via environment variable
(preferred) or flag:

- **Environment variable (recommended):** `PATHPULSE_COLLECTOR_TOKEN`
  (visible only to the agent's UID via `/proc/PID/environ`).
- **Flag:** `--collector-token` (exposed via `/proc/PID/cmdline`, which is
  world-readable on Linux; avoid in production).

### 3. Install

```sh
make install-collector   # builds, installs binary + systemd unit
# Then follow the printed post-install checklist.
```

## Replacing an agent token

Replace a token when it may have leaked, or to cut an agent off. The
collector looks the token up on every request, so once the command returns
every new request with the old token gets 401. A request that was already
authenticated can still finish (within about 40 seconds).

```sh
# Find the agent's id.
sudo sh -c 'set -a; . /etc/pathpulse-collector/env; exec pathpulse-collector list-agents'
# Issue a new token. The old one is rejected from now on.
sudo sh -c 'set -a; . /etc/pathpulse-collector/env; exec pathpulse-collector rotate-token --agent-id <agent_id>'
```

The new token is printed once. On the agent host, put it in
`/etc/pathpulse/env` as `PATHPULSE_COLLECTOR_TOKEN=...` (root:root, mode
0600) and run `sudo systemctl restart pathpulse`. Until the agent restarts,
the collector answers its batches with 401 and the agent drops them
(counted in `go_batches_failed`), so do both steps together.

To revoke an agent's access, rotate its token, discard the printed one,
and stop that agent.

## Batch limits

The collector rejects a batch with 422 (the agent drops it and counts it in
`go_batches_failed`) when:

- it has more than 10,000 edges, a `command` over 64 bytes, more than 256
  counters, or a counter name over 64 bytes;
- its window is longer than 1 hour, or ends more than 10 minutes after the
  collector's current time.

The agent's own batches stay far below the size limits. Keep the agent
host's clock in sync (NTP or systemd-timesyncd), and keep the agent's
`--window` (default 5s) at 10 minutes or less: with a longer window, the
last batch, flushed at shutdown with its end still in the future, is
rejected.

## Retention

The collector runs a background goroutine that deletes batches older than
`--retention` in bounded chunks (1000 rows per iteration, 100 ms pause
between iterations). `ON DELETE CASCADE` on `edge_summaries.batch_id`
handles the child rows. No manual cron job is needed.
