#!/usr/bin/env bash
set -euo pipefail

# Installs the agent from a source checkout (after `make build`) or from an
# extracted release archive, which has the same bin/ and deploy/ layout.

INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
SERVICE_USER="pathpulse"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BINARY="$REPO_ROOT/bin/pathpulse"
CONFIG_DIR="/etc/pathpulse"

if [ "$(id -u)" -ne 0 ]; then
    echo "error: must run as root" >&2
    exit 1
fi

if [ ! -f "$BINARY" ]; then
    echo "error: $BINARY not found; in a source checkout, run 'make build' first" >&2
    exit 1
fi

if ! id "$SERVICE_USER" &>/dev/null; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
    echo "created system user $SERVICE_USER"
fi

install -m 0755 "$BINARY" "$INSTALL_DIR/pathpulse"
echo "installed $INSTALL_DIR/pathpulse: $("$INSTALL_DIR/pathpulse" version)"

# Collector settings are optional. The unit reads them from this file, which
# holds a bearer token, so only root may read it.
install -d -m 0755 "$CONFIG_DIR"
if [ ! -e "$CONFIG_DIR/env" ]; then
    install -m 0600 -o root -g root /dev/null "$CONFIG_DIR/env"
    cat >"$CONFIG_DIR/env" <<'EOF'
# Optional: send window summaries to a PathPulse collector. Fill in and
# uncomment both lines, then run: systemctl restart pathpulse
#PATHPULSE_RUN_ARGS=--collector-url https://HOST/api/v1/ingest --agent-id UUID
#PATHPULSE_COLLECTOR_TOKEN=
EOF
    echo "created $CONFIG_DIR/env (collector settings, optional)"
fi

install -m 0644 "$SCRIPT_DIR/systemd/pathpulse.service" /etc/systemd/system/pathpulse.service
echo "installed /etc/systemd/system/pathpulse.service"

systemctl daemon-reload
systemctl enable pathpulse
echo "enabled pathpulse.service"

echo ""
echo "start with: systemctl start pathpulse"
echo "check:      pathpulse doctor"
echo "status:     systemctl status pathpulse"
echo "logs:       journalctl -u pathpulse -f"
