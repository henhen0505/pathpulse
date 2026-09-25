#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
SERVICE_USER="pathpulse"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BINARY="$REPO_ROOT/bin/pathpulse"

if [ "$(id -u)" -ne 0 ]; then
    echo "error: must run as root" >&2
    exit 1
fi

if [ ! -f "$BINARY" ]; then
    echo "error: $BINARY not found; run 'make build' first" >&2
    exit 1
fi

if ! id "$SERVICE_USER" &>/dev/null; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
    echo "created system user $SERVICE_USER"
fi

install -m 0755 "$BINARY" "$INSTALL_DIR/pathpulse"
echo "installed $INSTALL_DIR/pathpulse"

install -m 0644 "$SCRIPT_DIR/systemd/pathpulse.service" /etc/systemd/system/pathpulse.service
echo "installed /etc/systemd/system/pathpulse.service"

systemctl daemon-reload
systemctl enable pathpulse
echo "enabled pathpulse.service"

echo ""
echo "start with: systemctl start pathpulse"
echo "status:     systemctl status pathpulse"
echo "logs:       journalctl -u pathpulse -f"
