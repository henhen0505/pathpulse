#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
SERVICE_USER="pathpulse-collector"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BINARY="$REPO_ROOT/bin/pathpulse-collector"
CONFIG_DIR="/etc/pathpulse-collector"

if [ "$(id -u)" -ne 0 ]; then
    echo "error: must run as root" >&2
    exit 1
fi

if [ ! -f "$BINARY" ]; then
    echo "error: $BINARY not found; run 'make build-collector' first" >&2
    exit 1
fi

if ! id "$SERVICE_USER" &>/dev/null; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
    echo "created system user $SERVICE_USER"
fi

install -m 0755 "$BINARY" "$INSTALL_DIR/pathpulse-collector"
echo "installed $INSTALL_DIR/pathpulse-collector"

install -d -m 0750 -o root -g "$SERVICE_USER" "$CONFIG_DIR"
install -d -m 0750 -o root -g "$SERVICE_USER" "$CONFIG_DIR/tls"

if [ ! -f "$CONFIG_DIR/env" ]; then
    install -m 0640 -o root -g "$SERVICE_USER" /dev/null "$CONFIG_DIR/env"
    echo "created $CONFIG_DIR/env (empty -- you must set PATHPULSE_COLLECTOR_DSN)"
fi

install -m 0644 "$SCRIPT_DIR/systemd/pathpulse-collector.service" /etc/systemd/system/pathpulse-collector.service
echo "installed /etc/systemd/system/pathpulse-collector.service"

systemctl daemon-reload
systemctl enable pathpulse-collector
echo "enabled pathpulse-collector.service"

echo ""
echo "------------------------------------------------------------"
echo "  Before starting the service, complete these steps:"
echo ""
echo "  1. Provision a TLS certificate and key (e.g. Let's Encrypt)"
echo "     and place them at:"
echo "       $CONFIG_DIR/tls/cert.pem"
echo "       $CONFIG_DIR/tls/key.pem"
echo ""
echo "  2. Create the PostgreSQL database and run the read-only"
echo "     dashboard role recipe:"
echo "       psql \"\$ADMIN_DSN\" -f $REPO_ROOT/deploy/postgres/roles.sql"
echo ""
echo "  3. Set the collector DSN in the environment file:"
echo "       echo 'PATHPULSE_COLLECTOR_DSN=postgres://...' > $CONFIG_DIR/env"
echo "       chown root:$SERVICE_USER $CONFIG_DIR/env"
echo "       chmod 0640 $CONFIG_DIR/env"
echo ""
echo "  4. Provision the first agent token:"
echo "       pathpulse-collector create-agent --label <name>"
echo "     Record the printed token somewhere safe -- it cannot"
echo "     be recovered (only its hash is stored)."
echo ""
echo "  start with: systemctl start pathpulse-collector"
echo "  status:     systemctl status pathpulse-collector"
echo "  logs:       journalctl -u pathpulse-collector -f"
echo "------------------------------------------------------------"
