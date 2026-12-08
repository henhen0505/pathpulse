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
    echo "error: $BINARY not found; in a source checkout, run 'make build-collector' first" >&2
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
echo "  Complete these steps in order (details: docs/DEPLOY.md):"
echo ""
echo "  1. Provision a TLS certificate and key (e.g. Let's Encrypt)"
echo "     and place them at:"
echo "       $CONFIG_DIR/tls/cert.pem"
echo "       $CONFIG_DIR/tls/key.pem   (mode 0640, root:$SERVICE_USER)"
echo ""
echo "  2. Create the PostgreSQL database, then set the collector DSN"
echo "     (and any extra serve flags) in the environment file:"
echo "       sudoedit $CONFIG_DIR/env"
echo "         PATHPULSE_COLLECTOR_DSN=\"postgres://...\""
echo "         PATHPULSE_COLLECTOR_ARGS=\"--listen 0.0.0.0:8443\""
echo "     Keep the double quotes: a DSN can contain '&', and step 5"
echo "     reads this file with the shell."
echo "     sudoedit keeps the password out of your shell history and"
echo "     leaves the file's owner and mode as they are."
echo ""
echo "  3. Start the collector. Its first start applies the migrations:"
echo "       systemctl start pathpulse-collector"
echo ""
echo "  4. Create the read-only dashboard role (needs the tables from"
echo "     step 3), as a database superuser:"
echo "       psql \"\$ADMIN_DSN\" -v ON_ERROR_STOP=1 \\"
echo "            -v dash_password=\"\$PATHPULSE_DASHBOARD_DB_PASSWORD\" \\"
echo "            -v dbname=pathpulse -f $REPO_ROOT/deploy/postgres/roles.sql"
echo ""
echo "  5. Provision the first agent token:"
echo "       sudo sh -c 'set -a; . $CONFIG_DIR/env; exec pathpulse-collector create-agent --label <name>'"
echo "     Record the printed token somewhere safe: it cannot be"
echo "     recovered (only its hash is stored)."
echo ""
echo "  status:     systemctl status pathpulse-collector"
echo "  logs:       journalctl -u pathpulse-collector -f"
echo "------------------------------------------------------------"
