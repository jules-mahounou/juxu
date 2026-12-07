#!/usr/bin/env bash
# Installe juxu comme service systemd (serveur Linux) : demarrage auto + relance.
set -e

DIR="$(cd "$(dirname "$0")" && pwd)"
PY="$(command -v python3)"
USER_NAME="$(whoami)"
UNIT="/etc/systemd/system/juxu.service"

sudo tee "$UNIT" >/dev/null <<EOF
[Unit]
Description=Collecteur juxu (services exposes du Benin)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$USER_NAME
WorkingDirectory=$DIR
ExecStart=$PY $DIR/bjscan.py daemon
Restart=always
RestartSec=60

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now juxu

echo "Service juxu installe et demarre."
echo "Suivi : journalctl -u juxu -f   (ou $DIR/juxu.log)"
echo "Arret : sudo systemctl disable --now juxu"
