#!/usr/bin/env bash
# Deploy the hourly 14-day longitudinal baseline collector timer on a Linux systemd host.
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Run with sudo: sudo bash $0" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
install -d -m 700 /var/lib/toolkit-baselines/cases
install -m 644 "$SCRIPT_DIR/toolkit-baseline.service" /etc/systemd/system/toolkit-baseline.service
install -m 644 "$SCRIPT_DIR/toolkit-baseline.timer" /etc/systemd/system/toolkit-baseline.timer
systemctl daemon-reload
systemctl enable --now toolkit-baseline.timer
systemctl start toolkit-baseline.service
systemctl status toolkit-baseline.timer --no-pager
