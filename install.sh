#!/usr/bin/env bash
# Analyst workstation setup script ONLY.
# NEVER run install.sh on a suspected compromised Linux target host.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "=== Linux Host Forensics Toolkit (Workstation Setup) ==="
echo "[!] Reminder: Install ONLY on your clean analyst workstation, never on a suspect server."

if ! command -v python3 >/dev/null 2>&1; then
  echo "[!] python3 (>=3.11) is required on the workstation." >&2
  exit 1
fi

if ! python3 -c "import cryptography" >/dev/null 2>&1; then
  echo "[*] Installing Python dependencies from pyproject.toml..."
  python3 -m pip install --user -e "$SCRIPT_DIR"
fi

if command -v gcc >/dev/null 2>&1; then
  echo "[*] Building static target collector (collector-c/bin/toolkit-collect-static)..."
  make -C "$SCRIPT_DIR/collector-c" all static bench-static test-helpers
else
  echo "[!] gcc not found; skipping C collector build." >&2
fi

echo "[*] Running workstation health check (python3 cli.py doctor)..."
python3 "$SCRIPT_DIR/cli.py" doctor
echo "[+] Workstation ready."
