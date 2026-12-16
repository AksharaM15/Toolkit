#!/usr/bin/env bash
# Tier L2: Anti-forensics evasion fixtures (log truncation + timestomping)
# for disposable lab VMs.
set -euo pipefail

CONFIRM=0
CLEANUP=0
LAB_DIR="/opt/toolkit-lab-tier2"

for arg in "$@"; do
  case "$arg" in
    --confirm-lab-vm) CONFIRM=1 ;;
    --cleanup) CLEANUP=1 ;;
    -h|--help)
      echo "Usage: $0 --confirm-lab-vm [--cleanup]"
      exit 0
      ;;
    *) echo "Unknown arg: $arg" >&2; exit 2 ;;
  esac
done

if [[ "$CONFIRM" -ne 1 ]]; then
  echo "[!] Refused: pass --confirm-lab-vm ONLY inside a disposable lab VM/container." >&2
  exit 2
fi

if [[ "$CLEANUP" -eq 1 ]]; then
  echo "[*] Cleaning up Tier L2 artifacts..."
  rm -rf "$LAB_DIR"
  if [[ -f /var/log/auth.log.toolkit-lab.bak ]]; then
    mv /var/log/auth.log.toolkit-lab.bak /var/log/auth.log
  fi
  echo "[+] Tier L2 cleanup complete."
  exit 0
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "[!] Must run as root inside the disposable lab VM." >&2
  exit 1
fi

echo "[*] Planting Tier L2 anti-forensics artifacts..."
mkdir -p "$LAB_DIR"

# 1. Timestomped binary/dropper (mtime pushed back to 2020 -> mtime < btime & mtime < ctime)
cat >"$LAB_DIR/stomped_dropper.sh" <<'EOF'
#!/bin/sh
echo "toolkit-lab-tier2-timestomp"
EOF
chmod 0755 "$LAB_DIR/stomped_dropper.sh"
touch -m -d "2020-01-15T00:00:00Z" "$LAB_DIR/stomped_dropper.sh"

# 2. Zero-byte truncated auth log simulation (preserve backup first)
if [[ -f /var/log/auth.log ]] && [[ ! -f /var/log/auth.log.toolkit-lab.bak ]]; then
  cp -a /var/log/auth.log /var/log/auth.log.toolkit-lab.bak
fi
: > /var/log/auth.log

echo "[+] Tier L2 setup complete ($LAB_DIR/stomped_dropper.sh + truncated /var/log/auth.log)."
