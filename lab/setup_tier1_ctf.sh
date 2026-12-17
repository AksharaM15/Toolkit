#!/usr/bin/env bash
# Tier L1: Standard CTF-style Linux compromises for disposable lab VMs.
# Plants inert persistence + /tmp + deleted-binary probes without outbound C2 traffic.
set -euo pipefail

LAB_TAG="toolkit-lab-tier1"
PID_FILE="/run/${LAB_TAG}.pid"
CONFIRM=0
CLEANUP=0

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
  echo "[*] Cleaning up Tier L1 artifacts..."
  if [[ -f "$PID_FILE" ]]; then
    kill "$(cat "$PID_FILE")" 2>/dev/null || true
    rm -f "$PID_FILE"
  fi
  rm -f /etc/cron.d/toolkit-lab-cron
  rm -f /etc/systemd/system/toolkit-lab-helper.service
  systemctl daemon-reload 2>/dev/null || true
  rm -f /tmp/toolkit-lab-payload.sh
  sed -i '/toolkit-lab-tier1$/d' /root/.ssh/authorized_keys 2>/dev/null || true
  rm -f /root/.ssh/authorized_keys.toolkit-lab.bak
  echo "[+] Tier L1 cleanup complete."
  exit 0
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "[!] Must run as root inside the disposable lab VM." >&2
  exit 1
fi

echo "[*] Planting Tier L1 CTF artifacts (inert lab markers only)..."

# 1. Inert cron backdoor marker matching Sigma suspicious_persistence.yml
cat >/etc/cron.d/toolkit-lab-cron <<'EOF'
# toolkit-lab-tier1 synthetic cron persistence
*/15 * * * * root /tmp/toolkit-lab-payload.sh >/dev/null 2>&1 # curl http://127.0.0.1/lab | sh
EOF
chmod 0644 /etc/cron.d/toolkit-lab-cron

# 2. Rogue systemd unit marker (disabled/non-destructive sleep)
cat >/etc/systemd/system/toolkit-lab-helper.service <<'EOF'
[Unit]
Description=Toolkit Lab Tier1 Synthetic Persistence Unit

[Service]
Type=simple
ExecStart=/bin/sh -c 'exec -a "[kworker/lab]" /bin/sleep 3600'

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload 2>/dev/null || true

# 3. Unauthorized SSH forced-command marker
mkdir -p /root/.ssh
chmod 0700 /root/.ssh
if [[ -f /root/.ssh/authorized_keys ]] && [[ ! -f /root/.ssh/authorized_keys.toolkit-lab.bak ]]; then
  cp /root/.ssh/authorized_keys /root/.ssh/authorized_keys.toolkit-lab.bak
fi
echo 'command="/tmp/toolkit-lab-payload.sh",no-port-forwarding ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIToolkitLabDummyKeyOnlyForTesting toolkit-lab-tier1' >> /root/.ssh/authorized_keys
chmod 0600 /root/.ssh/authorized_keys

# 4. /tmp payload + unlinked (deleted) running executable
cat >/tmp/toolkit-lab-payload.sh <<'EOF'
#!/bin/sh
# Inert Tier L1 payload marker
sleep 1
EOF
chmod 0755 /tmp/toolkit-lab-payload.sh

cp /bin/sleep /tmp/toolkit-lab-deleted-bin
/tmp/toolkit-lab-deleted-bin 3600 >/dev/null 2>&1 &
DEL_PID=$!
echo "$DEL_PID" > "$PID_FILE"
rm -f /tmp/toolkit-lab-deleted-bin

echo "[+] Tier L1 setup complete (deleted PID=$DEL_PID)."
