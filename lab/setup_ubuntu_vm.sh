#!/usr/bin/env bash
# Prepare and boot a genuine Ubuntu 24.04 KVM/QEMU guest with real sshd, auditd, cron, and journald
# for Phase 1 live screen recordings and Phase 2 isolated VM testing.
set -euo pipefail

VM_DIR="${TOOLKIT_VM_DIR:-/tmp/toolkit-ubuntu-vm}"
SSH_PORT="${TOOLKIT_VM_SSH_PORT:-2222}"
IMG_URL="https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"
BASE_IMG="$VM_DIR/noble-server-cloudimg-amd64.img"
OVERLAY_IMG="$VM_DIR/vm-disk.qcow2"
SEED_ISO="$VM_DIR/seed.iso"
KEY_PATH="$VM_DIR/vm_id_ed25519"

for bin in qemu-system-x86_64 qemu-img ssh-keygen curl; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "[!] Missing required dependency: $bin" >&2
    exit 1
  fi
done

mkdir -p "$VM_DIR"
if [ ! -f "$KEY_PATH" ]; then
  ssh-keygen -t ed25519 -N "" -f "$KEY_PATH" -C "toolkit-lab-analyst" >/dev/null
fi
PUB_KEY="$(cat "${KEY_PATH}.pub")"

if [ ! -f "$BASE_IMG" ]; then
  echo "[*] Downloading official Ubuntu 24.04 cloud image to $BASE_IMG..."
  curl -fL --retry 3 -o "$BASE_IMG" "$IMG_URL"
fi

echo "[*] Creating fresh disposable overlay disk ($OVERLAY_IMG)..."
rm -f "$OVERLAY_IMG"
qemu-img create -f qcow2 -F qcow2 -b "$BASE_IMG" "$OVERLAY_IMG" 10G >/dev/null

cat > "$VM_DIR/meta-data" <<EOF
instance-id: toolkit-vm-01
local-hostname: toolkit-ubuntu-vm
EOF

cat > "$VM_DIR/user-data" <<EOF
#cloud-config
users:
  - name: analyst
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - $PUB_KEY
ssh_pwauth: false
package_update: true
packages:
  - auditd
  - audispd-plugins
  - cron
  - curl
runcmd:
  - |
    cat > /etc/audit/rules.d/toolkit-eval.rules <<'AUD'
    -a always,exit -F arch=b64 -S execve -k susp_activity
    -w /etc/cron.d -p wa -k cron_mod
    -w /etc/systemd/system -p wa -k systemd_mod
    AUD
  - augenrules --load || true
  - systemctl restart auditd || true
EOF

if command -v cloud-localds >/dev/null 2>&1; then
  cloud-localds "$SEED_ISO" "$VM_DIR/user-data" "$VM_DIR/meta-data"
elif command -v xorriso >/dev/null 2>&1; then
  xorriso -as genisoimage -output "$SEED_ISO" -volid cidata -joliet -rock "$VM_DIR/user-data" "$VM_DIR/meta-data" >/dev/null 2>&1
elif command -v mkisofs >/dev/null 2>&1; then
  mkisofs -output "$SEED_ISO" -volid cidata -joliet -rock "$VM_DIR/user-data" "$VM_DIR/meta-data" >/dev/null 2>&1
else
  echo "[!] Need cloud-localds, xorriso, or mkisofs to build cloud-init seed.iso." >&2
  exit 1
fi

KVM_FLAG=""
if [ -w /dev/kvm ]; then
  KVM_FLAG="-enable-kvm -cpu host"
fi

echo "[*] Booting Ubuntu 24.04 VM (SSH ready on localhost:$SSH_PORT once cloud-init completes)..."
echo "    Connect: ssh -i $KEY_PATH -p $SSH_PORT analyst@127.0.0.1"
exec qemu-system-x86_64 \
  $KVM_FLAG \
  -m 2048 -smp 2 \
  -drive "file=$OVERLAY_IMG,format=qcow2,if=virtio" \
  -drive "file=$SEED_ISO,format=raw,if=virtio" \
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22" \
  -device virtio-net-pci,netdev=net0 \
  -nographic
