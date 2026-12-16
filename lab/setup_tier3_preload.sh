#!/usr/bin/env bash
# Tier L3: Userland LD_PRELOAD rootkit simulation for disposable lab VMs.
# Builds fake_l3_preload.so and hides a sleeper PID from libc tools (ps/ls)
# to verify raw-syscall immunity in toolkit-collect-static.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PRELOAD_SRC="$REPO_ROOT/collector-c/tests/fake_l3_preload.c"
PRELOAD_SO="/usr/local/lib/toolkit_lab_l3.so"
PID_FILE="/run/toolkit-lab-tier3.pid"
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
  echo "[*] Cleaning up Tier L3 LD_PRELOAD artifacts..."
  if [[ -f /etc/ld.so.preload ]]; then
    grep -v "toolkit_lab_l3.so" /etc/ld.so.preload > /etc/ld.so.preload.tmp || true
    if [[ -s /etc/ld.so.preload.tmp ]]; then
      mv /etc/ld.so.preload.tmp /etc/ld.so.preload
    else
      rm -f /etc/ld.so.preload /etc/ld.so.preload.tmp
    fi
  fi
  if [[ -f "$PID_FILE" ]]; then
    kill "$(cat "$PID_FILE")" 2>/dev/null || true
    rm -f "$PID_FILE"
  fi
  rm -f "$PRELOAD_SO" /tmp/toolkit-lab-l3-beacon
  echo "[+] Tier L3 cleanup complete."
  exit 0
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "[!] Must run as root inside the disposable lab VM." >&2
  exit 1
fi

echo "[*] Building Tier L3 LD_PRELOAD hook ($PRELOAD_SO)..."
gcc -O2 -Wall -Wextra -Werror -fPIC -shared "$PRELOAD_SRC" -o "$PRELOAD_SO" -ldl

cp /bin/sleep /tmp/toolkit-lab-l3-beacon
/tmp/toolkit-lab-l3-beacon 3600 >/dev/null 2>&1 &
L3_PID=$!
echo "$L3_PID" > "$PID_FILE"

echo "[+] Tier L3 process started (PID=$L3_PID)."
echo "    To test scoped hooking without modifying /etc/ld.so.preload:"
echo "      HIDE_PID=$L3_PID LD_PRELOAD=$PRELOAD_SO ps -p $L3_PID"
echo "    (System-wide /etc/ld.so.preload is NOT auto-enabled to keep SSH/shell stable;"
echo "     run: echo '$PRELOAD_SO' >> /etc/ld.so.preload inside an isolated VM if needed.)"
