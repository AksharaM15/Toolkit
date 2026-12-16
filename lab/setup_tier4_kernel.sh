#!/usr/bin/env bash
# Tier L4: Isolated kernel-visibility & LKM/eBPF boundary check harness.
# Intentionally does NOT compile or insmod destructive kernel rootkits; instead
# verifies taint flags, /proc/modules vs /sys/module/*/initstate, bpf() query
# visibility, and checks whether external memory acquisition (avml) is present.
set -euo pipefail

CONFIRM=0

for arg in "$@"; do
  case "$arg" in
    --confirm-lab-vm) CONFIRM=1 ;;
    -h|--help)
      echo "Usage: $0 --confirm-lab-vm"
      exit 0
      ;;
    *) echo "Unknown arg: $arg" >&2; exit 2 ;;
  esac
done

if [[ "$CONFIRM" -ne 1 ]]; then
  echo "[!] Refused: pass --confirm-lab-vm ONLY inside an isolated lab VM." >&2
  exit 2
fi

echo "=== Tier L4 Kernel / eBPF Visibility Baseline ==="
echo "kernel_release=$(uname -r)"
echo "kernel_tainted=$(cat /proc/sys/kernel/tainted 2>/dev/null || echo unknown)"
echo "lsm=$(cat /sys/kernel/security/lsm 2>/dev/null || echo unknown)"
echo "proc_modules_count=$(wc -l < /proc/modules 2>/dev/null || echo 0)"
echo "sys_module_initstate_count=$(find /sys/module -maxdepth 2 -name initstate 2>/dev/null | wc -l)"

if command -v bpftool >/dev/null 2>&1; then
  echo "bpftool_progs=$(bpftool prog list 2>/dev/null | grep -c '^[0-9]' || echo unavailable)"
else
  echo "bpftool=not_installed"
fi

if command -v avml >/dev/null 2>&1; then
  echo "avml=available (full RAM acquisition hook ready for suspected L4 rootkits)"
else
  echo "avml=not_installed (see docs/limitations.md for L4 external memory acquisition)"
fi
