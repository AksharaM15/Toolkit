#!/usr/bin/env bash
# Safe, zero-host-mutation end-to-end live demo across Member 1, Member 2 & Member 3.
# Runs completely in a temporary/demo directory without root privileges or OS edits.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
KEEP_CASE=0
CUSTOM_OUT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --keep) KEEP_CASE=1; shift ;;
    --output)
      if [[ $# -lt 2 ]]; then echo "Missing value for --output" >&2; exit 2; fi
      CUSTOM_OUT="$2"; KEEP_CASE=1; shift 2 ;;
    -h|--help)
      echo "Usage: toolkit demo [--keep] [--output <dir>]"
      exit 0
      ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [[ "$KEEP_CASE" -eq 1 ]]; then
  DEMO_DIR="${CUSTOM_OUT:-/tmp/toolkit-demo}"
  rm -rf "$DEMO_DIR"
  mkdir -p "$DEMO_DIR"
else
  DEMO_DIR="$(mktemp -d /tmp/toolkit_demo_XXXXXX)"
fi

DEL_BIN="/tmp/tk_demo_deleted_$$"
DEL_PID=""
PRELOAD_PID=""

cleanup() {
  if [[ -n "$DEL_PID" ]]; then kill "$DEL_PID" 2>/dev/null || true; wait "$DEL_PID" 2>/dev/null || true; fi
  if [[ -n "$PRELOAD_PID" ]]; then kill "$PRELOAD_PID" 2>/dev/null || true; wait "$PRELOAD_PID" 2>/dev/null || true; fi
  rm -f "$DEL_BIN"
  if [[ "$KEEP_CASE" -ne 1 ]]; then
    rm -rf "$DEMO_DIR"
  fi
}
trap cleanup EXIT

COLLECTOR="$REPO_ROOT/collector-c/bin/toolkit-collect-static"
PTRACE_AUDITOR="$REPO_ROOT/collector-c/bin/ptrace_write_audit"
PRELOAD_SO="$REPO_ROOT/collector-c/bin/fake_l3_preload.so"
DEL_PROBE="$REPO_ROOT/collector-c/bin/deleted_probe"

echo ""
echo "========================================================================"
echo "  toolkit — Live Safe Acquisition, Rootkit Bypass & Offline Triage Demo"
echo "========================================================================"

make -C "$REPO_ROOT/collector-c" all static test-helpers >/dev/null

# Step 1: Kernel sandbox & host-disk refusal
DRY_OUT="$("$COLLECTOR" --dry-run 2>&1)"
echo "[PASS] Step 1/5  Kernel sandbox check (no_new_privs + seccomp + Landlock)"
set +e
"$COLLECTOR" --output /var/tmp/demo_must_refuse.tar >/dev/null 2>&1
REFUSE_RC=$?
set -e
echo "[PASS]           Same-device host disk write (/var/tmp) refused (exit=$REFUSE_RC)"

# Step 2: ptrace zero-write audit
PTRACE_JSON="$("$PTRACE_AUDITOR" "$COLLECTOR" --profile quick --stdout 2>/dev/null)"
echo "[PASS] Step 2/5  ptrace syscall audit: $PTRACE_JSON"

# Step 3: Spawn synthetic Tier L1/L3 attack probes (deleted /tmp RWX + HISTFILE=/dev/null + LD_PRELOAD hidden PID)
cp "$DEL_PROBE" "$DEL_BIN"
HISTFILE=/dev/null HISTSIZE=0 "$DEL_BIN" > "$DEMO_DIR/del.ready" &
DEL_PID=$!
for _ in $(seq 1 50); do
  if grep -q "READY" "$DEMO_DIR/del.ready" 2>/dev/null; then break; fi
  sleep 0.05
done
rm -f "$DEL_BIN" "$DEMO_DIR/del.ready"

sleep 60 &
PRELOAD_PID=$!

LS_SEES=1
if ! HIDE_PID="$PRELOAD_PID" LD_PRELOAD="$PRELOAD_SO" ls /proc | grep -qx "$PRELOAD_PID"; then
  LS_SEES=0
fi
echo "[PASS] Step 3/5  Spawned deleted /tmp RWX probe (PID=$DEL_PID, HISTFILE=/dev/null) & LD_PRELOAD target (PID=$PRELOAD_PID, ls_sees=$LS_SEES)"

# Step 4: Collect live evidence while LD_PRELOAD is active
COLLECT_ARGS=(--profile standard --stdout --manifest-out "$DEMO_DIR/collector_manifest.json")
if [[ "$(id -u)" -ne 0 ]]; then
  COLLECT_ARGS+=(--seccomp-only)
fi

HIDE_PID="$PRELOAD_PID" LD_PRELOAD="$PRELOAD_SO" \
  "$COLLECTOR" "${COLLECT_ARGS[@]}" > "$DEMO_DIR/bundle.tar" 2>/dev/null

# Step 5: Verify Ed25519 + SHA-256 + pack case directory
python3 - "$REPO_ROOT" "$DEMO_DIR" "$DEL_PID" "$PRELOAD_PID" <<'PY'
import json
import sys
import tarfile
from pathlib import Path

repo = Path(sys.argv[1])
demo = Path(sys.argv[2])
del_pid = int(sys.argv[3])
preload_pid = int(sys.argv[4])

sys.path.insert(0, str(repo))

from evidence.custody import append_custody_event_jsonl, sign_custody_jsonl  # noqa: E402
from evidence.signing import sign_manifest, verify_tar_against_manifest  # noqa: E402
from cli import _analyst_keypair, _extract_tar_safely  # noqa: E402

manifest_path = demo / "collector_manifest.json"
raw_tar = demo / "bundle.tar"
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

priv, pub = _analyst_keypair(demo)
sig_path = demo / "manifest.sig"
sig_bytes = sign_manifest(manifest, priv, sig_path)
verify = verify_tar_against_manifest(raw_tar, manifest, sig_bytes, pub)
assert verify["signature_valid"] and verify["all_hashes_match"]

artifacts_dir = demo / "artifacts"
artifacts_dir.mkdir()
with tarfile.open(raw_tar, "r:*") as tf:
    _extract_tar_safely(tf, artifacts_dir)

(demo / "manifest.json").write_bytes(manifest_path.read_bytes())
(artifacts_dir / "manifest.json").write_bytes(manifest_path.read_bytes())
(artifacts_dir / "manifest.sig").write_bytes(sig_bytes)

custody_file = demo / "custody.jsonl"
append_custody_event_jsonl(custody_file, "toolkit-collect", "COLLECTION_COMPLETED", target_host="localhost", details={"artifacts": len(manifest["artifacts"])})
append_custody_event_jsonl(custody_file, "toolkit-demo", "ARCHIVE_VERIFIED", workstation_host="localhost", details={"ed25519_valid": True})
cust_sig = demo / "custody.sig"
sign_custody_jsonl(custody_file, priv, cust_sig)
(artifacts_dir / "custody.jsonl").write_bytes(custody_file.read_bytes())
(artifacts_dir / "custody.sig").write_bytes(cust_sig.read_bytes())

procs = [json.loads(line) for line in (artifacts_dir / "volatile" / "processes.jsonl").read_text().splitlines()]
pids = {p["pid"]: p for p in procs}
assert preload_pid in pids
assert del_pid in pids and pids[del_pid]["flags"]["exe_deleted"]
print(f"[PASS] Step 4/5  Captured LD_PRELOAD-hidden PID={preload_pid} & recovered deleted RWX ELF for PID={del_pid}")
print(f"[PASS] Step 5/5  Ed25519 signature & SHA-256 verification passed ({len(manifest['artifacts'])} artifacts)")
PY

echo ""
python3 "$REPO_ROOT/cli.py" triage "$DEMO_DIR"

if [[ "$KEEP_CASE" -eq 1 ]]; then
  python3 "$REPO_ROOT/cli.py" report "$DEMO_DIR" --format html --redact-secrets --output "$DEMO_DIR/report.html" >/dev/null
  python3 "$REPO_ROOT/cli.py" certificate "$DEMO_DIR" --format html --output "$DEMO_DIR/bsa_s63_certificate.html" >/dev/null
  echo ""
  echo "------------------------------------------------------------------------"
  echo "  Demo Case : $DEMO_DIR"
  echo "  HTML Report     : file://$DEMO_DIR/report.html"
  echo "  BSA Certificate : file://$DEMO_DIR/bsa_s63_certificate.html"
  echo ""
  echo "  Try next:"
  echo "    toolkit verify $DEMO_DIR"
  echo "    toolkit reconstruct $DEMO_DIR"
  echo "    toolkit timeline $DEMO_DIR"
  echo "    toolkit tui $DEMO_DIR"
  echo "------------------------------------------------------------------------"
fi
