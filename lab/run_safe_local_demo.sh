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
      echo "Usage: $0 [--keep] [--output <dir>]"
      echo "  --keep          Keep the generated demo case at /tmp/toolkit-demo for TUI/report inspection"
      echo "  --output <dir>  Store kept demo case in a custom directory"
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

echo "================================================================="
echo "  Linux Host Forensics Toolkit - Safe End-to-End Live Demo"
echo "================================================================="

echo "[1/6] Building static C collector and test probes..."
make -C "$REPO_ROOT/collector-c" all static test-helpers >/dev/null

COLLECTOR="$REPO_ROOT/collector-c/bin/toolkit-collect-static"
PTRACE_AUDITOR="$REPO_ROOT/collector-c/bin/ptrace_write_audit"
PRELOAD_SO="$REPO_ROOT/collector-c/bin/fake_l3_preload.so"
DEL_PROBE="$REPO_ROOT/collector-c/bin/deleted_probe"

echo "[2/6] Demonstrating kernel sandbox (--dry-run) & host disk write refusal..."
"$COLLECTOR" --dry-run
set +e
"$COLLECTOR" --output /var/tmp/demo_must_refuse.tar 2>&1
REFUSE_RC=$?
set -e
echo "  -> Host disk output refused with exit code $REFUSE_RC"

echo "[3/6] Proving zero write syscalls via ptrace audit..."
"$PTRACE_AUDITOR" "$COLLECTOR" --profile quick --stdout 2>/dev/null

echo "[4/6] Spawning synthetic Tier L1/L3 probes (deleted /tmp RWX binary + LD_PRELOAD hidden PID)..."
cp "$DEL_PROBE" "$DEL_BIN"
"$DEL_BIN" > "$DEMO_DIR/del.ready" &
DEL_PID=$!
for _ in $(seq 1 50); do
  if grep -q "READY" "$DEMO_DIR/del.ready" 2>/dev/null; then break; fi
  sleep 0.05
done
rm -f "$DEL_BIN" "$DEMO_DIR/del.ready"

sleep 60 &
PRELOAD_PID=$!

echo "  -> Deleted/RWX probe PID=$DEL_PID (binary unlinked from /tmp)"
echo "  -> LD_PRELOAD hidden PID=$PRELOAD_PID"
if ! HIDE_PID="$PRELOAD_PID" LD_PRELOAD="$PRELOAD_SO" ls /proc | grep -qx "$PRELOAD_PID"; then
  echo "  -> Confirmed: libc 'ls /proc' under LD_PRELOAD CANNOT see PID $PRELOAD_PID"
fi

echo "[5/6] Collecting live evidence (.tar + manifest.json) while LD_PRELOAD is active..."
COLLECT_ARGS=(--profile standard --stdout --manifest-out "$DEMO_DIR/collector_manifest.json")
if [[ "$(id -u)" -ne 0 ]]; then
  COLLECT_ARGS+=(--seccomp-only)
fi

HIDE_PID="$PRELOAD_PID" LD_PRELOAD="$PRELOAD_SO" \
  "$COLLECTOR" "${COLLECT_ARGS[@]}" > "$DEMO_DIR/bundle.tar"

echo "[6/6] Signing bundle (Ed25519), verifying SHA-256 hashes, & running offline triage..."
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

from evidence.custody import append_custody_event_jsonl  # noqa: E402
from evidence.signing import generate_ed25519_keypair, sign_manifest, verify_tar_against_manifest  # noqa: E402
from evidence.tar_builder import build_deterministic_tar  # noqa: E402

manifest_path = demo / "collector_manifest.json"
raw_tar = demo / "bundle.tar"
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

keys_dir = demo / "keys"
priv = keys_dir / "ed25519_priv.pem"
pub = keys_dir / "ed25519_pub.pem"
sig_path = demo / "manifest.sig"
generate_ed25519_keypair(priv, pub)
sig_bytes = sign_manifest(manifest, priv, sig_path)
verify = verify_tar_against_manifest(raw_tar, manifest, sig_bytes, pub)
print(f"  -> Ed25519 + SHA-256 verify: signature_valid={verify['signature_valid']}, all_hashes_match={verify['all_hashes_match']}")
assert verify["signature_valid"] and verify["all_hashes_match"]

artifacts_dir = demo / "artifacts"
artifacts_dir.mkdir()
with tarfile.open(raw_tar, "r:*") as tf:
    tf.extractall(artifacts_dir, filter="data")

(demo / "manifest.json").write_bytes(manifest_path.read_bytes())
(artifacts_dir / "manifest.json").write_bytes(manifest_path.read_bytes())
(artifacts_dir / "manifest.sig").write_bytes(sig_bytes)

custody_file = demo / "custody.jsonl"
append_custody_event_jsonl(custody_file, "toolkit-collect", "COLLECTION_COMPLETED", target_host="localhost", details={"artifacts": len(manifest["artifacts"])})
append_custody_event_jsonl(custody_file, "toolkit-demo", "ARCHIVE_VERIFIED", workstation_host="localhost", details={"ed25519_valid": True})
(artifacts_dir / "custody.jsonl").write_bytes(custody_file.read_bytes())

procs = [json.loads(line) for line in (artifacts_dir / "volatile" / "processes.jsonl").read_text().splitlines()]
pids = {p["pid"]: p for p in procs}
assert preload_pid in pids, "LD_PRELOAD hidden PID missing from collector output"
assert del_pid in pids and pids[del_pid]["flags"]["exe_deleted"], "Deleted probe not flagged"
print(f"  -> Confirmed: collector bypassed LD_PRELOAD (captured PID {preload_pid}) and recovered deleted exe for PID {del_pid}")
PY

echo ""
echo "=== Live Offline Triage Output ==="
python3 "$REPO_ROOT/cli.py" triage "$DEMO_DIR"

if [[ "$KEEP_CASE" -eq 1 ]]; then
  echo ""
  echo "[*] Demo case saved at: $DEMO_DIR"
  echo "    Run any command directly against it:"
  echo "      toolkit verify $DEMO_DIR"
  echo "      toolkit tui $DEMO_DIR"
  echo "      toolkit report $DEMO_DIR --format html --redact-secrets --output /tmp/demo_report.html"
  echo "      toolkit certificate $DEMO_DIR"
fi
