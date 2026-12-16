#!/usr/bin/env bash
# Safe, zero-host-mutation end-to-end live demo across Member 1, Member 2 & Member 3.
# Runs completely in a temporary directory without root privileges or OS edits.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
KEEP_CASE=0

for arg in "$@"; do
  case "$arg" in
    --keep) KEEP_CASE=1 ;;
    -h|--help)
      echo "Usage: $0 [--keep]"
      echo "  --keep   Keep the generated demo case directory in /tmp for interactive TUI inspection"
      exit 0
      ;;
    *) echo "Unknown arg: $arg" >&2; exit 2 ;;
  esac
done

DEMO_DIR="$(mktemp -d /tmp/toolkit_demo_XXXXXX)"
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
rm -f "$DEL_BIN"

sleep 60 &
PRELOAD_PID=$!

echo "  -> Deleted/RWX probe PID=$DEL_PID (binary unlinked from /tmp)"
echo "  -> LD_PRELOAD hidden PID=$PRELOAD_PID"
if ! HIDE_PID="$PRELOAD_PID" LD_PRELOAD="$PRELOAD_SO" ls /proc | grep -qx "$PRELOAD_PID"; then
  echo "  -> Confirmed: libc 'ls /proc' under LD_PRELOAD CANNOT see PID $PRELOAD_PID"
fi

echo "[5/6] Collecting live evidence (.tar + manifest.json) while LD_PRELOAD is active..."
COLLECT_ARGS=(--profile standard --stdout --manifest-out "$DEMO_DIR/manifest.json")
if [[ "$(id -u)" -ne 0 ]]; then
  COLLECT_ARGS+=(--seccomp-only)
fi

HIDE_PID="$PRELOAD_PID" LD_PRELOAD="$PRELOAD_SO" \
  "$COLLECTOR" "${COLLECT_ARGS[@]}" > "$DEMO_DIR/bundle.tar"

echo "[6/6] Signing bundle (Ed25519), verifying SHA-256 hashes, & running Member 3 offline triage..."
python3 - "$REPO_ROOT" "$DEMO_DIR" "$DEL_PID" "$PRELOAD_PID" <<'PY'
import importlib.util
import json
import sys
import tarfile
from pathlib import Path

repo = Path(sys.argv[1])
demo = Path(sys.argv[2])
del_pid = int(sys.argv[3])
preload_pid = int(sys.argv[4])

sys.path.insert(0, str(repo))

# Load evidence submodules safely without failing if evidence/__init__.py has stale exports
def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod

manifest_mod = load_mod("evidence.manifest", repo / "evidence" / "manifest.py")
# Inject evidence.manifest into sys.modules for signing.py's relative import
sys.modules["evidence"] = type(sys)("evidence")
sys.modules["evidence"].__path__ = [str(repo / "evidence")]
sys.modules["evidence.manifest"] = manifest_mod

signing_mod = load_mod("evidence.signing", repo / "evidence" / "signing.py")
custody_mod = load_mod("evidence.custody", repo / "evidence" / "custody.py")

manifest_path = demo / "manifest.json"
tar_path = demo / "bundle.tar"
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

priv = demo / "analyst_ed25519.priv.pem"
pub = demo / "analyst_ed25519.pub.pem"
sig_path = demo / "manifest.sig"
signing_mod.generate_ed25519_keypair(priv, pub)
sig_bytes = signing_mod.sign_manifest(manifest, priv, sig_path)
verify = signing_mod.verify_tar_against_manifest(tar_path, manifest, sig_bytes, pub)
print(f"  -> Ed25519 + SHA-256 verify: signature_valid={verify['signature_valid']}, all_hashes_match={verify['all_hashes_match']}")
assert verify["signature_valid"] and verify["all_hashes_match"]

case_dir = demo / "case_unpacked"
case_dir.mkdir()
with tarfile.open(tar_path, "r:*") as tf:
    tf.extractall(case_dir, filter="data")

(case_dir / "manifest.json").write_bytes(manifest_path.read_bytes())
(case_dir / "manifest.sig").write_bytes(sig_bytes)

custody_file = case_dir / "custody.jsonl"
custody_mod.append_custody_event_jsonl(custody_file, "toolkit-collect", "COLLECTION_COMPLETED", target_host="localhost", details={"artifacts": len(manifest["artifacts"])})
custody_mod.append_custody_event_jsonl(custody_file, "toolkit-demo", "ARCHIVE_VERIFIED", workstation_host="localhost", details={"ed25519_valid": True})

procs = [json.loads(line) for line in (case_dir / "volatile" / "processes.jsonl").read_text().splitlines()]
pids = {p["pid"]: p for p in procs}
assert preload_pid in pids, "LD_PRELOAD hidden PID missing from collector output"
assert del_pid in pids and pids[del_pid]["flags"]["exe_deleted"], "Deleted probe not flagged"
print(f"  -> Confirmed: collector bypassed LD_PRELOAD (captured PID {preload_pid}) and recovered deleted exe for PID {del_pid}")
PY

echo ""
echo "=== Live Member 3 Offline Triage Output ==="
python3 -m detection.cli triage "$DEMO_DIR/case_unpacked" --public-key "$DEMO_DIR/analyst_ed25519.pub.pem"

if [[ "$KEEP_CASE" -eq 1 ]]; then
  echo ""
  echo "[*] Demo artifacts kept at: $DEMO_DIR/case_unpacked"
  echo "    Launch interactive TUI with:"
  echo "    python3 -m tui.app $DEMO_DIR/case_unpacked --public-key $DEMO_DIR/analyst_ed25519.pub.pem"
fi
