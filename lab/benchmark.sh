#!/usr/bin/env bash
# Dynamic kernel probe, performance/ptrace proof, live tamper/diff verification, and regression benchmark.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
JSON_MODE=0

for arg in "$@"; do
  case "$arg" in
    --json) JSON_MODE=1 ;;
    -h|--help)
      echo "Usage: toolkit benchmark [--json]"
      exit 0
      ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

TMP_OUT="$(mktemp -d)"
DEL_BIN="/tmp/tk_bench_del_$$"
DEL_PID=""
cleanup() {
  if [[ -n "$DEL_PID" ]]; then kill "$DEL_PID" 2>/dev/null || true; wait "$DEL_PID" 2>/dev/null || true; fi
  rm -f "$DEL_BIN"
  rm -rf "$TMP_OUT"
}
trap cleanup EXIT

make -C "$REPO_ROOT/collector-c" all static bench-static test-helpers >/dev/null

COLLECTOR="$REPO_ROOT/collector-c/bin/toolkit-collect-static"
BENCH="$REPO_ROOT/collector-c/bench/bench_syscalls_static"
PTRACE="$REPO_ROOT/collector-c/bin/ptrace_write_audit"
DEL_PROBE="$REPO_ROOT/collector-c/bin/deleted_probe"

"$BENCH" --json > "$TMP_OUT/syscall_bench.json"

QUICK_MS=0; QUICK_BYTES=0
STD_MS=0; STD_BYTES=0
for profile in quick standard; do
  t0=$(date +%s%N)
  "$COLLECTOR" --profile "$profile" --stdout --manifest-out "$TMP_OUT/${profile}.manifest.json" > "$TMP_OUT/${profile}.tar" 2>/dev/null
  t1=$(date +%s%N)
  elapsed_ms=$(( (t1 - t0) / 1000000 ))
  tar_bytes=$(stat -c %s "$TMP_OUT/${profile}.tar")
  if [[ "$profile" == "quick" ]]; then
    QUICK_MS="$elapsed_ms"; QUICK_BYTES="$tar_bytes"
  else
    STD_MS="$elapsed_ms"; STD_BYTES="$tar_bytes"
  fi
done

"$PTRACE" "$COLLECTOR" --profile quick --stdout > "$TMP_OUT/ptrace.json" 2>/dev/null

# Dynamic live baseline vs compromised diff + tamper-detection proof
python3 "$REPO_ROOT/cli.py" local collect --profile quick --seccomp-only --allow-same-dev --output "$TMP_OUT/base_case" >/dev/null

cp "$DEL_PROBE" "$DEL_BIN"
HISTFILE=/dev/null HISTSIZE=0 "$DEL_BIN" > "$TMP_OUT/ready" &
DEL_PID=$!
for _ in $(seq 1 40); do
  if grep -q "READY" "$TMP_OUT/ready" 2>/dev/null; then break; fi
  sleep 0.05
done
rm -f "$DEL_BIN" "$TMP_OUT/ready"
python3 "$REPO_ROOT/cli.py" local collect --profile quick --seccomp-only --allow-same-dev --output "$TMP_OUT/comp_case" >/dev/null
kill "$DEL_PID" 2>/dev/null || true; wait "$DEL_PID" 2>/dev/null || true
DEL_PID=""

python3 "$REPO_ROOT/lab/score_ground_truth.py" --blind > "$TMP_OUT/blind.json"

python3 - "$REPO_ROOT" "$TMP_OUT" "$JSON_MODE" "$QUICK_MS" "$QUICK_BYTES" "$STD_MS" "$STD_BYTES" <<'PY'
import json
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

repo = Path(sys.argv[1])
tmp = Path(sys.argv[2])
json_mode = sys.argv[3] == "1"
q_ms, q_bytes = int(sys.argv[4]), int(sys.argv[5])
s_ms, s_bytes = int(sys.argv[6]), int(sys.argv[7])

sys.path.insert(0, str(repo))
from cli import _load_snapshot_dir  # noqa: E402
from analysis.diff import diff_snapshots  # noqa: E402
from analysis.risk_and_chains import enrich_and_rank_report  # noqa: E402
from detection.replay import replay_case  # noqa: E402

sysc = json.loads((tmp / "syscall_bench.json").read_text())
ptrace = json.loads((tmp / "ptrace.json").read_text())
blind = json.loads((tmp / "blind.json").read_text())

# Live baseline diff check
base_snap = _load_snapshot_dir(tmp / "base_case")
comp_snap = _load_snapshot_dir(tmp / "comp_case")
diff_res = diff_snapshots(base_snap, comp_snap)
susp_new_procs = [p for p in diff_res["process_changes"] if p.get("suspicious") and p.get("change") == "NEW_PROCESS"]

# Live attack reconstruction + MITRE ATT&CK check on captured live bundle
raw_rep = replay_case(tmp / "comp_case" / "artifacts", public_key_path=tmp / "comp_case" / "keys" / "ed25519_pub.pem")
comp_rep = enrich_and_rank_report(raw_rep, tmp / "comp_case" / "artifacts")

# Live bundle tamper-detection checks (untouched PASS + 3 altered copies FAIL)
untouched_rc = subprocess.run([sys.executable, str(repo / "cli.py"), "verify", str(tmp / "comp_case")], capture_output=True).returncode

tamper_tar_dir = tmp / "tamper_tar"
shutil.copytree(tmp / "comp_case", tamper_tar_dir)
b_tar = tamper_tar_dir / "bundle.tar"
flip_offset = 512
with tarfile.open(b_tar, "r:*") as tf:
    first_reg = next((m for m in tf.getmembers() if m.isfile() and m.size > 0), None)
    if first_reg is not None:
        flip_offset = first_reg.offset_data
raw_b = bytearray(b_tar.read_bytes())
raw_b[flip_offset] ^= 0x55
b_tar.write_bytes(bytes(raw_b))
tar_tamper_rc = subprocess.run([sys.executable, str(repo / "cli.py"), "verify", str(tamper_tar_dir)], capture_output=True).returncode

tamper_cust_dir = tmp / "tamper_cust"
shutil.copytree(tmp / "comp_case", tamper_cust_dir)
cust_f = tamper_cust_dir / "custody.jsonl"
cust_lines = cust_f.read_text().splitlines()
row0 = json.loads(cust_lines[0])
row0["actor"] = "attacker"
cust_lines[0] = json.dumps(row0, separators=(",", ":"))
cust_f.write_text("\n".join(cust_lines) + "\n")
cust_tamper_rc = subprocess.run([sys.executable, str(repo / "cli.py"), "verify", str(tamper_cust_dir)], capture_output=True).returncode

tamper_sig_dir = tmp / "tamper_sig"
shutil.copytree(tmp / "comp_case", tamper_sig_dir)
sig_f = tamper_sig_dir / "manifest.sig"
sb_bytes = bytearray(sig_f.read_bytes())
sb_bytes[0] ^= 0xFF
sig_f.write_bytes(bytes(sb_bytes))
sig_tamper_rc = subprocess.run([sys.executable, str(repo / "cli.py"), "verify", str(tamper_sig_dir)], capture_output=True).returncode

dynamic_checks = {
    "live_diff_detected_new_suspects": len(susp_new_procs),
    "live_attack_stages": comp_rep["reconstructed_attack"]["stage_count"],
    "live_mitre_techniques": len(comp_rep["mitre_attack"]),
    "live_timeline_events": len(comp_rep["timeline"]),
    "untouched_verify_pass": untouched_rc == 0,
    "tar_mutation_detected": tar_tamper_rc != 0,
    "custody_mutation_detected": cust_tamper_rc != 0,
    "signature_mutation_detected": sig_tamper_rc != 0,
}

if json_mode:
    print(json.dumps({
        "syscall_probe": sysc,
        "profiles": {
            "quick": {"elapsed_ms": q_ms, "tar_bytes": q_bytes},
            "standard": {"elapsed_ms": s_ms, "tar_bytes": s_bytes},
        },
        "ptrace_audit": ptrace,
        "dynamic_checks": dynamic_checks,
        "blind_scoring": blind,
    }, indent=2))
    raise SystemExit(0)

host = sysc["host"]
sx = sysc["statx"]
sc = sysc["seccomp_bpf"]
ll = sysc["landlock"]
pn = sysc["proc_and_noatime"]
bs = blind["summary"]

print("")
print("========================================================================")
print("  toolkit — Kernel Probe, Dynamic Verification & Accuracy Benchmark")
print("========================================================================")
print(f"Host: {host['sysname']} {host['release']} ({host['machine']}) | euid={pn['euid']} | hidepid={pn['hidepid_mode']}")
print("")
print("1. Kernel Syscall & Sandbox Probe")
print("------------------------------------------------------------------------")
print(f"  statx vs fstatat   : {sx['statx_ns_per_call']:.1f} ns vs {sx['fstatat_ns_per_call']:.1f} ns  (btime_root={sx['btime_supported_root']}, st_dev={sx['root_st_dev']})")
print(f"  seccomp-bpf        : install={sc['install_us']:.1f} us | overhead={sc['overhead_ns']:+.1f} ns/call | write_block={'PASS' if sc['blocked_open_write_eperm'] and sc['blocked_unlink_eperm'] else 'FAIL'}")
print(f"  Landlock LSM       : abi=v{ll['abi_version']} | setup={ll['create_us'] + ll['add_rule_us'] + ll['restrict_us']:.1f} us | write_block={'PASS' if ll['write_blocked_eacces'] else 'FAIL'}")
print(f"  O_NOATIME fallback : own_file={pn['noatime_own_file_ok']} | root_file={'PASS (EPERM fallback verified)' if pn['noatime_etc_passwd_errno'] == 1 else pn['noatime_etc_passwd_ok']}")
print("")
print("2. Static Collector Footprint & Zero-Write Proof")
print("------------------------------------------------------------------------")
print(f"  quick profile      : {q_ms:>4} ms  |  {q_bytes / 1024:>6.1f} KB deterministic .tar")
print(f"  standard profile   : {s_ms:>4} ms  |  {s_bytes / 1024:>6.1f} KB deterministic .tar")
print(f"  ptrace zero-write  : {ptrace['total_syscalls']:,} syscalls traced | open_write={ptrace['open_write_count']} | write_non_stdio={ptrace['write_non_stdio_count']} | fs_mutate={ptrace['fs_mutate_count']}")
print("")
print("3. Dynamic Live Differential, Reconstruction & Tamper Detection Checks")
print("------------------------------------------------------------------------")
print(f"  Live baseline diff : {'PASS' if dynamic_checks['live_diff_detected_new_suspects'] >= 1 else 'FAIL'} ({dynamic_checks['live_diff_detected_new_suspects']} new suspicious process detected)")
print(f"  Live reconstruction: {dynamic_checks['live_attack_stages']} stages | {dynamic_checks['live_mitre_techniques']} MITRE ATT&CK techniques | {dynamic_checks['live_timeline_events']} timeline events")
print(f"  Tamper detection   : untouched={'PASS' if dynamic_checks['untouched_verify_pass'] else 'FAIL'} | tar_flip={'CAUGHT' if dynamic_checks['tar_mutation_detected'] else 'MISS'} | custody_edit={'CAUGHT' if dynamic_checks['custody_mutation_detected'] else 'MISS'} | sig_flip={'CAUGHT' if dynamic_checks['signature_mutation_detected'] else 'MISS'}")
print("")
print("4. Synthetic Fixture Regression (Checked-In Clean + L1-L3 Fixtures Only)")
print("------------------------------------------------------------------------")
print(f"  Fixture cases: {bs['scored_cases']}  (TP={bs['tp']}, TN={bs['tn']}, FP={bs['fp']}, FN={bs['fn']})")
print(f"  Precision    : {bs['precision']:.2f}  |  Recall: {bs['recall']:.2f}  (synthetic fixtures; not all-6 live scenarios)")
print("========================================================================")
PY
