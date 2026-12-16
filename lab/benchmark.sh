#!/usr/bin/env bash
# Head-to-head collector performance, zero-write audit, and synthetic scoring benchmark.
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
    *) echo "Unknown arg: $arg" >&2; exit 2 ;;
  esac
done

TMP_OUT="$(mktemp -d)"
trap 'rm -rf "$TMP_OUT"' EXIT

make -C "$REPO_ROOT/collector-c" all static bench-static test-helpers >/dev/null

COLLECTOR="$REPO_ROOT/collector-c/bin/toolkit-collect-static"
BENCH="$REPO_ROOT/collector-c/bench/bench_syscalls_static"
PTRACE="$REPO_ROOT/collector-c/bin/ptrace_write_audit"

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
python3 "$REPO_ROOT/lab/score_ground_truth.py" --blind > "$TMP_OUT/blind.json"

python3 - "$TMP_OUT" "$JSON_MODE" "$QUICK_MS" "$QUICK_BYTES" "$STD_MS" "$STD_BYTES" <<'PY'
import json
import sys
from pathlib import Path

tmp = Path(sys.argv[1])
json_mode = sys.argv[2] == "1"
q_ms, q_bytes = int(sys.argv[3]), int(sys.argv[4])
s_ms, s_bytes = int(sys.argv[5]), int(sys.argv[6])

sysc = json.loads((tmp / "syscall_bench.json").read_text())
ptrace = json.loads((tmp / "ptrace.json").read_text())
blind = json.loads((tmp / "blind.json").read_text())

if json_mode:
    print(json.dumps({
        "syscall_probe": sysc,
        "profiles": {
            "quick": {"elapsed_ms": q_ms, "tar_bytes": q_bytes},
            "standard": {"elapsed_ms": s_ms, "tar_bytes": s_bytes},
        },
        "ptrace_audit": ptrace,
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
print("  toolkit — Kernel Probe, Performance & Accuracy Benchmark")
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
print("3. Blind Synthetic Ground-Truth Detection Score (Clean + L1-L3)")
print("------------------------------------------------------------------------")
print(f"  Cases scored : {bs['scored_cases']}  (TP={bs['tp']}, TN={bs['tn']}, FP={bs['fp']}, FN={bs['fn']})")
print(f"  Precision    : {bs['precision']:.2f}  |  Recall: {bs['recall']:.2f}")
print("========================================================================")
PY
