#!/usr/bin/env bash
# Head-to-head collector performance, zero-write audit, and synthetic scoring benchmark.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TMP_OUT="$(mktemp -d)"
trap 'rm -rf "$TMP_OUT"' EXIT

echo "[1/4] Building static collector, syscall bench, and ptrace auditor..."
make -C "$REPO_ROOT/collector-c" all static bench-static test-helpers >/dev/null

COLLECTOR="$REPO_ROOT/collector-c/bin/toolkit-collect-static"
BENCH="$REPO_ROOT/collector-c/bench/bench_syscalls_static"
PTRACE="$REPO_ROOT/collector-c/bin/ptrace_write_audit"

echo "[2/4] Running Day 1 kernel syscall probe..."
"$BENCH" --json > "$TMP_OUT/syscall_bench.json"
cat "$TMP_OUT/syscall_bench.json"

echo "[3/4] Measuring toolkit-collect-static profiles (quick / standard) + ptrace audit..."
for profile in quick standard; do
  t0=$(date +%s%N)
  "$COLLECTOR" --profile "$profile" --stdout --manifest-out "$TMP_OUT/${profile}.manifest.json" > "$TMP_OUT/${profile}.tar" 2>"$TMP_OUT/${profile}.stderr"
  t1=$(date +%s%N)
  elapsed_ms=$(( (t1 - t0) / 1000000 ))
  tar_bytes=$(stat -c %s "$TMP_OUT/${profile}.tar")
  echo "  profile=$profile elapsed_ms=${elapsed_ms} tar_bytes=${tar_bytes}"
done

echo "  ptrace_audit: $("$PTRACE" "$COLLECTOR" --profile quick --stdout 2>/dev/null)"

echo "[4/4] Running Member 3 blind ground-truth scoring..."
python3 "$REPO_ROOT/lab/score_ground_truth.py" --blind
