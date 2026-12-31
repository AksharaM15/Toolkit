#!/usr/bin/env bash
# Scenarios 5 and 6 on a DISPOSABLE Ubuntu 24.04 VM, using real system changes only.
# Nothing is written into a case directory by hand and no timestamp is assigned.
# Usage: sudo bash lab/live_demo_5_6.sh --confirm-lab-vm [5|6|all]
set -uo pipefail

[[ "${1:-}" == "--confirm-lab-vm" ]] || { echo "Refusing: pass --confirm-lab-vm (disposable VM only)"; exit 2; }
[[ $EUID -eq 0 ]] || { echo "Run with sudo"; exit 2; }
WHICH="${2:-all}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="/var/tmp/tk-evidence-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"; chmod 700 "$OUT"
exec > >(tee "$OUT/execution.log") 2>&1
cd "$ROOT"
HTTP_PID=""

cleanup() {
  systemctl start systemd-journald.socket systemd-journald-dev-log.socket systemd-journald.service 2>/dev/null
  systemctl disable --now tk-demo.service 2>/dev/null
  rm -f /etc/systemd/system/tk-demo.service /etc/cron.d/tk-preexisting /tmp/tk_pre.sh /tmp/tk_agent.sh
  [[ -n "$HTTP_PID" ]] && kill "$HTTP_PID" 2>/dev/null
  id tkdemo >/dev/null 2>&1 && userdel tkdemo
  systemctl daemon-reload
}
trap cleanup EXIT

run() {  # print the exact command and its exit code
  echo; echo "[$(date -u +%FT%TZ)] \$ $*"
  "$@"; local rc=$?
  echo "[exit=$rc]"; return $rc
}
collect() {  # collect <case-name>
  run python3 cli.py collect --profile standard --case-id "$1" --output "$OUT/cases/$1" \
      --include-host-collectors --allow-same-dev || exit 1
  run python3 cli.py verify "$OUT/cases/$1"
}

run git -c safe.directory="$ROOT" rev-parse HEAD
run git -c safe.directory="$ROOT" status --short
run uname -a
run cat /etc/os-release
run make -C collector-c static

scenario5() {
  echo; echo "=== NEGATIVE CONTROL: two collections, no changes ==="
  for c in s5_control1 s5_control2; do collect $c; run python3 cli.py baseline record "$OUT/cases/$c" --db "$OUT/control.db"; sleep 30; done
  run python3 cli.py baseline report --db "$OUT/control.db" --format markdown --output "$OUT/control_report.md"

  echo; echo "=== Host is already suspicious BEFORE the first baseline collection ==="
  printf '#!/bin/sh\nexit 0\n' > /tmp/tk_pre.sh; chmod 755 /tmp/tk_pre.sh
  echo '*/5 * * * * root /tmp/tk_pre.sh' > /etc/cron.d/tk-preexisting
  run cat /etc/cron.d/tk-preexisting
  collect s5_run1; run python3 cli.py baseline record "$OUT/cases/s5_run1" --db "$OUT/history.db"
  sleep 60

  echo; echo "=== Real change 1: new user and new systemd service running from /tmp ==="
  run useradd -M -s /usr/sbin/nologin tkdemo
  printf '#!/bin/sh\nexec sleep 3600\n' > /tmp/tk_agent.sh; chmod 755 /tmp/tk_agent.sh
  printf '[Unit]\nDescription=toolkit lab demo\n[Service]\nExecStart=/tmp/tk_agent.sh\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/tk-demo.service
  run systemctl daemon-reload
  run systemctl enable --now tk-demo.service
  collect s5_run2; run python3 cli.py baseline record "$OUT/cases/s5_run2" --db "$OUT/history.db"
  sleep 60

  echo; echo "=== Real change 2: service script content changes, new listening socket ==="
  printf '#!/bin/sh\n# changed\nexec sleep 3601\n' > /tmp/tk_agent.sh
  run systemctl restart tk-demo.service
  mkdir -p "$OUT/empty"
  python3 -m http.server 8808 --bind 127.0.0.1 --directory "$OUT/empty" >/dev/null 2>&1 &
  HTTP_PID=$!; sleep 2; run ss -ltnp
  collect s5_run3; run python3 cli.py baseline record "$OUT/cases/s5_run3" --db "$OUT/history.db"
  rmdir "$OUT/empty"

  run python3 cli.py baseline report --db "$OUT/history.db" --format markdown --output "$OUT/trend_report.md"
  python3 cli.py baseline report --db "$OUT/history.db" --format json > "$OUT/trend_report.json"; echo "json report exit=$?"
  run python3 cli.py diff "$OUT/cases/s5_run1" "$OUT/cases/s5_run2" --format text
  run python3 cli.py diff "$OUT/cases/s5_run2" "$OUT/cases/s5_run3" --format text
}

timeline() {  # timeline <case-name>
  collect "$1"
  run cat "$OUT/cases/$1/artifacts/logs/jctl_meta.json"
  python3 cli.py timeline "$OUT/cases/$1" --min-gap 120 --json > "$OUT/$1_timeline.json"
  echo "timeline exit=$?"
  python3 - "$OUT/$1_timeline.json" <<'PY'
import collections, json, sys
d = json.load(open(sys.argv[1]))
print("provenance:", dict(collections.Counter(e.get("timestamp_provenance") for e in d["timeline"])))
for g in d["timeline_gaps"]:
    if g["gap_type"] != "TIMESTAMP_PROVENANCE_ANOMALY":
        print(g["gap_type"], "|", g.get("reason"))
PY
}

scenario6() {
  mkdir -p /var/log/journal
  run systemd-tmpfiles --create --prefix /var/log/journal
  run journalctl --flush
  run journalctl --version

  echo; echo "=== Real activity: markers and a failed SSH login ==="
  run logger -t tk-demo TK-BASELINE
  if command -v ssh >/dev/null && ss -ltn | grep -q ':22 '; then
    run ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null tk_nouser@127.0.0.1 true
  else
    echo "NOT DEMONSTRATED: no sshd listening on port 22"
  fi
  timeline s6_clean

  echo; echo "=== Real quiet window: journald stopped for 150 s ==="
  run systemctl stop systemd-journald.socket systemd-journald-dev-log.socket systemd-journald-audit.socket systemd-journald.service
  sleep 150
  run systemctl start systemd-journald.socket systemd-journald-dev-log.socket systemd-journald.service
  run logger -t tk-demo TK-AFTER-QUIET
  timeline s6_quiet

  echo; echo "=== Real sequence gap: remove one archived journal file ==="
  run journalctl --rotate
  for i in 1 2 3 4 5; do logger -t tk-demo "TK-MIDDLE $i"; done; sleep 2
  run journalctl --rotate
  logger -t tk-demo TK-LAST; sleep 2
  timeline s6_before_delete
  local victim=""
  for f in /var/log/journal/*/system@*.journal; do
    journalctl --file "$f" 2>/dev/null | grep -q "TK-MIDDLE" && victim="$f"
  done
  if [[ -n "$victim" ]]; then
    run sha256sum "$victim"
    cp --preserve=all "$victim" "$OUT/deleted_journal_original.journal"
    run rm "$victim"
    timeline s6_after_delete
  else
    echo "NOT DEMONSTRATED: could not find the archived file holding TK-MIDDLE"
  fi
}

case "$WHICH" in
  5) scenario5 ;;
  6) scenario6 ;;
  all) scenario5; scenario6 ;;
  *) echo "Unknown scenario: $WHICH"; exit 2 ;;
esac

cp /root/.config/toolkit/keys/ed25519_pub.pem "$OUT/analyst_public_key.pem"
echo; echo "Evidence folder: $OUT"
echo "After this script exits, run:  cd $OUT && sudo sh -c 'find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS'"
