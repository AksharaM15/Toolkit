#!/usr/bin/env python3
"""Initialize and validate multi-host longitudinal SQLite baselining across 3 real Linux systems.

Collects genuine non-backdated snapshots on:
  1. Local Linux workstation (Omarchy / Arch)
  2. Isolated Ubuntu 24.04 container (clean -> legitimate operational change -> suspicious hook)
  3. Isolated Debian 12 container (clean -> legitimate operational change)
Note: 14-day continuous proof requires 14 real calendar days via `deploy/systemd/toolkit-baseline.timer`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from analysis.derive import derive_host_records  # noqa: E402
from evidence import (  # noqa: E402
    append_custody_event_jsonl,
    build_deterministic_tar,
    build_manifest,
    generate_ed25519_keypair,
    sign_custody_jsonl,
    sign_manifest,
    write_manifest,
)

CLI = [sys.executable, str(REPO_ROOT / "cli.py")]
COLLECTOR_BIN = REPO_ROOT / "collector-c" / "bin" / "toolkit-collect-static"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _seal_raw_tar(raw_tar: Path, case_dir: Path, priv_key: Path, pub_key: Path, case_id: str) -> None:
    arts = case_dir / "artifacts"
    arts.mkdir(parents=True, exist_ok=True)
    with tarfile.open(raw_tar, "r:*") as tf:
        tf.extractall(arts)
    derive_host_records(arts, time.time())
    host_info_p = arts / "volatile" / "host_info.json"
    host_info = json.loads(host_info_p.read_text(encoding="utf-8")) if host_info_p.is_file() else {"hostname": case_id}
    bundle_tar = case_dir / "bundle.tar"
    build_deterministic_tar(arts, bundle_tar)
    custody = case_dir / "custody.jsonl"
    append_custody_event_jsonl(
        custody,
        actor="toolkit-baseline-validator",
        event="BASELINE_COLLECTED",
        target_host=str(host_info.get("hostname") or case_id),
        details={"bundle_tar": str(bundle_tar)},
    )
    manifest = build_manifest(
        arts,
        case_id=case_id,
        bundle_id=f"bnd-{case_id}",
        host_info=host_info,
        collector_info={"name": "toolkit-collect-static", "mode": "docker-container"},
        provenance_info={"method": "live_container_stdout"},
    )
    write_manifest(manifest, case_dir / "manifest.json")
    sign_manifest(manifest, priv_key, case_dir / "manifest.sig")
    sign_custody_jsonl(custody, priv_key, case_dir / "custody.sig")
    (case_dir / "keys").mkdir(parents=True, exist_ok=True)
    shutil.copy2(pub_key, case_dir / "keys" / "ed25519_pub.pem")
    shutil.copy2(pub_key, case_dir / "public.pem")


def _collect_container_step(
    cname: str,
    case_id: str,
    case_dir: Path,
    priv_key: Path,
    pub_key: Path,
) -> tuple[int, int]:
    t0 = time.monotonic()
    raw_tar = case_dir / "raw.tar"
    case_dir.mkdir(parents=True, exist_ok=True)
    col = subprocess.run(
        ["docker", "exec", cname, "/opt/toolkit-collect-static", "--profile", "standard", "--seccomp-only", "--case-id", case_id, "--stdout"],
        capture_output=True, check=True,
    )
    raw_tar.write_bytes(col.stdout)
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    _seal_raw_tar(raw_tar, case_dir, priv_key, pub_key, case_id)
    return elapsed_ms, raw_tar.stat().st_size


def main() -> int:
    ap = argparse.ArgumentParser(description="Initialize 3-host longitudinal SQLite baseline with real timestamps")
    ap.add_argument("--work-dir", default="/tmp/toolkit-phase2/baseline_3hosts")
    args = ap.parse_args()

    out_dir = Path(args.work_dir).resolve()
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    keys_dir = out_dir / "keys"
    priv_key = keys_dir / "ed25519_priv.pem"
    pub_key = keys_dir / "ed25519_pub.pem"
    generate_ed25519_keypair(priv_key, pub_key)
    db_path = out_dir / "history.db"

    recorded_cases: list[Path] = []

    # 1. Host 1: Local Linux workstation (two quick genuine wall-clock runs)
    for idx in (1, 2):
        cdir = out_dir / "cases" / f"host_omarchy_run{idx}"
        res = subprocess.run(
            CLI + [
                "collect", "--profile", "quick",
                "--case-id", f"omarchy-run{idx}",
                "--output", str(cdir),
                "--allow-same-dev", "--seccomp-only",
            ],
            capture_output=True, text=True, check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"Local collect failed: {res.stderr}")
        recorded_cases.append(cdir)
        subprocess.run(CLI + ["baseline", "record", str(cdir), "--db", str(db_path)], check=True)
        if idx == 1:
            time.sleep(2)

    # Also log one genuine unprivileged failure observation on Host 1
    subprocess.run(
        CLI + [
            "baseline", "record-failure",
            "--db", str(db_path),
            "--hostname", os.uname().nodename,
            "--case-id", "omarchy-audit-unpriv-check",
            "--exit-code", "13",
            "--error", "Unprivileged UID read on /var/log/audit/audit.log skipped (EACCES)",
        ],
        check=True,
    )

    # 2. Host 2: Ubuntu 24.04 container (clean -> legitimate operational change -> suspicious cron + /tmp run)
    u_name = f"tk_base_ubuntu_{os.getpid()}"
    try:
        subprocess.run([
            "docker", "run", "-d", "--name", u_name, "--hostname", "ubuntu-lab-02",
            "--cap-add=SYS_PTRACE",
            "-v", f"{COLLECTOR_BIN}:/opt/toolkit-collect-static:ro",
            "ubuntu:24.04", "sh", "-c", "sleep 180",
        ], check=True, capture_output=True)

        # Clean run 1
        c1 = out_dir / "cases" / "ubuntu_run1_clean"
        _collect_container_step(u_name, "ubuntu-run1-clean", c1, priv_key, pub_key)
        subprocess.run(CLI + ["baseline", "record", str(c1), "--db", str(db_path)], check=True)
        recorded_cases.append(c1)

        # Legitimate change run 2: ordinary benign background process (/bin/sleep)
        time.sleep(2)
        subprocess.run(["docker", "exec", "-d", u_name, "sh", "-c", "sleep 60"], check=True)
        c2 = out_dir / "cases" / "ubuntu_run2_normal_drift"
        _collect_container_step(u_name, "ubuntu-run2-normal-drift", c2, priv_key, pub_key)
        subprocess.run(CLI + ["baseline", "record", str(c2), "--db", str(db_path)], check=True)
        recorded_cases.append(c2)

        # Suspicious change run 3: cron persistence + executable copy running out of /tmp
        time.sleep(2)
        subprocess.run([
            "docker", "exec", u_name, "sh", "-c",
            "mkdir -p /etc/cron.d && echo '*/5 * * * * root /tmp/.upd_agent' > /etc/cron.d/sys_upd && cp /bin/sleep /tmp/.upd_agent && chmod +x /tmp/.upd_agent && nohup /tmp/.upd_agent 60 >/dev/null 2>&1 &",
        ], check=True)
        c3 = out_dir / "cases" / "ubuntu_run3_suspicious"
        _collect_container_step(u_name, "ubuntu-run3-suspicious", c3, priv_key, pub_key)
        subprocess.run(CLI + ["baseline", "record", str(c3), "--db", str(db_path)], check=True)
        recorded_cases.append(c3)
    finally:
        subprocess.run(["docker", "rm", "-f", u_name], capture_output=True, check=False)

    # 3. Host 3: Debian 12 container (clean -> legitimate operational change)
    d_name = f"tk_base_debian_{os.getpid()}"
    try:
        subprocess.run([
            "docker", "run", "-d", "--name", d_name, "--hostname", "debian-lab-03",
            "--cap-add=SYS_PTRACE",
            "-v", f"{COLLECTOR_BIN}:/opt/toolkit-collect-static:ro",
            "debian:12", "sh", "-c", "sleep 180",
        ], check=True, capture_output=True)
        dc1 = out_dir / "cases" / "debian_run1_clean"
        _collect_container_step(d_name, "debian-run1-clean", dc1, priv_key, pub_key)
        subprocess.run(CLI + ["baseline", "record", str(dc1), "--db", str(db_path)], check=True)
        recorded_cases.append(dc1)

        time.sleep(2)
        subprocess.run(["docker", "exec", "-d", d_name, "sh", "-c", "sleep 60"], check=True)
        dc2 = out_dir / "cases" / "debian_run2_normal_drift"
        _collect_container_step(d_name, "debian-run2-normal-drift", dc2, priv_key, pub_key)
        subprocess.run(CLI + ["baseline", "record", str(dc2), "--db", str(db_path)], check=True)
        recorded_cases.append(dc2)
    finally:
        subprocess.run(["docker", "rm", "-f", d_name], capture_output=True, check=False)

    # Generate reports + verify timestamp integrity
    subprocess.run(CLI + ["baseline", "report", "--db", str(db_path), "--format", "markdown", "--output", str(out_dir / "baseline_3hosts_report.md")], check=True)
    rep_j = subprocess.run(CLI + ["baseline", "report", "--db", str(db_path), "--format", "json"], capture_output=True, text=True, check=True)
    (out_dir / "baseline_3hosts_report.json").write_text(rep_j.stdout, encoding="utf-8")

    # Manifest & SHA256SUMS
    sha_lines = []
    for p in sorted(out_dir.rglob("*")):
        if p.is_file() and p.name != "SHA256SUMS":
            sha_lines.append(f"{sha256_file(p)}  {p.relative_to(out_dir).as_posix()}")
    (out_dir / "SHA256SUMS").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")

    trend_data = json.loads(rep_j.stdout)
    print(json.dumps({
        "work_dir": str(out_dir),
        "collections_count": trend_data["collections_count"],
        "distinct_hosts_count": trend_data["distinct_hosts_count"],
        "failures_count": trend_data["failures_count"],
        "timestamp_integrity_ok": trend_data["timestamp_integrity_check"]["all_monotonic_non_backdated"],
        "note": "Day 0/14 real baseline initialized across 3 hosts (zero backdated timestamps). 14-day proof requires 14 real elapsed days via systemd hourly timer.",
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
