"""Collector for persistence mechanisms: cron/at jobs, systemd units, and SSH access."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SUSPICIOUS_PATTERNS = re.compile(
    r"(curl\s+[^|]+\|\s*(sh|bash)|wget\s+[^|]+\|\s*(sh|bash)|/dev/(tcp|udp)/|nc\s+.*-[le]|base64\s+-d|/tmp/|/dev/shm/)",
    re.IGNORECASE,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_lstat(path: Path) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except OSError:
        return None


def _safe_read_text(path: Path, max_bytes: int = 1_048_576) -> tuple[str | None, str | None, str]:
    """Read a regular file safely without following symlinks; return (content, sha256, status)."""
    st = _safe_lstat(path)
    if st is None:
        return None, None, "MISSING"
    if stat.S_ISLNK(st.st_mode):
        return None, None, "SYMLINK_SKIPPED"
    if not stat.S_ISREG(st.st_mode):
        return None, None, "NON_REGULAR_SKIPPED"
    if st.st_size > max_bytes:
        return None, None, "SIZE_CAP_EXCEEDED"

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    noatime = getattr(os, "O_NOATIME", 0)
    fd: int | None = None
    try:
        try:
            fd = os.open(path, flags | noatime)
        except OSError:
            fd = os.open(path, flags)

        with os.fdopen(fd, "rb") as f:
            fd = None
            raw = f.read(max_bytes + 1)
        if len(raw) > max_bytes:
            return None, None, "SIZE_CAP_EXCEEDED"

        digest = hashlib.sha256(raw).hexdigest()
        return raw.decode("utf-8", errors="replace"), digest, "OK"
    except PermissionError:
        return None, None, "PERMISSION_DENIED"
    except OSError as exc:
        return None, None, f"ERROR:{exc.errno or exc}"
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _stat_meta(st: os.stat_result) -> dict[str, Any]:
    return {
        "size_bytes": st.st_size,
        "uid": st.st_uid,
        "gid": st.st_gid,
        "mode": oct(stat.S_IMODE(st.st_mode)),
        "ino": st.st_ino,
        "dev": st.st_dev,
        "mtime_utc": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ctime_utc": datetime.fromtimestamp(st.st_ctime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def _collect_cron_and_at(root: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    candidate_files = [
        ("cron_system", root / "etc/crontab"),
        ("at_allow", root / "etc/at.allow"),
        ("at_deny", root / "etc/at.deny"),
    ]
    candidate_dirs = [
        ("cron_d", root / "etc/cron.d"),
        ("cron_hourly", root / "etc/cron.hourly"),
        ("cron_daily", root / "etc/cron.daily"),
        ("cron_weekly", root / "etc/cron.weekly"),
        ("cron_monthly", root / "etc/cron.monthly"),
        ("cron_spool_debian", root / "var/spool/cron/crontabs"),
        ("cron_spool_rhel", root / "var/spool/cron"),
        ("at_jobs_var", root / "var/spool/cron/atjobs"),
        ("at_jobs_spool", root / "var/spool/atjobs"),
    ]

    for kind, p in candidate_files:
        st = _safe_lstat(p)
        if st is None:
            continue
        content, digest, status = _safe_read_text(p)
        suspicious = bool(content and SUSPICIOUS_PATTERNS.search(content))
        records.append({
            "category": "persistence",
            "kind": kind,
            "path": str(p),
            "status": status,
            "sha256": digest,
            "suspicious": suspicious,
            "stat": _stat_meta(st),
            "content": content if status == "OK" else None,
        })

    for kind, d in candidate_dirs:
        st_dir = _safe_lstat(d)
        if st_dir is None or not stat.S_ISDIR(st_dir.st_mode):
            continue
        try:
            entries = sorted(os.listdir(d))
        except OSError:
            continue
        for name in entries:
            p = d / name
            st = _safe_lstat(p)
            if st is None:
                continue
            content, digest, status = _safe_read_text(p)
            suspicious = bool(content and SUSPICIOUS_PATTERNS.search(content))
            records.append({
                "category": "persistence",
                "kind": kind,
                "path": str(p),
                "owner_hint": name if "spool" in kind else None,
                "status": status,
                "sha256": digest,
                "suspicious": suspicious,
                "stat": _stat_meta(st),
                "content": content if status == "OK" else None,
            })

    return records


def _collect_systemd(root: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    search_roots = [
        ("systemd_system", root / "etc/systemd/system"),
        ("systemd_user", root / "etc/systemd/user"),
        ("systemd_runtime", root / "run/systemd/system"),
    ]

    home_dir = root / "home"
    if home_dir.is_dir():
        for user_dir in sorted(home_dir.iterdir()):
            u_cfg = user_dir / ".config/systemd/user"
            if u_cfg.is_dir():
                search_roots.append(("systemd_home_user", u_cfg))

    for kind, base in search_roots:
        if not base.exists():
            continue
        for current_root, _dirs, files in os.walk(base):
            for fname in sorted(files):
                p = Path(current_root) / fname
                st = _safe_lstat(p)
                if st is None:
                    continue
                content, digest, status = _safe_read_text(p)
                suspicious = bool(content and SUSPICIOUS_PATTERNS.search(content))
                records.append({
                    "category": "persistence",
                    "kind": kind,
                    "path": str(p),
                    "status": status,
                    "sha256": digest,
                    "suspicious": suspicious,
                    "stat": _stat_meta(st),
                    "content": content if status == "OK" else None,
                })

    return records


def _collect_ssh(root: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    ssh_dirs: list[tuple[str, Path]] = [("ssh_root", root / "root/.ssh")]

    home_dir = root / "home"
    if home_dir.is_dir():
        for user_dir in sorted(home_dir.iterdir()):
            sdir = user_dir / ".ssh"
            if sdir.exists():
                ssh_dirs.append((f"ssh_user:{user_dir.name}", sdir))

    for kind, sdir in ssh_dirs:
        st_dir = _safe_lstat(sdir)
        if st_dir is None:
            continue
        dir_mode = stat.S_IMODE(st_dir.st_mode)
        dir_too_permissive = bool(dir_mode & 0o022)
        try:
            names = sorted(os.listdir(sdir))
        except OSError:
            continue
        for name in names:
            p = sdir / name
            st = _safe_lstat(p)
            if st is None:
                continue
            file_mode = stat.S_IMODE(st.st_mode)
            file_too_permissive = bool(file_mode & 0o022) or (
                name == "authorized_keys" and bool(file_mode & 0o004)
            )
            content, digest, status = _safe_read_text(p)
            has_forced_cmd = bool(content and name == "authorized_keys" and "command=" in content)
            records.append({
                "category": "persistence",
                "kind": kind,
                "path": str(p),
                "status": status,
                "sha256": digest,
                "permissive_mode": dir_too_permissive or file_too_permissive,
                "forced_command": has_forced_cmd,
                "stat": _stat_meta(st),
                "content": content if status == "OK" else None,
            })

    for cfg_kind, cfg_path in [
        ("sshd_config", root / "etc/ssh/sshd_config"),
        ("ssh_config", root / "etc/ssh/ssh_config"),
    ]:
        st = _safe_lstat(cfg_path)
        if st is not None:
            content, digest, status = _safe_read_text(cfg_path)
            records.append({
                "category": "persistence",
                "kind": cfg_kind,
                "path": str(cfg_path),
                "status": status,
                "sha256": digest,
                "stat": _stat_meta(st),
                "content": content if status == "OK" else None,
            })

    sshd_dropin = root / "etc/ssh/sshd_config.d"
    if sshd_dropin.is_dir():
        for p in sorted(sshd_dropin.iterdir()):
            st = _safe_lstat(p)
            if st is None:
                continue
            content, digest, status = _safe_read_text(p)
            records.append({
                "category": "persistence",
                "kind": "sshd_config_d",
                "path": str(p),
                "status": status,
                "sha256": digest,
                "stat": _stat_meta(st),
                "content": content if status == "OK" else None,
            })

    return records


def collect_persistence(root_path: str | Path = "/") -> dict[str, Any]:
    """Collect cron/at, systemd units/drop-ins, and SSH persistence artifacts."""
    root = Path(root_path)
    cron_records = _collect_cron_and_at(root)
    systemd_records = _collect_systemd(root)
    ssh_records = _collect_ssh(root)
    all_records = cron_records + systemd_records + ssh_records

    return {
        "collector": "persistence",
        "collected_at_utc": _utc_now_iso(),
        "root_path": str(root),
        "summary": {
            "total": len(all_records),
            "cron_and_at": len(cron_records),
            "systemd": len(systemd_records),
            "ssh": len(ssh_records),
            "flagged_suspicious": sum(
                1 for r in all_records if r.get("suspicious") or r.get("forced_command")
            ),
        },
        "items": all_records,
    }
