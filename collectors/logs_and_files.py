"""Collector for authentication/session logs, journald paths, and statx/metadata anomalies."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


_AUDIT_HDR_RE = re.compile(r"type=([A-Z0-9_]+)\s+msg=audit\((\d+(?:\.\d+)?):(\d+)\):")
_AUDIT_KV_RE = re.compile(r'(\w+)=(?:"([^"]*)"|([^\s]+))')


def _decode_audit_arg(raw: str) -> str:
    if len(raw) >= 2 and len(raw) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in raw):
        try:
            decoded = bytes.fromhex(raw).decode("utf-8", errors="replace").rstrip("\x00")
            if decoded and all(32 <= ord(ch) < 127 or ch in "\t" for ch in decoded):
                return decoded
        except ValueError:
            pass
    return raw


def parse_auditd_lines(text: str, path: str = "/var/log/audit/audit.log") -> list[dict[str, Any]]:
    """Parse Linux auditd log lines into normalized event records keyed by audit timestamp."""
    by_serial: dict[tuple[str, str], dict[str, Any]] = {}
    for line in text.splitlines():
        m = _AUDIT_HDR_RE.search(line)
        if not m:
            continue
        ev_type, epoch_s, serial = m.group(1), m.group(2), m.group(3)
        rec_key = (epoch_s, serial)
        entry = by_serial.setdefault(
            rec_key,
            {
                "timestamp_utc": _iso_from_ts(float(epoch_s)),
                "timestamp_epoch": float(epoch_s),
                "timestamp_raw": epoch_s,
                "audit_serial": int(serial),
                "event_type": ev_type,
                "record_types": [],
                "path": path,
                "line": line[:240],
                "args": [],
            },
        )
        if ev_type not in entry["record_types"]:
            entry["record_types"].append(ev_type)
        kv = dict((k, v1 if v1 != "" else v2) for k, v1, v2 in _AUDIT_KV_RE.findall(line))
        if ev_type != "EXECVE" and entry["event_type"] == "PATH":
            entry["event_type"] = ev_type
        for field_src, field_dst in (
            ("exe", "exe_path"),
            ("comm", "comm"),
            ("key", "audit_key"),
            ("uid", "uid"),
            ("auid", "auid"),
            ("pid", "pid"),
            ("ppid", "ppid"),
        ):
            if field_src in kv and field_dst not in entry:
                val: Any = kv[field_src]
                if field_src in ("uid", "auid", "pid", "ppid") and str(val).isdigit():
                    val = int(val)
                entry[field_dst] = val
                if field_src == "key":
                    entry["key"] = str(val)
        # Preserve useful fields from the other records sharing this audit serial.
        # `path` continues to mean the source audit log for backwards compatibility.
        for field_src, field_dst in (
            ("syscall", "syscall"),
            ("success", "success"),
            ("exit", "exit"),
            ("arch", "arch"),
            ("name", "file_path"),
            ("nametype", "name_type"),
            ("inode", "inode"),
            ("mode", "mode"),
            ("terminal", "terminal"),
            ("res", "result"),
            ("ses", "session_id"),
            ("op", "operation"),
            ("acct", "account"),
        ):
            if field_src in kv and field_dst not in entry:
                entry[field_dst] = kv[field_src]
        if ev_type == "EXECVE":
            argv = [
                _decode_audit_arg(kv[k])
                for k in sorted(kv.keys(), key=lambda x: int(x[1:]) if x.startswith("a") and x[1:].isdigit() else 999)
                if k.startswith("a") and k[1:].isdigit()
            ]
            if argv:
                # Sigma auditd rules select on a0, a1, ...
                entry.update({f"a{i}": arg for i, arg in enumerate(argv)})
                entry["args"] = argv
                entry["cmdline"] = " ".join(argv)
                entry["event_type"] = "EXECVE"
    out = []
    for entry in by_serial.values():
        if "cmdline" not in entry and entry.get("exe_path"):
            entry["cmdline"] = str(entry["exe_path"])
        entry.pop("args", None)
        out.append(entry)
    out.sort(key=lambda item: (float(item.get("timestamp_epoch") or 0), int(item.get("audit_serial") or 0)))
    return out


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _iso_from_ts(ts: float) -> str:
    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    base = dt.strftime("%Y-%m-%dT%H:%M:%S")
    if dt.microsecond:
        base += f".{dt.microsecond:06d}".rstrip("0")
    return base + "Z"


def _safe_lstat(path: Path) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except OSError:
        return None


def _hash_file_capped(
    path: Path, max_bytes: int = 32 * 1024 * 1024
) -> tuple[str | None, int, str, str, str, dict[str, Any]]:
    """
    Hash a regular file safely with O_NOFOLLOW + O_NOATIME fallback and pre/post stat checks.
    Returns (sha256_hex, bytes_read, status, consistency, impact_level, meta).
    """
    st_before = _safe_lstat(path)
    if st_before is None:
        return None, 0, "MISSING", "UNVERIFIED", "MINIMIZED_IMPACT", {}
    if stat.S_ISLNK(st_before.st_mode):
        return (
            None,
            0,
            "SYMLINK_SKIPPED",
            "UNVERIFIED",
            "DOCUMENTED_IMPACT",
            {"mode": oct(stat.S_IMODE(st_before.st_mode))},
        )
    if not stat.S_ISREG(st_before.st_mode):
        return (
            None,
            0,
            "NON_REGULAR_SKIPPED",
            "UNVERIFIED",
            "DOCUMENTED_IMPACT",
            {"mode": oct(stat.S_IMODE(st_before.st_mode))},
        )
    if st_before.st_size > max_bytes:
        return (
            None,
            0,
            "SIZE_CAP_EXCEEDED",
            "PARTIAL",
            "DOCUMENTED_IMPACT",
            {"size_bytes": st_before.st_size, "max_bytes": max_bytes},
        )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    noatime = getattr(os, "O_NOATIME", 0)
    fd: int | None = None
    hasher = hashlib.sha256()
    bytes_read = 0
    atime_preserved = False
    impact_level = "MINIMIZED_IMPACT"

    try:
        try:
            fd = os.open(path, flags | noatime)
            atime_preserved = True
        except OSError:
            fd = os.open(path, flags)
            impact_level = "DOCUMENTED_IMPACT"

        with os.fdopen(fd, "rb") as f:
            fd = None
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                bytes_read += len(chunk)
                if bytes_read > max_bytes:
                    return (
                        None,
                        bytes_read,
                        "SIZE_CAP_EXCEEDED",
                        "PARTIAL",
                        "DOCUMENTED_IMPACT",
                        {"max_bytes": max_bytes},
                    )
                hasher.update(chunk)
    except PermissionError:
        return (
            None,
            0,
            "PERMISSION_DENIED",
            "PARTIAL",
            "DOCUMENTED_IMPACT",
            {"size_bytes": st_before.st_size},
        )
    except OSError as exc:
        return (
            None,
            0,
            f"ERROR:{exc.errno or exc}",
            "UNVERIFIED",
            "UNSUPPORTED",
            {"size_bytes": st_before.st_size},
        )
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass

    st_after = _safe_lstat(path)
    raced = False
    if st_after is not None and (
        st_after.st_ino != st_before.st_ino
        or st_after.st_size != st_before.st_size
        or st_after.st_mtime_ns != st_before.st_mtime_ns
        or st_after.st_ctime_ns != st_before.st_ctime_ns
    ):
        raced = True

    meta = {
        "size_bytes": st_before.st_size,
        "uid": st_before.st_uid,
        "gid": st_before.st_gid,
        "mode": oct(stat.S_IMODE(st_before.st_mode)),
        "ino": st_before.st_ino,
        "dev": st_before.st_dev,
        "atime_preserved": atime_preserved,
        "atime_utc": _iso_from_ts(st_before.st_atime),
        "mtime_utc": _iso_from_ts(st_before.st_mtime),
        "ctime_utc": _iso_from_ts(st_before.st_ctime),
        "zero_byte_anomaly": st_before.st_size == 0,
        "raced_during_read": raced,
    }
    status = "RACED" if raced else "OK"
    consistency = "RACED" if raced else "CONSISTENT"
    return hasher.hexdigest(), bytes_read, status, consistency, impact_level, meta


def inspect_file_metadata(paths: list[str | Path], root_path: str | Path = "/") -> list[dict[str, Any]]:
    """Inspect file/directory metadata and flag timestamp or permission anomalies."""
    root = Path(root_path)
    findings: list[dict[str, Any]] = []
    for raw_p in paths:
        p = Path(raw_p)
        if not p.is_absolute():
            p = root / p
        st = _safe_lstat(p)
        if st is None:
            findings.append({
                "archive_target": "logs/recent_changes.jsonl",
                "path": str(p),
                "status": "MISSING",
                "consistency": "UNVERIFIED",
                "impact_level": "MINIMIZED_IMPACT",
            })
            continue

        anomalies: list[str] = []
        if st.st_mtime_ns > st.st_ctime_ns:
            anomalies.append("MTIME_AFTER_CTIME")
        mode = stat.S_IMODE(st.st_mode)
        if mode & stat.S_ISUID:
            anomalies.append("SUID_BIT")
        if mode & stat.S_ISGID:
            anomalies.append("SGID_BIT")
        is_directory = stat.S_ISDIR(st.st_mode)
        sticky_world_writable_dir = is_directory and bool(mode & stat.S_ISVTX)
        if mode & 0o002 and not sticky_world_writable_dir:
            anomalies.append("WORLD_WRITABLE")

        findings.append({
            "archive_target": "logs/recent_changes.jsonl",
            "path": str(p),
            "status": "OK",
            "consistency": "CONSISTENT",
            "impact_level": "MINIMIZED_IMPACT",
            "size_bytes": st.st_size,
            "uid": st.st_uid,
            "gid": st.st_gid,
            "mode": oct(mode),
            "ino": st.st_ino,
            "atime_utc": _iso_from_ts(st.st_atime),
            "mtime_utc": _iso_from_ts(st.st_mtime),
            "ctime_utc": _iso_from_ts(st.st_ctime),
            "anomalies": anomalies,
        })
    return findings


def collect_logs_and_files(
    root_path: str | Path = "/",
    extra_watch_paths: list[str | Path] | None = None,
) -> dict[str, Any]:
    """Collect auth/session logs, journald inventory, and recent file/timestamp anomalies."""
    root = Path(root_path)
    log_candidates: list[tuple[str, Path]] = [
        ("auth_log", root / "var/log/auth.log"),
        ("secure_log", root / "var/log/secure"),
        ("syslog", root / "var/log/syslog"),
        ("messages", root / "var/log/messages"),
        ("wtmp", root / "var/log/wtmp"),
        ("btmp", root / "var/log/btmp"),
        ("lastlog", root / "var/log/lastlog"),
        ("utmp_run", root / "run/utmp"),
        ("utmp_var_run", root / "var/run/utmp"),
        ("audit_log", root / "var/log/audit/audit.log"),
    ]

    log_dir = root / "var/log"
    if log_dir.is_dir():
        try:
            for name in sorted(os.listdir(log_dir)):
                if name.startswith(("auth.log.", "secure.", "wtmp.", "btmp.")):
                    log_candidates.append(("rotated_log", log_dir / name))
        except OSError:
            pass
    audit_dir = root / "var/log/audit"
    if audit_dir.is_dir():
        try:
            for name in sorted(os.listdir(audit_dir)):
                if name.startswith("audit.log."):
                    log_candidates.append(("rotated_log", audit_dir / name))
        except OSError:
            pass

    journal_files: list[dict[str, Any]] = []
    for jkind, jroot in [
        ("journal_var", root / "var/log/journal"),
        ("journal_run", root / "run/log/journal"),
    ]:
        if jroot.is_dir():
            for cur_root, _dirs, files in os.walk(jroot):
                for fname in sorted(files):
                    if ".journal" in fname:
                        jp = Path(cur_root) / fname
                        st = _safe_lstat(jp)
                        if st is not None:
                            journal_files.append({
                                "archive_target": "logs/auth_events.jsonl",
                                "kind": jkind,
                                "path": str(jp),
                                "consistency": "CONSISTENT",
                                "impact_level": "MINIMIZED_IMPACT",
                                "size_bytes": st.st_size,
                                "ino": st.st_ino,
                                "mtime_utc": _iso_from_ts(st.st_mtime),
                                "ctime_utc": _iso_from_ts(st.st_ctime),
                            })

    log_records: list[dict[str, Any]] = []
    for kind, p in log_candidates:
        digest, nbytes, status, consistency, impact_level, meta = _hash_file_capped(p)
        if status == "MISSING" and kind in {"rotated_log", "audit_log"}:
            continue
        if kind in {"lastlog", "wtmp", "btmp", "utmp_run", "utmp_var_run"}:
            meta["zero_byte_anomaly"] = False
            meta["empty_may_be_expected"] = True
        log_records.append({
            "archive_target": "logs/auth_events.jsonl",
            "category": "logs",
            "kind": kind,
            "path": str(p),
            "status": status,
            "consistency": consistency,
            "impact_level": impact_level,
            "bytes_hashed": nbytes,
            "sha256": digest,
            "meta": meta,
        })

    default_watch = [
        root / "etc/passwd",
        root / "etc/shadow",
        root / "etc/sudoers",
        root / "tmp",
        root / "var/tmp",
        root / "dev/shm",
    ]
    if extra_watch_paths:
        default_watch.extend(extra_watch_paths)

    metadata_checks = inspect_file_metadata(default_watch, root_path=root)

    return {
        "collector": "logs_and_files",
        "schema_version": "1.0.0",
        "collected_at_utc": _utc_now_iso(),
        "root_path": str(root),
        "outputs": {
            "logs/auth_events.jsonl": log_records + journal_files,
            "logs/recent_changes.jsonl": metadata_checks,
        },
        "summary": {
            "log_entries": len(log_records),
            "journal_files": len(journal_files),
            "zero_byte_logs": sum(
                1 for r in log_records if r.get("meta", {}).get("zero_byte_anomaly")
            ),
            "metadata_anomalies": sum(
                1 for m in metadata_checks if m.get("anomalies")
            ),
        },
        "logs": log_records,
        "journal_files": journal_files,
        "file_metadata_checks": metadata_checks,
    }
