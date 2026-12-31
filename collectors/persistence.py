"""Collector for persistence mechanisms and host hooks: cron/at, systemd, SSH, and host hooks."""

from __future__ import annotations

import hashlib
import os
import re
import shlex
import stat
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

SUSPICIOUS_PATTERNS = re.compile(
    r"(curl\s+[^|]+\|\s*(sh|bash)|wget\s+[^|]+\|\s*(sh|bash)|/dev/(tcp|udp)/|nc\s+.*-[le]|base64\s+-d|/tmp/|/dev/shm/)",
    re.IGNORECASE,
)

# systemd command directives whose absolute file arguments can be collected as
# persistence dependencies. We deliberately do not execute or expand commands.
_SYSTEMD_EXEC_DIRECTIVE_RE = re.compile(
    r"^\s*(ExecStart|ExecStartPre|ExecStartPost|ExecReload|ExecStop|ExecStopPost|ExecCondition)\s*=\s*(.*)$"
)
_SYSTEMD_ABSOLUTE_PATH_RE = re.compile(r"(?<![A-Za-z0-9_])(/[A-Za-z0-9_./@:+%~-]+)")
_MAX_SYSTEMD_REFERENCES_PER_UNIT = 64


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _iso_from_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_lstat(path: Path) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except OSError:
        return None


def _stat_meta(st: os.stat_result) -> dict[str, Any]:
    return {
        "size_bytes": st.st_size,
        "uid": st.st_uid,
        "gid": st.st_gid,
        "mode": oct(stat.S_IMODE(st.st_mode)),
        "ino": st.st_ino,
        "dev": st.st_dev,
        "mtime_utc": _iso_from_ts(st.st_mtime),
        "ctime_utc": _iso_from_ts(st.st_ctime),
    }


def _read_regular_file(
    path: Path, max_bytes: int = 1_048_576
) -> tuple[str | None, str | None, str, str, str, dict[str, Any]]:
    """
    Read a regular file without following symlinks and verify pre/post metadata.
    Returns (content, sha256, status, consistency, impact_level, meta).
    """
    st_before = _safe_lstat(path)
    if st_before is None:
        return None, None, "MISSING", "UNVERIFIED", "MINIMIZED_IMPACT", {}
    if stat.S_ISLNK(st_before.st_mode):
        return (
            None,
            None,
            "SYMLINK_SKIPPED",
            "UNVERIFIED",
            "DOCUMENTED_IMPACT",
            {"mode": oct(stat.S_IMODE(st_before.st_mode))},
        )
    if not stat.S_ISREG(st_before.st_mode):
        return (
            None,
            None,
            "NON_REGULAR_SKIPPED",
            "UNVERIFIED",
            "DOCUMENTED_IMPACT",
            {"mode": oct(stat.S_IMODE(st_before.st_mode))},
        )
    if st_before.st_size > max_bytes:
        return (
            None,
            None,
            "SIZE_CAP_EXCEEDED",
            "PARTIAL",
            "DOCUMENTED_IMPACT",
            {"size_bytes": st_before.st_size, "max_bytes": max_bytes},
        )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    noatime = getattr(os, "O_NOATIME", 0)
    fd: int | None = None
    impact_level = "MINIMIZED_IMPACT"
    try:
        try:
            fd = os.open(path, flags | noatime)
        except OSError:
            fd = os.open(path, flags)
            impact_level = "DOCUMENTED_IMPACT"

        with os.fdopen(fd, "rb") as f:
            fd = None
            raw = f.read(max_bytes + 1)

        if len(raw) > max_bytes:
            return (
                None,
                None,
                "SIZE_CAP_EXCEEDED",
                "PARTIAL",
                "DOCUMENTED_IMPACT",
                {"size_bytes": st_before.st_size, "max_bytes": max_bytes},
            )

        st_after = _safe_lstat(path)
        raced = False
        if st_after is not None and (
            st_after.st_ino != st_before.st_ino
            or st_after.st_size != st_before.st_size
            or st_after.st_mtime_ns != st_before.st_mtime_ns
            or st_after.st_ctime_ns != st_before.st_ctime_ns
        ):
            raced = True

        digest = hashlib.sha256(raw).hexdigest()
        meta = _stat_meta(st_before)
        meta["raced_during_read"] = raced
        status = "RACED" if raced else "OK"
        consistency = "RACED" if raced else "CONSISTENT"
        return raw.decode("utf-8", errors="replace"), digest, status, consistency, impact_level, meta
    except PermissionError:
        return (
            None,
            None,
            "PERMISSION_DENIED",
            "PARTIAL",
            "DOCUMENTED_IMPACT",
            _stat_meta(st_before),
        )
    except OSError as exc:
        return (
            None,
            None,
            f"ERROR:{exc.errno or exc}",
            "UNVERIFIED",
            "UNSUPPORTED",
            _stat_meta(st_before),
        )
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _record_file(
    archive_bucket: str,
    kind: str,
    path: Path,
    extra: dict[str, Any] | None = None,
    include_content: bool = True,
) -> dict[str, Any]:
    content, digest, status, consistency, impact_level, meta = _read_regular_file(path)
    suspicious = bool(content and SUSPICIOUS_PATTERNS.search(content))
    entry: dict[str, Any] = {
        "archive_target": archive_bucket,
        "category": "persistence",
        "kind": kind,
        "path": str(path),
        "status": status,
        "consistency": consistency,
        "impact_level": impact_level,
        "sha256": digest,
        "suspicious": suspicious,
        "stat": meta,
    }
    if include_content and status in ("OK", "RACED"):
        entry["content"] = content
    if extra:
        entry.update(extra)
    return entry


def _collect_cron_all(root: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    candidate_files = [
        ("cron_system", root / "etc/crontab"),
        ("anacrontab", root / "etc/anacrontab"),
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
        if _safe_lstat(p) is not None:
            records.append(_record_file("persistence/cron_all.jsonl", kind, p))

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
            if _safe_lstat(p) is not None:
                extra = {"owner_hint": name} if "spool" in kind else None
                records.append(_record_file("persistence/cron_all.jsonl", kind, p, extra=extra))

    return records


def _systemd_logical_lines(content: str) -> list[str]:
    """Join systemd backslash continuations without interpreting the command."""
    logical: list[str] = []
    pending = ""
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not pending and (not line or line.startswith(("#", ";"))):
            continue
        pending = f"{pending} {line}".strip() if pending else line
        if pending.endswith("\\"):
            pending = pending[:-1].rstrip()
            continue
        logical.append(pending)
        pending = ""
    if pending:
        logical.append(pending)
    return logical


def _systemd_exec_path_references(content: str) -> list[tuple[str, str]]:
    """Return literal absolute paths mentioned by Exec* directives.

    This is intentionally a conservative text parser, not a systemd command
    interpreter. It does not expand variables/specifiers, execute shells, or
    resolve relative paths. Paths containing '..' or systemd '%' specifiers are
    ignored so a unit cannot make the collector escape its selected root.
    """
    found: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for line in _systemd_logical_lines(content):
        match = _SYSTEMD_EXEC_DIRECTIVE_RE.match(line)
        if not match:
            continue
        directive, command = match.groups()
        try:
            tokens = shlex.split(command, posix=True)
        except ValueError:
            # Malformed quoting: scan only obvious absolute path tokens, while
            # preserving the fact that this was a conservative fallback.
            tokens = [command]

        candidates: list[str] = []
        for token in tokens:
            if token.startswith("/"):
                candidates.append(token)
            else:
                candidates.extend(m.group(1) for m in _SYSTEMD_ABSOLUTE_PATH_RE.finditer(token))

        for candidate in candidates:
            if not candidate.startswith("/") or candidate.startswith("//") or "%" in candidate:
                continue
            parts = PurePosixPath(candidate).parts
            if not parts or any(part in ("..", ".") for part in parts[1:]):
                continue
            key = (directive, candidate)
            if key not in seen:
                seen.add(key)
                found.append(key)
            if len(found) >= _MAX_SYSTEMD_REFERENCES_PER_UNIT:
                return found
    return found


def _has_safe_parent_chain(root: Path, candidate: Path) -> bool:
    """Reject references whose parent path traverses a symlink or leaves root."""
    try:
        relative = candidate.relative_to(root)
    except ValueError:
        return False
    current = root
    for component in relative.parts[:-1]:
        current = current / component
        st = _safe_lstat(current)
        if st is None or stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return False
    return True


def _record_systemd_exec_reference(
    path: Path,
    references: list[dict[str, str]],
) -> dict[str, Any] | None:
    """Record a referenced file without following its final symlink."""
    st_before = _safe_lstat(path)
    if st_before is None:
        return None

    extra: dict[str, Any] = {
        "reference_type": "systemd_exec",
        "referenced_by": sorted({ref["unit_path"] for ref in references}),
        "references": sorted(references, key=lambda ref: (ref["unit_path"], ref["directive"])),
        "directives": sorted({ref["directive"] for ref in references}),
    }

    if stat.S_ISLNK(st_before.st_mode):
        try:
            target = os.readlink(path)
        except OSError:
            return None
        st_after = _safe_lstat(path)
        raced = st_after is None or (
            st_after.st_ino != st_before.st_ino
            or st_after.st_dev != st_before.st_dev
            or st_after.st_mtime_ns != st_before.st_mtime_ns
            or st_after.st_ctime_ns != st_before.st_ctime_ns
        )
        link_digest = hashlib.sha256(os.fsencode(target)).hexdigest()
        return {
            "archive_target": "persistence/systemd_exec_references.jsonl",
            "category": "persistence",
            "kind": "systemd_exec_reference",
            "path": str(path),
            "status": "RACED" if raced else "SYMLINK_SKIPPED",
            "consistency": "RACED" if raced else "CONSISTENT",
            "impact_level": "MINIMIZED_IMPACT",
            "sha256": link_digest,
            "hash_scope": "symlink_target_text",
            "symlink_target": target,
            "suspicious": False,
            "stat": _stat_meta(st_before),
            **extra,
        }

    record = _record_file(
        "persistence/systemd_exec_references.jsonl",
        "systemd_exec_reference",
        path,
        extra=extra,
        include_content=True,
    )
    record["hash_scope"] = "file_contents" if record.get("sha256") else "unavailable"
    return record


def _collect_systemd_exec_references(
    root: Path,
    unit_records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Collect hashes/content for existing absolute files referenced by systemd Exec* directives."""
    root = Path(os.path.abspath(root))
    unit_paths = {str(item.get("path")) for item in unit_records}
    references_by_path: dict[str, dict[str, Any]] = {}

    for unit in unit_records:
        content = unit.get("content")
        unit_path = str(unit.get("path") or "")
        if not isinstance(content, str) or not unit_path or unit.get("status") not in ("OK", "RACED"):
            continue
        unit_digest = str(unit.get("sha256") or "")
        for directive, absolute_path in _systemd_exec_path_references(content):
            parts = PurePosixPath(absolute_path).parts[1:]
            candidate = root.joinpath(*parts)
            candidate_text = str(candidate)
            if candidate_text in unit_paths or not _has_safe_parent_chain(root, candidate):
                continue
            if _safe_lstat(candidate) is None:
                continue
            entry = references_by_path.setdefault(candidate_text, {"path": candidate, "references": []})
            reference = {
                "unit_path": unit_path,
                "directive": directive,
            }
            if unit_digest:
                reference["unit_sha256"] = unit_digest
            if reference not in entry["references"]:
                entry["references"].append(reference)

    records: list[dict[str, Any]] = []
    for path_text in sorted(references_by_path):
        item = references_by_path[path_text]
        record = _record_systemd_exec_reference(item["path"], item["references"])
        if record is not None:
            records.append(record)
    return records


def _collect_systemd_units(root: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    search_roots = [
        ("systemd_system", root / "etc/systemd/system"),
        ("systemd_user", root / "etc/systemd/user"),
        ("systemd_generators", root / "etc/systemd/system-generators"),
        ("systemd_runtime", root / "run/systemd/system"),
    ]

    home_dir = root / "home"
    if home_dir.is_dir():
        try:
            for user_dir in sorted(home_dir.iterdir()):
                u_cfg = user_dir / ".config/systemd/user"
                if u_cfg.exists():
                    search_roots.append((f"systemd_home_user:{user_dir.name}", u_cfg))
        except OSError:
            pass

    for kind, base in search_roots:
        if not base.exists():
            continue
        for current_root, _dirs, files in os.walk(base):
            for fname in sorted(files):
                p = Path(current_root) / fname
                if _safe_lstat(p) is not None:
                    records.append(_record_file("persistence/systemd_units.jsonl", kind, p))

    return records


def _collect_ssh_artifacts(root: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    ssh_dirs: list[tuple[str, Path]] = [("ssh_root", root / "root/.ssh")]

    home_dir = root / "home"
    if home_dir.is_dir():
        try:
            for user_dir in sorted(home_dir.iterdir()):
                sdir = user_dir / ".ssh"
                if sdir.exists():
                    ssh_dirs.append((f"ssh_user:{user_dir.name}", sdir))
        except OSError:
            pass

    for kind, sdir in ssh_dirs:
        st_dir = _safe_lstat(sdir)
        if st_dir is None:
            continue
        dir_too_permissive = bool(stat.S_IMODE(st_dir.st_mode) & 0o022)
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
            content, digest, status, consistency, impact_level, meta = _read_regular_file(p)
            has_forced_cmd = bool(content and name == "authorized_keys" and "command=" in content)
            entry: dict[str, Any] = {
                "archive_target": "persistence/ssh_artifacts.jsonl",
                "category": "persistence",
                "kind": kind,
                "path": str(p),
                "status": status,
                "consistency": consistency,
                "impact_level": impact_level,
                "sha256": digest,
                "permissive_mode": dir_too_permissive or file_too_permissive,
                "forced_command": has_forced_cmd,
                "stat": meta,
            }
            if status in ("OK", "RACED"):
                entry["content"] = content
            records.append(entry)

    for cfg_kind, cfg_path in [
        ("sshd_config", root / "etc/ssh/sshd_config"),
        ("ssh_config", root / "etc/ssh/ssh_config"),
    ]:
        if _safe_lstat(cfg_path) is not None:
            records.append(_record_file("persistence/ssh_artifacts.jsonl", cfg_kind, cfg_path))

    sshd_dropin = root / "etc/ssh/sshd_config.d"
    if sshd_dropin.is_dir():
        try:
            for p in sorted(sshd_dropin.iterdir()):
                if _safe_lstat(p) is not None:
                    records.append(_record_file("persistence/ssh_artifacts.jsonl", "sshd_config_d", p))
        except OSError:
            pass

    return records


def _collect_host_hooks(root: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    hook_files = [
        ("ld_so_preload", root / "etc/ld.so.preload"),
        ("ld_so_conf", root / "etc/ld.so.conf"),
        ("sudoers", root / "etc/sudoers"),
        ("hosts", root / "etc/hosts"),
        ("resolv_conf", root / "etc/resolv.conf"),
        ("passwd", root / "etc/passwd"),
        ("group", root / "etc/group"),
    ]
    hook_dirs = [
        ("ld_so_conf_d", root / "etc/ld.so.conf.d"),
        ("modprobe_d", root / "etc/modprobe.d"),
        ("modules_load_d", root / "etc/modules-load.d"),
        ("sudoers_d", root / "etc/sudoers.d"),
        ("profile_d", root / "etc/profile.d"),
    ]

    for kind, p in hook_files:
        if _safe_lstat(p) is not None:
            records.append(_record_file("persistence/host_hooks.jsonl", kind, p))

    for kind, d in hook_dirs:
        st_dir = _safe_lstat(d)
        if st_dir is None or not stat.S_ISDIR(st_dir.st_mode):
            continue
        try:
            for p in sorted(d.iterdir()):
                if _safe_lstat(p) is not None:
                    records.append(_record_file("persistence/host_hooks.jsonl", kind, p))
        except OSError:
            pass

    return records


def collect_persistence(root_path: str | Path = "/") -> dict[str, Any]:
    """Collect cron/at, systemd units, SSH artifacts, and host hooks."""
    root = Path(os.path.abspath(root_path))
    cron_records = _collect_cron_all(root)
    systemd_records = _collect_systemd_units(root)
    systemd_exec_references = _collect_systemd_exec_references(root, systemd_records)
    ssh_records = _collect_ssh_artifacts(root)
    hook_records = _collect_host_hooks(root)
    all_records = cron_records + systemd_records + systemd_exec_references + ssh_records + hook_records

    return {
        "collector": "persistence",
        "schema_version": "1.0.0",
        "collected_at_utc": _utc_now_iso(),
        "root_path": str(root),
        "outputs": {
            "persistence/cron_all.jsonl": cron_records,
            "persistence/systemd_units.jsonl": systemd_records,
            "persistence/systemd_exec_references.jsonl": systemd_exec_references,
            "persistence/ssh_artifacts.jsonl": ssh_records,
            "persistence/host_hooks.jsonl": hook_records,
        },
        "summary": {
            "total": len(all_records),
            "cron_all": len(cron_records),
            "systemd_units": len(systemd_records),
            "systemd_exec_references": len(systemd_exec_references),
            "ssh_artifacts": len(ssh_records),
            "host_hooks": len(hook_records),
            "flagged_suspicious": sum(
                1 for r in all_records if r.get("suspicious") or r.get("forced_command")
            ),
        },
        "items": all_records,
    }
