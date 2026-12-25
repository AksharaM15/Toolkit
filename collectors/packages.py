"""Collector for installed package databases and file hash verification (dpkg & rpm)."""

from __future__ import annotations

import hashlib
import os
import sqlite3
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_lstat(path: Path) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except OSError:
        return None


def _sha256_regular_file(
    path: Path, max_bytes: int = 128 * 1024 * 1024
) -> tuple[str | None, str, str, str]:
    """Return (sha256_hex, status, consistency, impact_level)."""
    st = _safe_lstat(path)
    if st is None:
        return None, "MISSING", "UNVERIFIED", "MINIMIZED_IMPACT"
    if stat.S_ISLNK(st.st_mode):
        return None, "SYMLINK_SKIPPED", "UNVERIFIED", "DOCUMENTED_IMPACT"
    if not stat.S_ISREG(st.st_mode):
        return None, "NON_REGULAR_SKIPPED", "UNVERIFIED", "DOCUMENTED_IMPACT"
    if st.st_size > max_bytes:
        return None, "SIZE_CAP_EXCEEDED", "PARTIAL", "DOCUMENTED_IMPACT"

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    noatime = getattr(os, "O_NOATIME", 0)
    fd: int | None = None
    h = hashlib.sha256()
    total = 0
    impact_level = "MINIMIZED_IMPACT"
    try:
        try:
            fd = os.open(path, flags | noatime)
        except OSError:
            fd = os.open(path, flags)
            impact_level = "DOCUMENTED_IMPACT"

        with os.fdopen(fd, "rb") as f:
            fd = None
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    return None, "SIZE_CAP_EXCEEDED", "PARTIAL", "DOCUMENTED_IMPACT"
                h.update(chunk)
        return h.hexdigest(), "OK", "CONSISTENT", impact_level
    except PermissionError:
        return None, "PERMISSION_DENIED", "PARTIAL", "DOCUMENTED_IMPACT"
    except OSError as exc:
        return None, f"ERROR:{exc.errno or exc}", "UNVERIFIED", "UNSUPPORTED"
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _parse_dpkg_status(status_path: Path) -> list[dict[str, str]]:
    if not status_path.is_file():
        return []
    packages: list[dict[str, str]] = []
    current: dict[str, str] = {}
    try:
        with open(status_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if not line.strip():
                    if current.get("package"):
                        packages.append(current)
                    current = {}
                    continue
                if ":" in line and not line[0].isspace():
                    key, val = line.split(":", 1)
                    if key in ("Package", "Version", "Status", "Architecture"):
                        current[key.lower()] = val.strip()
        if current.get("package"):
            packages.append(current)
    except OSError:
        pass
    return packages


def _verify_dpkg_md5sums(
    root: Path, info_dir: Path, verify_limit: int = 2000
) -> list[dict[str, Any]]:
    mismatches: list[dict[str, Any]] = []
    if not info_dir.is_dir():
        return mismatches

    checked = 0
    try:
        md5_files = sorted(p for p in info_dir.iterdir() if p.name.endswith(".md5sums"))
    except OSError:
        return mismatches

    for md5_file in md5_files:
        pkg_name = md5_file.name[: -len(".md5sums")]
        try:
            with open(md5_file, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if checked >= verify_limit:
                        return mismatches
                    parts = line.strip().split(None, 1)
                    if len(parts) != 2:
                        continue
                    expected_md5, rel_path = parts[0].lower(), parts[1].lstrip("/")
                    target = root / rel_path
                    st = _safe_lstat(target)
                    if st is None or not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
                        continue
                    checked += 1
                    try:
                        h_md5 = hashlib.md5()
                        with open(target, "rb") as tf:
                            while True:
                                buf = tf.read(65536)
                                if not buf:
                                    break
                                h_md5.update(buf)
                        actual_md5 = h_md5.hexdigest().lower()
                        if actual_md5 != expected_md5:
                            mismatches.append({
                                "archive_target": "packages/pkg_integrity.jsonl",
                                "package": pkg_name,
                                "path": str(target),
                                "status": "MISMATCH",
                                "consistency": "CONSISTENT",
                                "impact_level": "MINIMIZED_IMPACT",
                                "expected_md5": expected_md5,
                                "actual_md5": actual_md5,
                            })
                    except OSError:
                        continue
        except OSError:
            continue
    return mismatches


def _parse_rpm_sqlite(rpm_sqlite: Path) -> list[dict[str, str]]:
    """Extract package names from an RPM SQLite database in strict read-only mode."""
    if not rpm_sqlite.is_file():
        return []
    packages: list[dict[str, str]] = []
    seen: set[str] = set()
    try:
        conn = sqlite3.connect(f"file:{rpm_sqlite}?mode=ro", uri=True)
    except sqlite3.Error:
        return []
    try:
        tables = {
            str(r[0])
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "Name" in tables:
            for (raw_key,) in conn.execute('SELECT DISTINCT key FROM "Name" ORDER BY key').fetchall():
                name = raw_key.decode("utf-8", errors="replace").rstrip("\x00") if isinstance(raw_key, bytes) else str(raw_key)
                if name and name not in seen:
                    seen.add(name)
                    packages.append({"package": name, "format": "rpm_sqlite"})
        elif "Packages" in tables:
            cols = [str(r[1]).lower() for r in conn.execute('PRAGMA table_info("Packages")').fetchall()]
            if "name" in cols:
                for row in conn.execute('SELECT name, version FROM "Packages" ORDER BY name').fetchall():
                    name = str(row[0] or "")
                    if name and name not in seen:
                        seen.add(name)
                        packages.append({"package": name, "version": str(row[1] or ""), "format": "rpm_sqlite"})
    except sqlite3.Error:
        pass
    finally:
        conn.close()
    return packages


def _parse_apk_installed(apk_installed: Path) -> list[dict[str, str]]:
    """Extract installed Alpine APK packages strictly read-only from /lib/apk/db/installed."""
    if not apk_installed.is_file():
        return []
    packages: list[dict[str, str]] = []
    current: dict[str, str] = {}
    try:
        with open(apk_installed, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                s = line.rstrip("\n")
                if not s:
                    if current.get("package"):
                        current["format"] = "apk"
                        packages.append(current)
                    current = {}
                    continue
                if s.startswith("P:"):
                    current["package"] = s[2:].strip()
                elif s.startswith("V:"):
                    current["version"] = s[2:].strip()
                elif s.startswith("A:"):
                    current["architecture"] = s[2:].strip()
        if current.get("package"):
            current["format"] = "apk"
            packages.append(current)
    except OSError:
        pass
    return packages


def _parse_pacman_local(pacman_local: Path) -> list[dict[str, str]]:
    """Extract Arch Linux installed packages strictly read-only from /var/lib/pacman/local/*/desc."""
    if not pacman_local.is_dir():
        return []
    packages: list[dict[str, str]] = []
    try:
        for entry in sorted(pacman_local.iterdir()):
            if not entry.is_dir():
                continue
            desc = entry / "desc"
            if not desc.is_file():
                continue
            name = ""
            ver = ""
            section = ""
            for line in desc.read_text(encoding="utf-8", errors="replace").splitlines():
                s = line.strip()
                if s.startswith("%") and s.endswith("%"):
                    section = s
                elif s:
                    if section == "%NAME%" and not name:
                        name = s
                    elif section == "%VERSION%" and not ver:
                        ver = s
            if name:
                packages.append({"package": name, "version": ver, "format": "pacman"})
    except OSError:
        pass
    return packages


def collect_packages(
    root_path: str | Path = "/", verify_dpkg_hashes: bool = True
) -> dict[str, Any]:
    """Collect package database state and integrity checks for dpkg, rpm, apk, and pacman."""
    root = Path(root_path)
    dpkg_status = root / "var/lib/dpkg/status"
    dpkg_info = root / "var/lib/dpkg/info"
    rpm_sqlite = root / "var/lib/rpm/rpmdb.sqlite"
    if not rpm_sqlite.is_file() and (root / "usr/lib/sysimage/rpm/rpmdb.sqlite").is_file():
        rpm_sqlite = root / "usr/lib/sysimage/rpm/rpmdb.sqlite"
    rpm_bdb = root / "var/lib/rpm/Packages"
    apk_installed = root / "lib/apk/db/installed"
    pacman_local = root / "var/lib/pacman/local"

    dpkg_pkgs = _parse_dpkg_status(dpkg_status)
    rpm_pkgs = _parse_rpm_sqlite(rpm_sqlite)
    apk_pkgs = _parse_apk_installed(apk_installed)
    pacman_pkgs = _parse_pacman_local(pacman_local)
    dpkg_mismatches = _verify_dpkg_md5sums(root, dpkg_info) if verify_dpkg_hashes else []

    db_records: list[dict[str, Any]] = []
    for db_kind, db_path in [
        ("dpkg_status", dpkg_status),
        ("rpm_sqlite", rpm_sqlite),
        ("rpm_bdb", rpm_bdb),
        ("apk_installed", apk_installed),
    ]:
        digest, status, consistency, impact_level = _sha256_regular_file(db_path)
        if status != "MISSING":
            db_records.append({
                "archive_target": "packages/pkg_integrity.jsonl",
                "kind": db_kind,
                "path": str(db_path),
                "status": status,
                "consistency": consistency,
                "impact_level": impact_level,
                "sha256": digest,
            })

    return {
        "collector": "packages",
        "schema_version": "1.0.0",
        "collected_at_utc": _utc_now_iso(),
        "root_path": str(root),
        "outputs": {
            "packages/pkg_integrity.jsonl": db_records + dpkg_mismatches,
        },
        "summary": {
            "package_databases_found": len(db_records),
            "dpkg_packages_parsed": len(dpkg_pkgs),
            "rpm_packages_parsed": len(rpm_pkgs),
            "apk_packages_parsed": len(apk_pkgs),
            "pacman_packages_parsed": len(pacman_pkgs),
            "dpkg_md5_mismatches": len(dpkg_mismatches),
        },
        "databases": db_records,
        "dpkg_packages": dpkg_pkgs,
        "rpm_packages": rpm_pkgs,
        "apk_packages": apk_pkgs,
        "pacman_packages": pacman_pkgs,
        "dpkg_md5_mismatches": dpkg_mismatches,
    }
