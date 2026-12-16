"""Stealth & anti-forensics detectors: shell history, DNS resolver hijacking, web shells, and container escape signals."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_WEBSHELL_PATTERNS = [
    ("PHP_EVAL_EXEC", re.compile(r"(?i)\b(?:eval|assert|passthru|shell_exec|system)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)")),
    ("PHP_BASE64_DECODE", re.compile(r"(?i)\beval\s*\(\s*base64_decode\s*\(")),
    ("PYTHON_WEBSHELL_SUBPROCESS", re.compile(r"(?i)subprocess\.(?:Popen|run|call)\(.*request\.")),
]

_PUBLIC_CLOUD_DNS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "127.0.0.53", "127.0.0.1", "::1"}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_read_text(path: Path, max_bytes: int = 262144) -> tuple[str | None, str, str]:
    """Safely read a regular file without following symlinks or mutating atime."""
    try:
        st = os.lstat(path)
    except OSError:
        return None, "MISSING", "UNVERIFIED"
    if stat.S_ISLNK(st.st_mode):
        return None, "SYMLINK", "DOCUMENTED_IMPACT"
    if not stat.S_ISREG(st.st_mode):
        return None, "NON_REGULAR", "DOCUMENTED_IMPACT"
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
            raw = f.read(max_bytes)
        return raw.decode("utf-8", errors="replace"), "OK", "CONSISTENT"
    except PermissionError:
        return None, "PERMISSION_DENIED", "PARTIAL"
    except OSError:
        return None, "READ_ERROR", "UNVERIFIED"
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def collect_stealth_indicators(root_path: str | Path = "/") -> dict[str, Any]:
    """Collect shell history tampering, DNS/resolver hijacks, web shell hits, and container escape cues."""
    root = Path(root_path)
    findings: list[dict[str, Any]] = []
    snapshots: list[dict[str, Any]] = []

    # 1. Shell history truncation / /dev/null symlink checks
    history_candidates = [
        root / "root/.bash_history",
        root / "root/.zsh_history",
    ]
    home_dir = root / "home"
    if home_dir.is_dir():
        try:
            for user_dir in sorted(home_dir.iterdir()):
                if user_dir.is_dir() and not user_dir.is_symlink():
                    history_candidates.append(user_dir / ".bash_history")
                    history_candidates.append(user_dir / ".zsh_history")
        except OSError:
            pass

    for hist in history_candidates:
        try:
            st = os.lstat(hist)
        except OSError:
            continue
        anomalies: list[str] = []
        if stat.S_ISLNK(st.st_mode):
            target = os.readlink(hist)
            if target == "/dev/null":
                anomalies.append("SYMLINK_TO_DEV_NULL")
        elif stat.S_ISREG(st.st_mode):
            if st.st_size == 0:
                anomalies.append("ZERO_BYTE_HISTORY")
            text, status, _ = _safe_read_text(hist, 131072)
            if status == "OK" and text and any(tok in text for tok in ("HISTFILE=/dev/null", "HISTSIZE=0", "history -c")):
                anomalies.append("HISTORY_EVASION_COMMAND")
        if anomalies:
            findings.append({
                "category": "shell_history",
                "path": str(hist),
                "severity": "MEDIUM",
                "anomalies": anomalies,
                "consistency": "CONSISTENT",
            })

    # 2. DNS & resolver hijack checks (/etc/hosts, /etc/resolv.conf, /etc/nsswitch.conf)
    for rel in ("etc/hosts", "etc/resolv.conf", "etc/nsswitch.conf"):
        fpath = root / rel
        text, status, cons = _safe_read_text(fpath)
        if status == "OK" and text is not None:
            snapshots.append({
                "path": str(fpath),
                "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                "consistency": cons,
            })
            if rel == "etc/hosts":
                for line in text.splitlines():
                    stripped = line.split("#", 1)[0].strip()
                    if not stripped:
                        continue
                    parts = stripped.split()
                    if len(parts) >= 2 and parts[0] not in ("127.0.0.1", "127.0.1.1", "::1", "ff02::1", "ff02::2"):
                        if any(h.endswith((".local", ".internal", "localhost")) for h in parts[1:]):
                            continue
                        findings.append({
                            "category": "dns_hijack",
                            "path": str(fpath),
                            "severity": "MEDIUM",
                            "anomalies": ["CUSTOM_HOSTS_OVERRIDE"],
                            "detail": stripped[:160],
                            "consistency": cons,
                        })
            elif rel == "etc/resolv.conf":
                for line in text.splitlines():
                    stripped = line.split("#", 1)[0].strip()
                    if stripped.startswith("nameserver "):
                        ns = stripped.split()[1]
                        if ns not in _PUBLIC_CLOUD_DNS and not ns.startswith(("10.", "192.168.", "172.", "100.")):
                            findings.append({
                                "category": "dns_hijack",
                                "path": str(fpath),
                                "severity": "MEDIUM",
                                "anomalies": ["UNEXPECTED_NAMESERVER"],
                                "detail": ns,
                                "consistency": cons,
                            })

    # 3. Web shell pattern scan (bounded size & file count)
    scanned_files = 0
    for web_rel in ("var/www", "usr/share/nginx/html"):
        web_root = root / web_rel
        if not web_root.is_dir() or web_root.is_symlink():
            continue
        for cur, _, files in os.walk(web_root, followlinks=False):
            for fname in sorted(files):
                if scanned_files >= 500:
                    break
                if not fname.endswith((".php", ".py", ".jsp", ".asp", ".aspx", ".sh")):
                    continue
                scanned_files += 1
                fpath = Path(cur) / fname
                text, status, cons = _safe_read_text(fpath, 131072)
                if status == "OK" and text:
                    for pat_name, regex in _WEBSHELL_PATTERNS:
                        if regex.search(text):
                            findings.append({
                                "category": "webshell",
                                "path": str(fpath),
                                "severity": "CRITICAL",
                                "anomalies": [pat_name],
                                "consistency": cons,
                            })

    # 4. Container escape / exposed docker.sock signals
    for sock_rel in ("var/run/docker.sock", "run/docker.sock"):
        sp = root / sock_rel
        try:
            st = os.lstat(sp)
            mode = stat.S_IMODE(st.st_mode)
            if stat.S_ISSOCK(st.st_mode) and (mode & 0o006):
                findings.append({
                    "category": "container_escape",
                    "path": str(sp),
                    "severity": "HIGH",
                    "anomalies": ["WORLD_ACCESSIBLE_DOCKER_SOCK"],
                    "mode": oct(mode),
                    "consistency": "CONSISTENT",
                })
        except OSError:
            pass

    return {
        "collector": "stealth",
        "schema_version": "1.0.0",
        "collected_at_utc": _utc_now_iso(),
        "root_path": str(root),
        "snapshots": snapshots,
        "items": findings,
        "summary": {
            "findings_count": len(findings),
            "snapshots_count": len(snapshots),
        },
    }
