"""Rules over the raw host files and file index gathered by the C collector."""

from __future__ import annotations

import json
from datetime import datetime
import re
from collections import Counter
from typing import Any

RECENT_DAYS = 7
# Chromium/Electron apps (Chrome, 1Password, VS Code, Discord...) ship a SUID sandbox helper by design.
KNOWN_SUID_HELPERS = {"chrome-sandbox"}
BAD_COMMAND = re.compile(
    r"/dev/(tcp|udp)/"
    r"|\b(curl|wget)\b[^|\n]*\|\s*(ba|da)?sh\b"
    r"|\bnc(at)?\b[^\n]*\s-e\s"
    r"|socket\.socket\(.*(pty\.spawn|subprocess|dup2)"
    r"|base64\s+(-d|--decode)[^|\n]*\|\s*(ba|da)?sh"
    r"|exec\s+-a\s+.?\[k"
)
TEMP_EXEC = re.compile(r"(?:^|[\s=\"'])/(?:tmp|var/tmp|dev/shm)/\S+")
FAILED = re.compile(r"Failed password for .* from (\S+)")
ACCEPTED = re.compile(r"Accepted \S+ for (\S+) from (\S+)")
AUTOSTART = re.compile(
    r"^host/(etc/(cron|anacrontab|systemd|rc\.local|profile|bash\.bashrc)|var/spool/cron|.*authorized_keys$"
    r"|.*/\.(bashrc|bash_profile|profile|zshrc)$|.*\.config/systemd/)"
)


ATTACK = {
    "HOST-BAD-COMMAND": ["attack.execution", "attack.t1059.004"],
    "HOST-TEMP-EXEC": ["attack.persistence", "attack.t1053.003"],
    "HOST-EXTRA-UID0": ["attack.persistence", "attack.t1136.001"],
    "HOST-LOGIN-AFTER-FAILURES": ["attack.credential_access", "attack.t1110.001", "attack.t1078"],
    "HOST-BRUTE-FORCE": ["attack.credential_access", "attack.t1110.001"],
    "HOST-SUID-UNUSUAL": ["attack.privilege_escalation", "attack.t1548.001"],
}


def _finding(rule: str, severity: str, title: str, path: str, detail: str) -> dict[str, Any]:
    return {
        "id": rule,
        "type": "HOST_RULE",
        "tags": ATTACK.get(rule, []),
        "severity": severity,
        "title": f"{title}: {detail[:120]}",
        "path": path,
        "evidence": {"artifact_path": path, "path": path},
    }


def _lines(raw: bytes) -> list[str]:
    return raw.decode("utf-8", errors="replace").splitlines()


def scan_host_files(files: dict[str, bytes]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for path, raw in sorted(files.items()):
        if not path.startswith("host/") or path == "host/file_index.jsonl":
            continue
        if AUTOSTART.search(path):
            for line in _lines(raw):
                text = line.strip()
                if not text or text.startswith("#"):
                    continue
                if BAD_COMMAND.search(text):
                    out.append(_finding("HOST-BAD-COMMAND", "HIGH", "Reverse shell or download-and-run", path, text))
                elif TEMP_EXEC.search(text) and not path.endswith(("rc", "profile")):
                    out.append(_finding("HOST-TEMP-EXEC", "HIGH", "Autostart runs from a temp directory", path, text))
        if path == "host/etc/passwd":
            for line in _lines(raw):
                parts = line.split(":")
                if len(parts) > 2 and parts[2] == "0" and parts[0] != "root":
                    out.append(_finding("HOST-EXTRA-UID0", "CRITICAL", "Extra UID 0 account", path, parts[0]))
        if path.startswith("host/var/log/"):
            failures: Counter[str] = Counter()
            for line in _lines(raw):
                if match := FAILED.search(line):
                    failures[match[1]] += 1
                elif (match := ACCEPTED.search(line)) and failures[match[2]]:
                    out.append(_finding(
                        "HOST-LOGIN-AFTER-FAILURES", "HIGH", "Login succeeded after failures", path,
                        f"{match[1]} from {match[2]} after {failures[match[2]]} failure(s)",
                    ))
                    failures[match[2]] = 0
            for ip, count in failures.items():
                if count >= 5:
                    out.append(_finding("HOST-BRUTE-FORCE", "MEDIUM", "Repeated failed logins", path, f"{count} from {ip}"))
    out.extend(_scan_index(files))
    return out


def _scan_index(files: dict[str, bytes]) -> list[dict[str, Any]]:
    entries: dict[str, dict[str, Any]] = {}
    for line in _lines(files.get("host/file_index.jsonl", b"")):
        if line.strip():
            item = json.loads(line)
            entries[item["path"]] = item
    if not entries:
        return []
    newest = max(item["ctime"] for item in entries.values())
    try:  # measure "recent" from when the host was collected, not from its newest file
        stamp = json.loads(files["volatile/host_info.json"])["collected_at_utc"]
        newest = datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp()
    except (KeyError, ValueError, TypeError):
        pass
    out: list[dict[str, Any]] = []
    for path, item in sorted(entries.items()):
        if item["mode"] & 0o170000 != 0o100000:  # regular files only
            continue
        if item["mode"] & 0o4000:
            name = path.rsplit("/", 1)[-1]
            if path.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/usr/local/", "/var/www/")):
                out.append(_finding("HOST-SUID-UNUSUAL", "HIGH", "SUID file in unusual location", path, path))
            elif path.startswith("/opt/") and name not in KNOWN_SUID_HELPERS:
                # Vendor apps under /opt rarely need SUID: worth a look, not an alarm.
                out.append(_finding("HOST-SUID-UNUSUAL", "MEDIUM", "SUID file under /opt", path, path))
        watched = path.startswith(("/etc/cron", "/etc/systemd/system/", "/usr/local/", "/var/www/", "/usr/bin/", "/usr/sbin/"))
        if watched and newest - item["ctime"] <= RECENT_DAYS * 86400:
            out.append(_finding("HOST-RECENT-CHANGE", "LOW", f"Changed in the last {RECENT_DAYS} days", path, path))
    return out[:500]
