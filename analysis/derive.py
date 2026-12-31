"""Turn raw host files into the records that triage, timeline, diff and reconstruction read.

Runs on the analyst workstation, so local and remote cases behave the same.
"""

from __future__ import annotations

import json
import hashlib
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from analysis.host_rules import BAD_COMMAND, RECENT_DAYS, TEMP_EXEC
from collectors.logs_and_files import collect_logs_and_files, parse_auditd_lines
from collectors.packages import collect_packages
from collectors.persistence import collect_persistence
from collectors.stealth import collect_stealth_indicators

AUTH_LINE = re.compile(r"Failed password|Accepted \S+ for|sudo:.*COMMAND=|useradd|usermod|new user|session opened for user root")
SYSLOG_TIME = re.compile(r"^([A-Z][a-z]{2}\s+\d+ \d\d:\d\d:\d\d)")
WATCHED = ("/etc/", "/tmp/", "/var/tmp/", "/dev/shm/", "/usr/local/", "/usr/bin/", "/usr/sbin/", "/var/www/", "/root/", "/home/")


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _auth_provenance(line: str) -> str:
    first = line.split(" ", 1)[0]
    if first[:4].isdigit() and (first.endswith("Z") or re.search(r"[+-]\d\d:?\d\d$", first)):
        return "syslog_rfc3339_with_offset"
    return "syslog_wallclock_naive_utc"


def _auth_time(line: str, collected: float) -> str | None:
    """Syslog stamps carry no year or zone: assume UTC and the latest year not in the future."""
    first = line.split(" ", 1)[0]
    try:
        if first[:4].isdigit():
            parsed = datetime.fromisoformat(first.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        match = SYSLOG_TIME.match(line)
        if not match:
            return None
        year = datetime.fromtimestamp(collected, tz=timezone.utc).year
        for candidate in (year, year - 1):
            stamp = datetime.strptime(f"{candidate} {match[1]}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
            if stamp.timestamp() <= collected + 86400:
                return _iso(stamp.timestamp())
    except ValueError:
        return None
    return None


def _load_index(artifacts: Path) -> dict[str, dict[str, Any]]:
    index = artifacts / "host" / "file_index.jsonl"
    entries: dict[str, dict[str, Any]] = {}
    if index.is_file():
        for line in index.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.strip():
                item = json.loads(line)
                entries[item["path"]] = item
    return entries


def _materialize(artifacts: Path, root: Path, index: dict[str, dict[str, Any]]) -> None:
    host = artifacts / "host"
    for source in host.rglob("*"):
        if not source.is_file() or source.name == "file_index.jsonl":
            continue
        rel = source.relative_to(host)
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source.read_bytes())
        meta = index.get(f"/{rel.as_posix()}")
        if meta:
            os.chmod(target, (meta["mode"] & 0o777) | 0o400)
            os.utime(target, (meta["mtime"], meta["mtime"]))
    # Only history links to /dev/null are recreated; no other suspect link is followed.
    for path, meta in index.items():
        if meta.get("link") == "/dev/null" and path.endswith("_history"):
            target = root / path.lstrip("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            if not target.exists():
                target.symlink_to("/dev/null")


def derive_host_records(artifacts: Path, collected: float) -> None:
    """Write persistence, logs, stealth and package records next to the raw files."""
    if not (artifacts / "host").is_dir():
        return
    index = _load_index(artifacts)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        _materialize(artifacts, root, index)
        results = {
            "persistence/persistence.json": collect_persistence(root),
            "logs/logs_and_files.json": collect_logs_and_files(root),
            "stealth/stealth.json": collect_stealth_indicators(root),
            "packages/pkg_integrity.json": collect_packages(root, verify_dpkg_hashes=False),
        }
        # Report suspect-host paths, not the temporary folder.
        results = {k: json.loads(json.dumps(v).replace(str(root), "")) for k, v in results.items()}

    for item in results["persistence/persistence.json"].get("items", []):
        meta = index.get(item.get("path", ""))
        if meta:
            item["stat"] = {"mode": oct(meta["mode"] & 0o7777), "uid": meta["uid"], "size_bytes": meta["size"],
                            "mtime_utc": _iso(meta["mtime"]), "ctime_utc": _iso(meta["ctime"])}
        content = str(item.get("content") or "")
        lines = [ln for ln in content.splitlines() if not ln.strip().startswith("#")]
        if any(BAD_COMMAND.search(ln) or TEMP_EXEC.search(ln) for ln in lines):
            item["suspicious"] = True

    logs = results["logs/logs_and_files.json"]
    logs["file_metadata_checks"] = [
        {"path": path, "status": "OK", "mode": oct(meta["mode"] & 0o7777), "uid": meta["uid"],
         "size_bytes": meta["size"], "mtime_utc": _iso(meta["mtime"]), "ctime_utc": _iso(meta["ctime"]),
         "anomalies": ["MTIME_AFTER_CTIME"] if meta["mtime"] > meta["ctime"] + 1 else []}
        for path, meta in sorted(index.items())
        if meta["mode"] & 0o170000 == 0o100000 and path.startswith(WATCHED)
        and collected - meta["ctime"] <= RECENT_DAYS * 86400
    ]
    events = []
    for name in ("auth.log.1", "auth.log", "secure"):
        log = artifacts / "host" / "var" / "log" / name
        if log.is_file():
            for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
                if AUTH_LINE.search(line) and (stamp := _auth_time(line, collected)):
                    events.append({"timestamp_utc": stamp, "path": f"/var/log/{name}", "line": line[:240],
                                   "timestamp_provenance": _auth_provenance(line)})
    logs["auth_events"] = events[-2000:]
    audit_events: list[dict[str, Any]] = []
    audit_sources: list[dict[str, Any]] = []
    for name in ("audit.log.1", "audit.log"):
        alog = artifacts / "host" / "var" / "log" / "audit" / name
        if alog.is_file():
            raw_audit = alog.read_bytes()
            parsed = parse_auditd_lines(raw_audit.decode("utf-8", errors="replace"), path=f"/var/log/audit/{name}")
            for event in parsed:
                event["source_artifact"] = f"host/var/log/audit/{name}"
            audit_events.extend(parsed)
            audit_sources.append({
                "path": f"host/var/log/audit/{name}",
                "sha256": hashlib.sha256(raw_audit).hexdigest(),
                "size_bytes": len(raw_audit),
                "parsed_event_count": len(parsed),
            })

    # De-duplicate overlapping rotated/current log records by the kernel audit
    # event identity, then retain the newest events in timestamp order.
    unique_audit: dict[tuple[str, int], dict[str, Any]] = {}
    for event in audit_events:
        identity = (str(event.get("timestamp_raw") or event.get("timestamp_utc") or ""), int(event.get("audit_serial") or 0))
        unique_audit[identity] = event
    audit_events = sorted(
        unique_audit.values(),
        key=lambda item: (float(item.get("timestamp_epoch") or 0), int(item.get("audit_serial") or 0)),
    )[-2000:]
    logs["audit_events"] = audit_events
    logs["audit_collection"] = {
        "status": "CAPTURED_WITH_EVENTS" if audit_events else (
            "CAPTURED_NO_EVENTS" if audit_sources else "NOT_PRESENT_IN_ACQUISITION"
        ),
        "source": "raw_host_snapshot",
        "source_files": audit_sources,
        "event_count": len(audit_events),
        "event_timestamp_provenance": "auditd_msg_epoch",
        "derived_at_utc": _iso(collected),
    }
    logs.setdefault("summary", {})["audit_events"] = len(audit_events)

    for rel, payload in results.items():
        payload["collected_at_utc"] = _iso(collected)
        out = artifacts / rel
        if out.exists():
            # `--include-host-collectors` writes this file before host snapshot
            # derivation. Merge auditd data from the acquired raw host files
            # rather than silently skipping it or replacing live log metadata.
            if rel == "logs/logs_and_files.json":
                try:
                    existing = json.loads(out.read_text(encoding="utf-8"))
                    # Records parsed from the raw snapshot must survive the merge.
                    if payload.get("auth_events"):
                        existing["auth_events"] = payload["auth_events"]
                    checks = {c.get("path"): c for c in existing.get("file_metadata_checks", [])}
                    for check in payload.get("file_metadata_checks", []):
                        checks.setdefault(check.get("path"), check)
                    existing["file_metadata_checks"] = list(checks.values())
                    if audit_sources:
                        existing["audit_events"] = payload.get("audit_events", [])
                        existing["audit_collection"] = payload.get("audit_collection", {})
                    else:
                        # Report the absence of raw audit input without erasing
                        # any audit events that may already be present.
                        existing.setdefault("audit_collection", {
                            "status": "NOT_PRESENT_IN_RAW_HOST_SNAPSHOT",
                            "source": "raw_host_snapshot",
                            "source_files": [],
                            "event_count": len(existing.get("audit_events", [])),
                            "event_timestamp_provenance": "auditd_msg_epoch",
                            "derived_at_utc": _iso(collected),
                        })
                    summary = existing.setdefault("summary", {})
                    summary["audit_events"] = len(existing.get("audit_events", []))
                    out.write_text(json.dumps(existing, indent=2), encoding="utf-8")
                except (OSError, json.JSONDecodeError, TypeError):
                    # Do not destroy a pre-existing collector artifact if it
                    # cannot be safely parsed; record the condition separately.
                    raise RuntimeError(f"Could not safely merge acquired auditd records into {out}")
            continue
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
