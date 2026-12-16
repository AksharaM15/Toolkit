"""Chronological UTC timeline builder across persistence, log/file metadata, and custody events."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def _parse_utc(ts: str | None) -> tuple[float, str]:
    """Parse an ISO-8601 UTC string into (epoch_seconds, normalized_iso_z)."""
    if not ts:
        return 0.0, "1970-01-01T00:00:00Z"
    try:
        cleaned = ts.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.timestamp(), dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return 0.0, ts


def build_timeline(
    persistence_data: dict[str, Any] | None = None,
    logs_and_files_data: dict[str, Any] | None = None,
    custody_events: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """
    Build a sorted list of timeline entries in UTC from collected artifacts and custody events.
    Each entry contains: timestamp_utc, source, category, summary, path, and metadata.
    """
    entries: list[tuple[float, dict[str, Any]]] = []

    if persistence_data:
        for item in persistence_data.get("items", []):
            st = item.get("stat") or {}
            raw_ts = st.get("mtime_utc") or st.get("ctime_utc") or persistence_data.get("collected_at_utc")
            epoch, iso_ts = _parse_utc(raw_ts)
            flags = []
            if item.get("suspicious"):
                flags.append("SUSPICIOUS_PATTERN")
            if item.get("forced_command"):
                flags.append("FORCED_COMMAND")
            if item.get("permissive_mode"):
                flags.append("PERMISSIVE_MODE")

            entries.append((
                epoch,
                {
                    "timestamp_utc": iso_ts,
                    "source": "persistence",
                    "category": item.get("kind", "persistence"),
                    "path": item.get("path"),
                    "sha256": item.get("sha256"),
                    "flags": flags,
                    "summary": f"{item.get('kind', 'persistence')}: {item.get('path')} ({item.get('status')})",
                },
            ))

    if logs_and_files_data:
        for log in logs_and_files_data.get("logs", []):
            meta = log.get("meta") or {}
            raw_ts = meta.get("mtime_utc") or meta.get("ctime_utc") or logs_and_files_data.get("collected_at_utc")
            epoch, iso_ts = _parse_utc(raw_ts)
            flags = []
            if meta.get("zero_byte_anomaly"):
                flags.append("ZERO_BYTE_LOG")
            if meta.get("raced_during_read"):
                flags.append("RACED_DURING_READ")

            entries.append((
                epoch,
                {
                    "timestamp_utc": iso_ts,
                    "source": "logs_and_files",
                    "category": log.get("kind", "log"),
                    "path": log.get("path"),
                    "sha256": log.get("sha256"),
                    "flags": flags,
                    "summary": f"Log {log.get('kind')}: {log.get('path')} [{log.get('status')}]",
                },
            ))

        for check in logs_and_files_data.get("file_metadata_checks", []):
            if check.get("status") != "OK":
                continue
            raw_ts = check.get("mtime_utc") or check.get("ctime_utc") or logs_and_files_data.get("collected_at_utc")
            epoch, iso_ts = _parse_utc(raw_ts)
            anomalies = check.get("anomalies") or []
            entries.append((
                epoch,
                {
                    "timestamp_utc": iso_ts,
                    "source": "file_metadata",
                    "category": "metadata_check",
                    "path": check.get("path"),
                    "sha256": None,
                    "flags": anomalies,
                    "summary": f"Metadata check: {check.get('path')} anomalies={anomalies or 'none'}",
                },
            ))

    if custody_events:
        for ev in custody_events:
            raw_ts = ev.get("timestamp_utc")
            epoch, iso_ts = _parse_utc(raw_ts)
            entries.append((
                epoch,
                {
                    "timestamp_utc": iso_ts,
                    "source": "custody",
                    "category": ev.get("event", "CUSTODY_EVENT"),
                    "path": None,
                    "sha256": ev.get("event_hash"),
                    "flags": [],
                    "summary": f"Custody #{ev.get('seq')}: {ev.get('event')} by {ev.get('actor')}",
                },
            ))

    entries.sort(key=lambda pair: (pair[0], pair[1]["timestamp_utc"], pair[1]["source"]))
    return [entry for _epoch, entry in entries]
