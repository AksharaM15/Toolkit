"""Chronological UTC timeline builder across every volatile, persistent, tamper, and custody stream."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def _parse_utc(ts: str | None) -> tuple[float, str]:
    """Parse an ISO-8601 UTC string into (epoch_seconds, normalized_iso_z)."""
    if not ts:
        return 0.0, "1970-01-01T00:00:00Z"
    try:
        cleaned = str(ts).replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.timestamp(), dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return 0.0, str(ts)


def _epoch_to_iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_timeline(
    persistence_data: dict[str, Any] | None = None,
    logs_and_files_data: dict[str, Any] | None = None,
    custody_events: list[dict[str, Any]] | None = None,
    *,
    volatile_processes: list[dict[str, Any]] | None = None,
    crossview_checks: list[dict[str, Any]] | None = None,
    impact_ledger: list[dict[str, Any]] | None = None,
    packages_data: dict[str, Any] | None = None,
    stealth_data: dict[str, Any] | None = None,
    host_info: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """
    Build a sorted list of timeline entries in UTC across all evidence layers:
    host boot/collection, volatile processes, persistence, logs, file metadata
    (btime/ctime/mtime), packages, stealth detectors, cross-view checks, impact ledger,
    and chain-of-custody events.
    """
    entries: list[tuple[float, dict[str, Any]]] = []
    default_ts = (host_info or {}).get("collected_at_utc") or (persistence_data or {}).get("collected_at_utc") or (logs_and_files_data or {}).get("collected_at_utc")
    boot_unix = float((host_info or {}).get("boot_time_unix") or 0)
    clk_tck = float((host_info or {}).get("clk_tck") or 100) or 100.0

    if host_info and boot_unix > 0:
        entries.append((
            boot_unix,
            {
                "timestamp_utc": _epoch_to_iso(boot_unix),
                "source": "host",
                "category": "kernel_boot",
                "path": None,
                "sha256": None,
                "flags": [],
                "summary": f"Host {host_info.get('hostname', 'unknown')} booted ({host_info.get('kernel_release', 'unknown')})",
            },
        ))

    if persistence_data:
        for item in persistence_data.get("items", []):
            st = item.get("stat") or {}
            raw_ts = st.get("mtime_utc") or st.get("ctime_utc") or persistence_data.get("collected_at_utc") or default_ts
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
            raw_ts = meta.get("mtime_utc") or meta.get("ctime_utc") or logs_and_files_data.get("collected_at_utc") or default_ts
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
            anomalies = list(check.get("anomalies") or [])
            raw_ts = check.get("mtime_utc") or check.get("ctime_utc") or logs_and_files_data.get("collected_at_utc") or default_ts
            epoch, iso_ts = _parse_utc(raw_ts)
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
            # Emit distinct inode ctime/btime event when mtime differs suspiciously (timestomp trace)
            if check.get("ctime_utc") and any(str(a).startswith("MTIME_") for a in anomalies):
                c_ep, c_iso = _parse_utc(check.get("ctime_utc"))
                entries.append((
                    c_ep,
                    {
                        "timestamp_utc": c_iso,
                        "source": "file_metadata",
                        "category": "inode_ctime_divergence",
                        "path": check.get("path"),
                        "sha256": None,
                        "flags": anomalies,
                        "summary": f"Inode ctime recorded at {c_iso} while mtime={check.get('mtime_utc')} ({', '.join(anomalies)})",
                    },
                ))

    for event in (logs_and_files_data or {}).get("auth_events", []):
        epoch, iso_ts = _parse_utc(event.get("timestamp_utc"))
        entries.append((
            epoch,
            {
                "timestamp_utc": iso_ts,
                "source": "auth_log",
                "category": "auth_event",
                "path": event.get("path"),
                "sha256": None,
                "flags": [],
                "summary": event.get("line", ""),
            },
        ))

    if volatile_processes:
        for proc in volatile_processes:
            flags_obj = proc.get("flags") or {}
            if flags_obj.get("collector_self"):
                continue
            active_flags = [k for k, v in flags_obj.items() if v is True]
            if int(flags_obj.get("anon_rwx_count") or 0) > 0:
                active_flags.append(f"anon_rwx={flags_obj['anon_rwx_count']}")
            exe = str(proc.get("exe_path") or "")
            is_notable = bool(active_flags) or exe.startswith(("/tmp/", "/var/tmp/", "/dev/shm/"))
            if not is_notable:
                continue
            ticks = int(proc.get("start_time_ticks") or 0)
            if boot_unix > 0 and ticks > 0:
                ep = boot_unix + (ticks / clk_tck)
                iso = _epoch_to_iso(ep)
            else:
                ep, iso = _parse_utc(default_ts)
            entries.append((
                ep,
                {
                    "timestamp_utc": iso,
                    "source": "volatile_process",
                    "category": "process_start",
                    "path": proc.get("exe_path") or proc.get("comm"),
                    "sha256": proc.get("exe_sha256"),
                    "flags": active_flags,
                    "summary": f"PID {proc.get('pid')} ({proc.get('comm')}, ppid={proc.get('ppid')}, uid={proc.get('uid')}): {proc.get('exe_path') or 'n/a'} flags={active_flags or 'none'}",
                },
            ))

    if packages_data:
        p_ts = packages_data.get("collected_at_utc") or default_ts
        p_ep, p_iso = _parse_utc(p_ts)
        for mismatch in packages_data.get("dpkg_md5_mismatches", []):
            entries.append((
                p_ep,
                {
                    "timestamp_utc": p_iso,
                    "source": "packages",
                    "category": "dpkg_md5_mismatch",
                    "path": mismatch.get("path"),
                    "sha256": mismatch.get("actual_md5"),
                    "flags": ["DPKG_MD5_MISMATCH"],
                    "summary": f"Package file hash mismatch ({mismatch.get('package')}): {mismatch.get('path')}",
                },
            ))

    if stealth_data:
        s_ts = stealth_data.get("collected_at_utc") or default_ts
        s_ep, s_iso = _parse_utc(s_ts)
        for st in stealth_data.get("items", []):
            entries.append((
                s_ep,
                {
                    "timestamp_utc": s_iso,
                    "source": "stealth",
                    "category": st.get("category", "stealth"),
                    "path": st.get("path"),
                    "sha256": None,
                    "flags": list(st.get("anomalies") or []),
                    "summary": f"Stealth [{st.get('category')}]: {st.get('path')} ({', '.join(st.get('anomalies') or [])})",
                },
            ))

    if crossview_checks:
        cv_ep, cv_iso = _parse_utc(default_ts)
        for chk in crossview_checks:
            status = chk.get("status", "UNKNOWN")
            if status == "CONSISTENT":
                continue
            entries.append((
                cv_ep,
                {
                    "timestamp_utc": cv_iso,
                    "source": "crossview",
                    "category": chk.get("domain", "crossview"),
                    "path": None,
                    "sha256": None,
                    "flags": [status],
                    "summary": f"Cross-view {chk.get('domain')}: {status} ({chk.get('view_a_name')}={chk.get('view_a_count')} vs {chk.get('view_b_name')}={chk.get('view_b_count')})",
                },
            ))

    if impact_ledger:
        for row in impact_ledger:
            ep, iso = _parse_utc(row.get("timestamp_utc") or default_ts)
            act = (row.get("collector_activity") or {}).get("tag", "NONE")
            entries.append((
                ep,
                {
                    "timestamp_utc": iso,
                    "source": "impact_ledger",
                    "category": row.get("collector_module", "collector"),
                    "path": row.get("target"),
                    "sha256": None,
                    "flags": [row.get("impact_level", "MINIMIZED_IMPACT")] + ([act] if act == "COLLECTOR_ACTIVITY" else []),
                    "summary": f"Collector [{row.get('impact_level')}]: {row.get('collector_module')} -> {row.get('target')}",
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

    entries.sort(key=lambda pair: (pair[0], pair[1]["timestamp_utc"], pair[1]["source"], str(pair[1].get("summary", ""))))
    return [entry for _epoch, entry in entries]
