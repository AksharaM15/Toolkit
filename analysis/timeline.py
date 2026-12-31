"""Chronological UTC timeline builder with explicit timestamp provenance, journald ingestion, and missing-event gap analysis."""

from __future__ import annotations

import json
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
        return dt.timestamp(), _datetime_to_iso_utc(dt)
    except ValueError:
        return 0.0, str(ts)


def _epoch_to_iso(epoch: float) -> str:
    return _datetime_to_iso_utc(datetime.fromtimestamp(epoch, tz=timezone.utc))


def _datetime_to_iso_utc(dt: datetime) -> str:
    """Format UTC timestamps without discarding source microsecond precision."""
    dt = dt.astimezone(timezone.utc)
    base = dt.strftime("%Y-%m-%dT%H:%M:%S")
    if dt.microsecond:
        base += f".{dt.microsecond:06d}".rstrip("0")
    return base + "Z"


def parse_journald_export(raw_bytes: bytes | str) -> list[dict[str, Any]]:
    """Parse raw `journalctl -o json` JSONL or JSON array records."""
    text = raw_bytes.decode("utf-8", errors="replace") if isinstance(raw_bytes, bytes) else raw_bytes
    text = text.strip()
    if not text:
        return []
    records: list[dict[str, Any]] = []
    if text.startswith("["):
        try:
            loaded = json.loads(text)
            if isinstance(loaded, list):
                records = [r for r in loaded if isinstance(r, dict)]
        except json.JSONDecodeError:
            records = []
    else:
        for ln in text.splitlines():
            ln = ln.strip()
            if not ln:
                continue
            try:
                obj = json.loads(ln)
                if isinstance(obj, dict):
                    records.append(obj)
            except json.JSONDecodeError:
                continue
    return records


def _journal_realtime_iso(rec: dict[str, Any]) -> tuple[float, str]:
    rt = rec.get("__REALTIME_TIMESTAMP")
    if rt is not None:
        try:
            sec = int(rt) / 1_000_000.0
            return sec, _epoch_to_iso(sec)
        except (ValueError, TypeError):
            pass
    return _parse_utc(rec.get("timestamp_utc"))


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
    journal_events: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """
    Build a sorted UTC timeline across all evidence sources, recording original timestamp,
    collection timestamp (`collected_at_utc`), and explicit `timestamp_provenance`.
    """
    entries: list[tuple[float, dict[str, Any]]] = []
    collected_at = (
        (host_info or {}).get("collected_at_utc")
        or (persistence_data or {}).get("collected_at_utc")
        or (logs_and_files_data or {}).get("collected_at_utc")
        or ""
    )
    boot_unix = float((host_info or {}).get("boot_time_unix") or 0)
    clk_tck = float((host_info or {}).get("clk_tck") or 100) or 100.0

    def add(epoch: float, item: dict[str, Any]) -> None:
        item.setdefault("collected_at_utc", collected_at or None)
        entries.append((epoch, item))

    if host_info and boot_unix > 0:
        add(
            boot_unix,
            {
                "timestamp_utc": _epoch_to_iso(boot_unix),
                "timestamp_provenance": "kernel_proc_stat_btime",
                "source": "host",
                "category": "kernel_boot",
                "path": None,
                "sha256": None,
                "flags": [],
                "summary": f"Host {host_info.get('hostname', 'unknown')} booted ({host_info.get('kernel_release', 'unknown')})",
            },
        )

    if persistence_data:
        for item in persistence_data.get("items", []):
            st = item.get("stat") or {}
            prov = "kernel_statx_mtime" if st.get("mtime_utc") else ("kernel_statx_ctime" if st.get("ctime_utc") else "collector_wallclock_utc")
            raw_ts = st.get("mtime_utc") or st.get("ctime_utc") or persistence_data.get("collected_at_utc") or collected_at
            epoch, iso_ts = _parse_utc(raw_ts)
            flags = []
            if item.get("suspicious"):
                flags.append("SUSPICIOUS_PATTERN")
            if item.get("forced_command"):
                flags.append("FORCED_COMMAND")
            if item.get("permissive_mode"):
                flags.append("PERMISSIVE_MODE")

            add(
                epoch,
                {
                    "timestamp_utc": iso_ts,
                    "timestamp_provenance": prov,
                    "source": "persistence",
                    "category": item.get("kind", "persistence"),
                    "path": item.get("path"),
                    "sha256": item.get("sha256"),
                    "flags": flags,
                    "summary": f"{item.get('kind', 'persistence')}: {item.get('path')} ({item.get('status')})",
                },
            )

    if logs_and_files_data:
        for log in logs_and_files_data.get("logs", []):
            meta = log.get("meta") or {}
            prov = "kernel_statx_mtime" if meta.get("mtime_utc") else ("kernel_statx_ctime" if meta.get("ctime_utc") else "collector_wallclock_utc")
            raw_ts = meta.get("mtime_utc") or meta.get("ctime_utc") or logs_and_files_data.get("collected_at_utc") or collected_at
            epoch, iso_ts = _parse_utc(raw_ts)
            flags = []
            if meta.get("zero_byte_anomaly"):
                flags.append("ZERO_BYTE_LOG")
            if meta.get("raced_during_read"):
                flags.append("RACED_DURING_READ")

            add(
                epoch,
                {
                    "timestamp_utc": iso_ts,
                    "timestamp_provenance": prov,
                    "source": "logs_and_files",
                    "category": log.get("kind", "log"),
                    "path": log.get("path"),
                    "sha256": log.get("sha256"),
                    "flags": flags,
                    "summary": f"Log {log.get('kind')}: {log.get('path')} [{log.get('status')}]",
                },
            )

        for check in logs_and_files_data.get("file_metadata_checks", []):
            if check.get("status") != "OK":
                continue
            anomalies = list(check.get("anomalies") or [])
            prov = "kernel_statx_mtime" if check.get("mtime_utc") else ("kernel_statx_ctime" if check.get("ctime_utc") else "collector_wallclock_utc")
            raw_ts = check.get("mtime_utc") or check.get("ctime_utc") or logs_and_files_data.get("collected_at_utc") or collected_at
            epoch, iso_ts = _parse_utc(raw_ts)
            add(
                epoch,
                {
                    "timestamp_utc": iso_ts,
                    "timestamp_provenance": prov,
                    "source": "file_metadata",
                    "category": "metadata_check",
                    "path": check.get("path"),
                    "sha256": None,
                    "flags": anomalies,
                    "summary": f"Metadata check: {check.get('path')} anomalies={anomalies or 'none'}",
                },
            )
            if check.get("ctime_utc") and any(str(a).startswith("MTIME_") for a in anomalies):
                c_ep, c_iso = _parse_utc(check.get("ctime_utc"))
                add(
                    c_ep,
                    {
                        "timestamp_utc": c_iso,
                        "timestamp_provenance": "kernel_statx_ctime",
                        "source": "file_metadata",
                        "category": "inode_ctime_divergence",
                        "path": check.get("path"),
                        "sha256": None,
                        "flags": anomalies,
                        "summary": f"Inode ctime recorded at {c_iso} while mtime={check.get('mtime_utc')} ({', '.join(anomalies)})",
                    },
                )

    for event in (logs_and_files_data or {}).get("auth_events", []):
        epoch, iso_ts = _parse_utc(event.get("timestamp_utc"))
        add(
            epoch,
            {
                "timestamp_utc": iso_ts,
                "timestamp_provenance": event.get("timestamp_provenance") or "syslog_wallclock_naive_utc",
                "source": "auth_log",
                "category": "auth_event",
                "path": event.get("path"),
                "sha256": None,
                "flags": [],
                "summary": event.get("line", ""),
            },
        )

    for ev in (logs_and_files_data or {}).get("audit_events", []):
        epoch, iso_ts = _parse_utc(ev.get("timestamp_utc"))
        add(
            epoch,
            {
                "timestamp_utc": iso_ts,
                "timestamp_provenance": "auditd_msg_epoch",
                "source": "auditd",
                "category": ev.get("event_type", "SYSCALL"),
                "path": ev.get("exe_path") or ev.get("path"),
                "sha256": None,
                "flags": [f"key={ev['audit_key']}"] if ev.get("audit_key") else [],
                "audit_serial": ev.get("audit_serial"),
                "audit_record_types": ev.get("record_types", []),
                "audit_key": ev.get("audit_key"),
                "pid": ev.get("pid"),
                "ppid": ev.get("ppid"),
                "uid": ev.get("uid"),
                "auid": ev.get("auid"),
                "comm": ev.get("comm"),
                "exe_path": ev.get("exe_path"),
                "file_path": ev.get("file_path"),
                "syscall": ev.get("syscall"),
                "success": ev.get("success"),
                "source_artifact": ev.get("source_artifact") or ev.get("path"),
                "summary": f"auditd {ev.get('event_type', 'SYSCALL')} (serial={ev.get('audit_serial')}): {ev.get('cmdline') or ev.get('line', '')}",
            },
        )

    for rec in journal_events or []:
        epoch, iso_ts = _journal_realtime_iso(rec)
        unit = rec.get("_SYSTEMD_UNIT") or rec.get("SYSLOG_IDENTIFIER") or rec.get("_COMM") or "journal"
        msg = str(rec.get("MESSAGE") or "")[:240]
        seq = rec.get("__SEQNUM")
        seq_note = f" [seq={seq}]" if seq is not None else ""
        add(
            epoch,
            {
                "timestamp_utc": iso_ts,
                "timestamp_provenance": "journald_realtime_us",
                "source": "journald",
                "category": str(unit),
                "path": f"journal:{rec.get('_BOOT_ID', '')[:12]}",
                "sha256": None,
                "flags": [],
                "seqnum": int(seq) if str(seq or "").isdigit() else None,
                "seqnum_id": rec.get("__SEQNUM_ID") or rec.get("_BOOT_ID"),
                "summary": f"{unit} (pid={rec.get('_PID', '?')}){seq_note}: {msg}",
            },
        )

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
                prov = "proc_boot_plus_ticks"
            else:
                ep, iso = _parse_utc(collected_at)
                prov = "collector_wallclock_utc"
            add(
                ep,
                {
                    "timestamp_utc": iso,
                    "timestamp_provenance": prov,
                    "source": "volatile_process",
                    "category": "process_start",
                    "path": proc.get("exe_path") or proc.get("comm"),
                    "sha256": proc.get("exe_sha256"),
                    "flags": active_flags,
                    "summary": f"PID {proc.get('pid')} ({proc.get('comm')}, ppid={proc.get('ppid')}, uid={proc.get('uid')}): {proc.get('exe_path') or 'n/a'} flags={active_flags or 'none'}",
                },
            )

    if packages_data:
        p_ts = packages_data.get("collected_at_utc") or collected_at
        p_ep, p_iso = _parse_utc(p_ts)
        for mismatch in packages_data.get("dpkg_md5_mismatches", []):
            add(
                p_ep,
                {
                    "timestamp_utc": p_iso,
                    "timestamp_provenance": "collector_wallclock_utc",
                    "source": "packages",
                    "category": "dpkg_md5_mismatch",
                    "path": mismatch.get("path"),
                    "sha256": mismatch.get("actual_md5"),
                    "flags": ["DPKG_MD5_MISMATCH"],
                    "summary": f"Package file hash mismatch ({mismatch.get('package')}): {mismatch.get('path')}",
                },
            )

    if stealth_data:
        s_ts = stealth_data.get("collected_at_utc") or collected_at
        s_ep, s_iso = _parse_utc(s_ts)
        for st in stealth_data.get("items", []):
            add(
                s_ep,
                {
                    "timestamp_utc": s_iso,
                    "timestamp_provenance": "collector_wallclock_utc",
                    "source": "stealth",
                    "category": st.get("category", "stealth"),
                    "path": st.get("path"),
                    "sha256": None,
                    "flags": list(st.get("anomalies") or []),
                    "summary": f"Stealth [{st.get('category')}]: {st.get('path')} ({', '.join(st.get('anomalies') or [])})",
                },
            )

    if crossview_checks:
        cv_ep, cv_iso = _parse_utc(collected_at)
        for chk in crossview_checks:
            status = chk.get("status", "UNKNOWN")
            if status == "CONSISTENT":
                continue
            add(
                cv_ep,
                {
                    "timestamp_utc": cv_iso,
                    "timestamp_provenance": "collector_wallclock_utc",
                    "source": "crossview",
                    "category": chk.get("domain", "crossview"),
                    "path": None,
                    "sha256": None,
                    "flags": [status],
                    "summary": f"Cross-view {chk.get('domain')}: {status} ({chk.get('view_a_name')}={chk.get('view_a_count')} vs {chk.get('view_b_name')}={chk.get('view_b_count')})",
                },
            )

    if impact_ledger:
        for row in impact_ledger:
            ep, iso = _parse_utc(row.get("timestamp_utc") or collected_at)
            act = (row.get("collector_activity") or {}).get("tag", "NONE")
            add(
                ep,
                {
                    "timestamp_utc": iso,
                    "timestamp_provenance": "collector_wallclock_utc",
                    "source": "impact_ledger",
                    "category": row.get("collector_module", "collector"),
                    "path": row.get("target"),
                    "sha256": None,
                    "flags": [row.get("impact_level", "MINIMIZED_IMPACT")] + ([act] if act == "COLLECTOR_ACTIVITY" else []),
                    "summary": f"Collector [{row.get('impact_level')}]: {row.get('collector_module')} -> {row.get('target')}",
                },
            )

    if custody_events:
        for ev in custody_events:
            raw_ts = ev.get("timestamp_utc")
            epoch, iso_ts = _parse_utc(raw_ts)
            add(
                epoch,
                {
                    "timestamp_utc": iso_ts,
                    "timestamp_provenance": "custody_wallclock_utc",
                    "source": "custody",
                    "category": ev.get("event", "CUSTODY_EVENT"),
                    "path": None,
                    "sha256": ev.get("event_hash"),
                    "flags": [],
                    "summary": f"Custody #{ev.get('seq')}: {ev.get('event')} by {ev.get('actor')}",
                },
            )

    entries.sort(key=lambda pair: (pair[0], pair[1]["timestamp_utc"], pair[1]["source"], str(pair[1].get("summary", ""))))
    return [entry for _epoch, entry in entries]


def analyze_timeline_gaps(
    timeline: list[dict[str, Any]],
    min_quiet_gap_seconds: int = 900,
) -> list[dict[str, Any]]:
    """
    Detect missing-event gaps across journald sequence numbers, system/auth log quiet windows,
    and timestamp provenance anomalies (timestomping or future timestamps).
    """
    gaps: list[dict[str, Any]] = []

    # 1. journald __SEQNUM sequence discontinuities per journal stream (__SEQNUM_ID / _BOOT_ID)
    by_stream: dict[str, list[dict[str, Any]]] = {}
    for row in timeline:
        if row.get("source") == "journald" and row.get("seqnum") is not None:
            sid = str(row.get("seqnum_id") or "default")
            by_stream.setdefault(sid, []).append(row)

    for sid, rows in sorted(by_stream.items()):
        rows.sort(key=lambda r: int(r["seqnum"]))
        for i in range(1, len(rows)):
            prev_s = int(rows[i - 1]["seqnum"])
            curr_s = int(rows[i]["seqnum"])
            if curr_s > prev_s + 1:
                gaps.append({
                    "gap_type": "JOURNAL_SEQUENCE_GAP",
                    "severity": "HIGH",
                    "stream_id": sid,
                    "missing_events_count": curr_s - prev_s - 1,
                    "from_seq": prev_s,
                    "to_seq": curr_s,
                    "from_utc": rows[i - 1]["timestamp_utc"],
                    "to_utc": rows[i]["timestamp_utc"],
                    "reason": f"journald __SEQNUM jumped from {prev_s} to {curr_s} ({curr_s - prev_s - 1} missing records)",
                })

    # A journal without __SEQNUM cannot be checked; say so instead of reporting "no gaps".
    journal_rows = [r for r in timeline if r.get("source") == "journald"]
    unnumbered = sum(1 for r in journal_rows if r.get("seqnum") is None)
    if unnumbered:
        gaps.append({
            "gap_type": "SEQUENCE_CHECK_NOT_EVALUATED",
            "severity": "INFO",
            "records_without_seqnum": unnumbered,
            "reason": f"{unnumbered} journal record(s) have no __SEQNUM (needs systemd 254+); sequence gaps were not checked for them",
        })

    # 2. Quiet windows, per source so one stream cannot hide a hole in another
    for source in ("journald", "auth_log"):
        log_rows = sorted(
            (r for r in timeline if r.get("source") == source and r.get("timestamp_utc") != "1970-01-01T00:00:00Z"),
            key=lambda r: _parse_utc(r["timestamp_utc"])[0],
        )
        for i in range(1, len(log_rows)):
            ep1, ts1 = _parse_utc(log_rows[i - 1]["timestamp_utc"])
            ep2, ts2 = _parse_utc(log_rows[i]["timestamp_utc"])
            delta = ep2 - ep1
            if delta >= min_quiet_gap_seconds:
                gaps.append({
                    "gap_type": "QUIET_LOG_GAP",
                    "severity": "MEDIUM",
                    "source": source,
                    "gap_seconds": int(delta),
                    "from_utc": ts1,
                    "to_utc": ts2,
                    "reason": f"No {source} events recorded for {int(delta)}s ({ts1} -> {ts2}); idle time or reboot can also cause this",
                })

    # 3. Provenance / timestomp divergence checks
    for row in timeline:
        flags = set(row.get("flags") or [])
        if any(f.startswith("MTIME_") for f in flags):
            gaps.append({
                "gap_type": "TIMESTAMP_PROVENANCE_ANOMALY",
                "severity": "HIGH",
                "path": row.get("path"),
                "provenance": row.get("timestamp_provenance"),
                "timestamp_utc": row.get("timestamp_utc"),
                "reason": f"Timestomp discrepancy detected on {row.get('path')}: {', '.join(sorted(flags))}",
            })
        elif row.get("collected_at_utc") and row.get("timestamp_utc"):
            ep_ev, _ = _parse_utc(row["timestamp_utc"])
            ep_col, _ = _parse_utc(row["collected_at_utc"])
            if ep_ev > ep_col + 60:
                gaps.append({
                    "gap_type": "FUTURE_EVENT_TIMESTAMP",
                    "severity": "HIGH",
                    "path": row.get("path"),
                    "provenance": row.get("timestamp_provenance"),
                    "timestamp_utc": row["timestamp_utc"],
                    "collected_at_utc": row["collected_at_utc"],
                    "reason": f"Event timestamp {row['timestamp_utc']} exceeds collection time {row['collected_at_utc']}",
                })

    return gaps

