"""SQLite persistence layer for evidence bundles, artifacts, custody events, and findings."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _iso_epoch(ts: str | None) -> float | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


class EvidenceStore:
    """Normalized SQLite store for a forensic case or investigation workspace."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self.conn:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS custody_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    seq INTEGER NOT NULL,
                    timestamp_utc TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    event TEXT NOT NULL,
                    target_host TEXT,
                    workstation_host TEXT,
                    prev_event_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL,
                    details_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS artifacts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    category TEXT NOT NULL,
                    kind TEXT,
                    path TEXT,
                    status TEXT,
                    sha256 TEXT,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS timeline_entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    source TEXT NOT NULL,
                    category TEXT NOT NULL,
                    path TEXT,
                    sha256 TEXT,
                    flags_json TEXT NOT NULL,
                    summary TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    severity TEXT NOT NULL,
                    finding_type TEXT NOT NULL,
                    path TEXT,
                    package_name TEXT,
                    reasons_json TEXT NOT NULL,
                    details_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS baseline_collections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    boot_id TEXT,
                    collected_at_utc TEXT NOT NULL,
                    overall_verdict TEXT NOT NULL,
                    overall_risk_score INTEGER NOT NULL,
                    processes_count INTEGER NOT NULL,
                    sockets_count INTEGER NOT NULL,
                    persistence_count INTEGER NOT NULL,
                    findings_count INTEGER NOT NULL,
                    elapsed_ms INTEGER NOT NULL DEFAULT 0,
                    rss_kb INTEGER NOT NULL DEFAULT 0,
                    bundle_bytes INTEGER NOT NULL DEFAULT 0,
                    snapshot_json TEXT NOT NULL,
                    findings_summary_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS collection_failures (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    occurred_at_utc TEXT NOT NULL,
                    exit_code INTEGER NOT NULL,
                    error_message TEXT NOT NULL,
                    collector_mode TEXT NOT NULL DEFAULT 'scheduled'
                );
                """
            )
            existing_cols = {r[1] for r in self.conn.execute("PRAGMA table_info(baseline_collections)").fetchall()}
            for col in ("elapsed_ms", "rss_kb", "bundle_bytes"):
                if col not in existing_cols:
                    self.conn.execute(f"ALTER TABLE baseline_collections ADD COLUMN {col} INTEGER NOT NULL DEFAULT 0")

    def ingest_custody_events(self, events: list[dict[str, Any]]) -> int:
        """Insert a list of custody event dicts; returns number of rows inserted."""
        rows = [
            (
                int(ev.get("seq", idx + 1)),
                str(ev.get("timestamp_utc", "")),
                str(ev.get("actor", "")),
                str(ev.get("event", "")),
                ev.get("target_host"),
                ev.get("workstation_host"),
                str(ev.get("prev_event_hash", "")),
                str(ev.get("event_hash", "")),
                json.dumps(ev.get("details") or {}, sort_keys=True, ensure_ascii=False),
            )
            for idx, ev in enumerate(events)
        ]
        with self.conn:
            self.conn.executemany(
                """
                INSERT INTO custody_events (
                    seq, timestamp_utc, actor, event, target_host,
                    workstation_host, prev_event_hash, event_hash, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return len(rows)

    def ingest_collector_output(self, collector_payload: dict[str, Any]) -> int:
        """Normalize persistence, logs_and_files, or packages output into `artifacts`."""
        collector_name = str(collector_payload.get("collector") or "unknown")
        rows: list[tuple[Any, ...]] = []

        for item in collector_payload.get("items", []):
            rows.append(
                (
                    collector_name,
                    item.get("kind"),
                    item.get("path"),
                    item.get("status"),
                    item.get("sha256"),
                    json.dumps(item, sort_keys=True, ensure_ascii=False),
                )
            )

        for log in collector_payload.get("logs", []):
            rows.append(
                (
                    collector_name,
                    log.get("kind"),
                    log.get("path"),
                    log.get("status"),
                    log.get("sha256"),
                    json.dumps(log, sort_keys=True, ensure_ascii=False),
                )
            )

        for check in collector_payload.get("file_metadata_checks", []):
            rows.append(
                (
                    collector_name,
                    "file_metadata",
                    check.get("path"),
                    check.get("status"),
                    None,
                    json.dumps(check, sort_keys=True, ensure_ascii=False),
                )
            )

        for mismatch in collector_payload.get("dpkg_md5_mismatches", []):
            rows.append(
                (
                    collector_name,
                    "dpkg_md5_mismatch",
                    mismatch.get("path"),
                    "MISMATCH",
                    mismatch.get("actual_md5"),
                    json.dumps(mismatch, sort_keys=True, ensure_ascii=False),
                )
            )

        if not rows:
            return 0

        with self.conn:
            self.conn.executemany(
                """
                INSERT INTO artifacts (category, kind, path, status, sha256, payload_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return len(rows)

    def ingest_timeline(self, entries: list[dict[str, Any]]) -> int:
        """Insert chronological timeline entries."""
        rows = [
            (
                str(entry.get("timestamp_utc", "")),
                str(entry.get("source", "")),
                str(entry.get("category", "")),
                entry.get("path"),
                entry.get("sha256"),
                json.dumps(entry.get("flags") or [], ensure_ascii=False),
                str(entry.get("summary", "")),
            )
            for entry in entries
        ]
        if not rows:
            return 0
        with self.conn:
            self.conn.executemany(
                """
                INSERT INTO timeline_entries (
                    timestamp_utc, source, category, path, sha256, flags_json, summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return len(rows)

    def ingest_findings(self, findings: list[dict[str, Any]]) -> int:
        """Insert correlated findings or detection leads."""
        rows = [
            (
                str(f.get("severity", "MEDIUM")),
                str(f.get("type", "FINDING")),
                f.get("path"),
                f.get("package"),
                json.dumps(f.get("reasons") or [], ensure_ascii=False),
                json.dumps(f, sort_keys=True, ensure_ascii=False),
            )
            for f in findings
        ]
        if not rows:
            return 0
        with self.conn:
            self.conn.executemany(
                """
                INSERT INTO findings (
                    severity, finding_type, path, package_name, reasons_json, details_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return len(rows)

    def list_custody_events(self) -> list[dict[str, Any]]:
        cur = self.conn.execute("SELECT * FROM custody_events ORDER BY seq ASC, id ASC")
        out: list[dict[str, Any]] = []
        for row in cur.fetchall():
            item = dict(row)
            item["details"] = json.loads(item.pop("details_json"))
            out.append(item)
        return out

    def list_timeline(self) -> list[dict[str, Any]]:
        cur = self.conn.execute(
            "SELECT * FROM timeline_entries ORDER BY timestamp_utc ASC, id ASC"
        )
        out: list[dict[str, Any]] = []
        for row in cur.fetchall():
            item = dict(row)
            item["flags"] = json.loads(item.pop("flags_json"))
            out.append(item)
        return out

    def list_findings(self, severity: str | None = None) -> list[dict[str, Any]]:
        if severity:
            cur = self.conn.execute(
                "SELECT * FROM findings WHERE severity = ? ORDER BY id ASC",
                (severity,),
            )
        else:
            cur = self.conn.execute("SELECT * FROM findings ORDER BY id ASC")
        out: list[dict[str, Any]] = []
        for row in cur.fetchall():
            item = dict(row)
            item["reasons"] = json.loads(item.pop("reasons_json"))
            item["details"] = json.loads(item.pop("details_json"))
            out.append(item)
        return out

    def record_collection_snapshot(
        self,
        case_id: str,
        snapshot: dict[str, Any],
        report: dict[str, Any],
        collected_at_utc: str | None = None,
        elapsed_ms: int = 0,
        rss_kb: int = 0,
        bundle_bytes: int = 0,
    ) -> int:
        """Record a normalized host collection run for longitudinal multi-collection trend comparison."""
        host = report.get("host_info") or {}
        ts = str(collected_at_utc or host.get("collected_at_utc") or "")
        if not ts:
            raise ValueError("Case has no collected_at_utc; refusing to guess a collection time")
        hostname = str(host.get("hostname") or "unknown")
        boot_id = str(host.get("boot_id") or "")
        ranked = report.get("ranked_findings") or report.get("findings") or []
        f_summary = [
            {
                "id": str(f.get("id") or f.get("type") or "FINDING"),
                "severity": str(f.get("severity") or "MEDIUM").upper(),
                "target": str(f.get("display_path") or f.get("path") or f.get("artifact_path") or ""),
            }
            for f in ranked
        ]
        pers_count = len((snapshot.get("persistence") or {}).get("items", []))
        proc_count = len(snapshot.get("processes") or report.get("processes") or [])
        sock_count = len(snapshot.get("sockets") or [])

        with self.conn:
            cur = self.conn.execute(
                """
                INSERT INTO baseline_collections (
                    case_id, hostname, boot_id, collected_at_utc, overall_verdict,
                    overall_risk_score, processes_count, sockets_count,
                    persistence_count, findings_count, elapsed_ms, rss_kb, bundle_bytes,
                    snapshot_json, findings_summary_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    hostname,
                    boot_id,
                    ts,
                    str(report.get("overall_verdict") or "CLEAN / LOW RISK"),
                    int(report.get("overall_risk_score") or 0),
                    proc_count,
                    sock_count,
                    pers_count,
                    len(f_summary),
                    int(elapsed_ms),
                    int(rss_kb),
                    int(bundle_bytes),
                    json.dumps(snapshot, sort_keys=True, ensure_ascii=False),
                    json.dumps(f_summary, sort_keys=True, ensure_ascii=False),
                ),
            )
            return int(cur.lastrowid or 0)

    def record_collection_failure(
        self,
        case_id: str,
        hostname: str,
        exit_code: int,
        error_message: str,
        occurred_at_utc: str | None = None,
        collector_mode: str = "scheduled",
    ) -> int:
        """Record an unsuccessful or aborted collection run for operational reliability reporting."""
        ts = str(occurred_at_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        with self.conn:
            cur = self.conn.execute(
                """
                INSERT INTO collection_failures (
                    case_id, hostname, occurred_at_utc, exit_code, error_message, collector_mode
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (case_id, hostname, ts, int(exit_code), str(error_message), str(collector_mode)),
            )
            return int(cur.lastrowid or 0)

    def list_collection_failures(self, hostname: str | None = None) -> list[dict[str, Any]]:
        """Return recorded collection failures, optionally filtered by hostname."""
        if hostname:
            cur = self.conn.execute(
                "SELECT * FROM collection_failures WHERE hostname = ? ORDER BY id ASC",
                (hostname,),
            )
        else:
            cur = self.conn.execute("SELECT * FROM collection_failures ORDER BY id ASC")
        return [dict(r) for r in cur.fetchall()]

    def generate_baseline_trend_report(
        self,
        hostname: str | None = None,
        expected_interval_seconds: int = 3600,
    ) -> dict[str, Any]:
        """Compare sequential collections stored in SQLite, flagging reboots, missed runs, resource use & suspicious drift."""
        from analysis.diff import diff_snapshots

        if hostname:
            cur = self.conn.execute(
                "SELECT * FROM baseline_collections WHERE hostname = ? ORDER BY id ASC",
                (hostname,),
            )
        else:
            cur = self.conn.execute("SELECT * FROM baseline_collections ORDER BY id ASC")
        rows = [dict(r) for r in cur.fetchall()]
        failures = self.list_collection_failures(hostname=hostname)
        runs: list[dict[str, Any]] = []
        transitions: list[dict[str, Any]] = []
        reboots_detected = 0
        missed_collections_total = 0

        for idx, row in enumerate(rows, start=1):
            f_list = json.loads(row["findings_summary_json"])
            runs.append({
                "run_index": idx,
                "collection_id": row["id"],
                "case_id": row["case_id"],
                "hostname": row["hostname"],
                "boot_id": row.get("boot_id") or "",
                "collected_at_utc": row["collected_at_utc"],
                "overall_verdict": row["overall_verdict"],
                "overall_risk_score": row["overall_risk_score"],
                "processes_count": row["processes_count"],
                "sockets_count": row["sockets_count"],
                "persistence_count": row["persistence_count"],
                "findings_count": row["findings_count"],
                "resources": {
                    "elapsed_ms": row.get("elapsed_ms", 0),
                    "rss_kb": row.get("rss_kb", 0),
                    "bundle_bytes": row.get("bundle_bytes", 0),
                },
                "findings": f_list,
            })

        # Group by hostname so multi-system databases only diff consecutive runs of the same host.
        host_groups: dict[str, list[tuple[dict[str, Any], dict[str, Any]]]] = {}
        for row, run in zip(rows, runs):
            host_groups.setdefault(run["hostname"], []).append((row, run))

        timestamp_anomalies: list[dict[str, Any]] = []
        hosts_summary: dict[str, dict[str, Any]] = {}

        for hname, pairs in host_groups.items():
            h_reboots = 0
            h_missed = 0
            h_transitions = 0
            epochs: list[float] = []
            for idx_h, (row_h, run_h) in enumerate(pairs):
                ep = _iso_epoch(run_h["collected_at_utc"])
                if ep is None:
                    timestamp_anomalies.append({"hostname": hname, "case_id": run_h["case_id"], "reason": "unparseable_timestamp"})
                else:
                    if epochs and ep < epochs[-1]:
                        timestamp_anomalies.append({"hostname": hname, "case_id": run_h["case_id"], "reason": "non_monotonic_backdated_timestamp"})
                    epochs.append(ep)

                if idx_h == 0:
                    continue
                prev_row, prev_run = pairs[idx_h - 1]
                prev_snap = json.loads(prev_row["snapshot_json"])
                curr_snap = json.loads(row_h["snapshot_json"])
                delta = diff_snapshots(prev_snap, curr_snap)
                prev_keys = {(f["id"], f["target"]) for f in prev_run["findings"]}
                curr_keys = {(f["id"], f["target"]) for f in run_h["findings"]}
                new_f = [{"id": k[0], "target": k[1]} for k in sorted(curr_keys - prev_keys)]
                res_f = [{"id": k[0], "target": k[1]} for k in sorted(prev_keys - curr_keys)]

                prev_boot = prev_run["boot_id"]
                curr_boot = run_h["boot_id"]
                rebooted = bool(prev_boot and curr_boot and prev_boot != curr_boot)
                if rebooted:
                    reboots_detected += 1
                    h_reboots += 1

                ep_prev = _iso_epoch(prev_run["collected_at_utc"])
                ep_curr = _iso_epoch(run_h["collected_at_utc"])
                gap_s = int(ep_curr - ep_prev) if (ep_prev is not None and ep_curr is not None) else None
                missed = 0
                if gap_s is not None and expected_interval_seconds > 0 and gap_s > int(expected_interval_seconds * 1.5):
                    missed = max(1, round(gap_s / expected_interval_seconds) - 1)
                    missed_collections_total += missed
                    h_missed += missed

                susp_procs = [p for p in delta["process_changes"] if p.get("suspicious")]
                sm = delta["summary"]
                if new_f or sm["persistence_changes"] > 0 or sm["users_changes"] > 0 or sm["crossview_changes"] > 0 or susp_procs:
                    classification = "SUSPICIOUS_DRIFT"
                    rationale = (
                        "Escalated: detected new findings, persistence/service/user additions, cross-view discrepancy, "
                        "or suspicious (/tmp, deleted, stealth) executable change."
                    )
                elif any(sm.values()):
                    classification = "NORMAL_OPERATIONAL_DRIFT"
                    rationale = (
                        "Benign churn: standard process/ephemeral socket/metadata shifts without persistence hooks, "
                        "new privileged users, cross-view tampering, or untrusted binaries."
                    )
                else:
                    classification = "UNCHANGED"
                    rationale = "No host state differences observed across compared domains."

                h_transitions += 1
                transitions.append({
                    "hostname": hname,
                    "from_case": prev_run["case_id"],
                    "to_case": run_h["case_id"],
                    "risk_score_delta": run_h["overall_risk_score"] - prev_run["overall_risk_score"],
                    "reboot_detected": rebooted,
                    "gap_seconds": gap_s,
                    "missed_intervals": missed,
                    "classification": classification,
                    "triage_rationale": rationale,
                    "diff_summary": delta["summary"],
                    "diff_details": delta,
                    "new_findings": new_f,
                    "resolved_findings": res_f,
                })

            el_list = [p[1]["resources"]["elapsed_ms"] for p in pairs]
            rss_list = [p[1]["resources"]["rss_kb"] for p in pairs]
            bytes_list = [p[1]["resources"]["bundle_bytes"] for p in pairs]
            span_hours = round((epochs[-1] - epochs[0]) / 3600.0, 2) if len(epochs) >= 2 else 0.0
            h_failures = sum(1 for fl in failures if fl.get("hostname") == hname)
            hosts_summary[hname] = {
                "collections": len(pairs),
                "transitions": h_transitions,
                "first_collected_utc": pairs[0][1]["collected_at_utc"],
                "last_collected_utc": pairs[-1][1]["collected_at_utc"],
                "span_hours": span_hours,
                "reboots_detected": h_reboots,
                "missed_intervals": h_missed,
                "failures_count": h_failures,
                "avg_elapsed_ms": round(sum(el_list) / len(el_list), 1) if el_list else 0.0,
                "max_rss_kb": max(rss_list) if rss_list else 0,
                "avg_bundle_bytes": round(sum(bytes_list) / len(bytes_list), 1) if bytes_list else 0.0,
            }

        pre_existing_suspicious = False
        pre_existing_items: list[dict[str, Any]] = []
        if runs:
            high_r1 = [f for f in runs[0]["findings"] if f["severity"] in ("CRITICAL", "HIGH")]
            if runs[0]["overall_risk_score"] >= 65 or high_r1:
                pre_existing_suspicious = True
                pre_existing_items = high_r1

        return {
            "collections_count": len(runs),
            "distinct_hosts_count": len(hosts_summary),
            "reboots_detected": reboots_detected,
            "missed_collections_total": missed_collections_total,
            "failures_count": len(failures),
            "collection_failures": failures,
            "timestamp_integrity_check": {
                "all_monotonic_non_backdated": len(timestamp_anomalies) == 0,
                "anomalies": timestamp_anomalies,
            },
            "drift_methodology": {
                "UNCHANGED": "No host state differences across processes, sockets, persistence, users, packages, or stealth artifacts.",
                "NORMAL_OPERATIONAL_DRIFT": "Routine PID churn, ephemeral client sockets, or package/log shifts with zero persistence, user/UID, cross-view, or untrusted executable additions.",
                "SUSPICIOUS_DRIFT": "Triggered by new Sigma/YARA/chain findings, persistence/systemd/cron additions, user account changes, cross-view mismatches, or /tmp/deleted binaries.",
            },
            "hosts_summary": hosts_summary,
            "pre_existing_compromise_in_baseline": pre_existing_suspicious,
            "pre_existing_baseline_findings": pre_existing_items,
            "runs": runs,
            "transitions": transitions,
        }

    def close(self) -> None:
        self.conn.close()
