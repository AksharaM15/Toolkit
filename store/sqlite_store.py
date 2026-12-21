"""SQLite persistence layer for evidence bundles, artifacts, custody events, and findings."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any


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
                    snapshot_json TEXT NOT NULL,
                    findings_summary_json TEXT NOT NULL
                );
                """
            )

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
    ) -> int:
        """Record a normalized host collection run for longitudinal multi-collection trend comparison."""
        host = report.get("host_info") or {}
        ts = str(collected_at_utc or host.get("collected_at_utc") or "")
        if not ts:
            for item in report.get("timeline") or []:
                if item.get("timestamp_utc"):
                    ts = str(item["timestamp_utc"])
                    break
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
                    persistence_count, findings_count, snapshot_json, findings_summary_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    json.dumps(snapshot, sort_keys=True, ensure_ascii=False),
                    json.dumps(f_summary, sort_keys=True, ensure_ascii=False),
                ),
            )
            return int(cur.lastrowid or 0)

    def generate_baseline_trend_report(self, hostname: str | None = None) -> dict[str, Any]:
        """Compare sequential collections stored in SQLite, flagging pre-existing compromises."""
        from analysis.diff import diff_snapshots

        if hostname:
            cur = self.conn.execute(
                "SELECT * FROM baseline_collections WHERE hostname = ? ORDER BY id ASC",
                (hostname,),
            )
        else:
            cur = self.conn.execute("SELECT * FROM baseline_collections ORDER BY id ASC")
        rows = [dict(r) for r in cur.fetchall()]
        runs: list[dict[str, Any]] = []
        transitions: list[dict[str, Any]] = []

        for idx, row in enumerate(rows, start=1):
            f_list = json.loads(row["findings_summary_json"])
            runs.append({
                "run_index": idx,
                "collection_id": row["id"],
                "case_id": row["case_id"],
                "hostname": row["hostname"],
                "collected_at_utc": row["collected_at_utc"],
                "overall_verdict": row["overall_verdict"],
                "overall_risk_score": row["overall_risk_score"],
                "processes_count": row["processes_count"],
                "sockets_count": row["sockets_count"],
                "persistence_count": row["persistence_count"],
                "findings_count": row["findings_count"],
                "findings": f_list,
            })

        for i in range(1, len(rows)):
            prev_snap = json.loads(rows[i - 1]["snapshot_json"])
            curr_snap = json.loads(rows[i]["snapshot_json"])
            delta = diff_snapshots(prev_snap, curr_snap)
            prev_keys = {(f["id"], f["target"]) for f in runs[i - 1]["findings"]}
            curr_keys = {(f["id"], f["target"]) for f in runs[i]["findings"]}
            transitions.append({
                "from_case": runs[i - 1]["case_id"],
                "to_case": runs[i]["case_id"],
                "risk_score_delta": runs[i]["overall_risk_score"] - runs[i - 1]["overall_risk_score"],
                "diff_summary": delta["summary"],
                "diff_details": delta,
                "new_findings": [{"id": k[0], "target": k[1]} for k in sorted(curr_keys - prev_keys)],
                "resolved_findings": [{"id": k[0], "target": k[1]} for k in sorted(prev_keys - curr_keys)],
            })

        pre_existing_suspicious = False
        pre_existing_items: list[dict[str, Any]] = []
        if runs:
            high_r1 = [f for f in runs[0]["findings"] if f["severity"] in ("CRITICAL", "HIGH")]
            if runs[0]["overall_risk_score"] >= 65 or high_r1:
                pre_existing_suspicious = True
                pre_existing_items = high_r1

        return {
            "collections_count": len(runs),
            "pre_existing_compromise_in_baseline": pre_existing_suspicious,
            "pre_existing_baseline_findings": pre_existing_items,
            "runs": runs,
            "transitions": transitions,
        }

    def close(self) -> None:
        self.conn.close()
