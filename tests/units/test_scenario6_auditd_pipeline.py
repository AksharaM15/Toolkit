"""Regression tests for genuine auditd ingestion, reconstruction and timestamp provenance."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from analysis.derive import derive_host_records  # noqa: E402
from analysis.risk_and_chains import enrich_and_rank_report  # noqa: E402
from analysis.timeline import build_timeline  # noqa: E402
from collectors.logs_and_files import parse_auditd_lines  # noqa: E402
from detection.replay import replay_case  # noqa: E402


AUDIT_RAW = (
    'type=SYSCALL msg=audit(1765884605.123456:55): arch=c000003e syscall=2 success=yes '
    'exit=3 uid=1000 auid=1000 pid=321 ppid=300 comm="touch" exe="/usr/bin/touch" key="scenario6_file_test"\n'
    'type=CWD msg=audit(1765884605.123456:55): cwd="/home/test"\n'
    'type=PATH msg=audit(1765884605.123456:55): item=0 name="/home/test/watched.txt" '
    'inode=12345 dev=08:01 mode=0100644 ouid=1000 ogid=1000 nametype=NORMAL\n'
)


class Scenario6AuditdPipelineTests(unittest.TestCase):
    def test_parser_retains_microseconds_and_syscall_path_fields(self) -> None:
        events = parse_auditd_lines(AUDIT_RAW)
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event["timestamp_utc"], "2025-12-16T11:30:05.123456Z")
        self.assertEqual(event["timestamp_raw"], "1765884605.123456")
        self.assertEqual(event["audit_serial"], 55)
        self.assertEqual(event["record_types"], ["SYSCALL", "CWD", "PATH"])
        self.assertEqual(event["syscall"], "2")
        self.assertEqual(event["success"], "yes")
        self.assertEqual(event["file_path"], "/home/test/watched.txt")
        self.assertEqual(event["audit_key"], "scenario6_file_test")

    def test_derive_merges_audit_events_into_existing_live_logs_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            artifacts = Path(tmp)
            raw_path = artifacts / "host/var/log/audit/audit.log"
            raw_path.parent.mkdir(parents=True)
            raw_path.write_text(AUDIT_RAW, encoding="utf-8")

            # This pre-existing JSON represents output from --include-host-collectors.
            logs_path = artifacts / "logs/logs_and_files.json"
            logs_path.parent.mkdir(parents=True)
            existing = {
                "collector": "logs_and_files",
                "collected_at_utc": "2025-12-16T11:31:00Z",
                "logs": [{"kind": "auth_log", "path": "/var/log/auth.log", "sha256": "kept"}],
                "file_metadata_checks": [{"path": "/etc/passwd", "status": "OK"}],
                "summary": {"log_entries": 1},
            }
            logs_path.write_text(json.dumps(existing), encoding="utf-8")

            derive_host_records(artifacts, 1765884660.0)
            merged = json.loads(logs_path.read_text(encoding="utf-8"))

            self.assertEqual(merged["logs"], existing["logs"])
            self.assertEqual(merged["file_metadata_checks"], existing["file_metadata_checks"])
            self.assertEqual(merged["collected_at_utc"], existing["collected_at_utc"])
            self.assertEqual(len(merged["audit_events"]), 1)
            self.assertEqual(merged["audit_events"][0]["file_path"], "/home/test/watched.txt")
            self.assertEqual(merged["audit_collection"]["status"], "CAPTURED_WITH_EVENTS")
            self.assertEqual(merged["audit_collection"]["event_count"], 1)
            source = merged["audit_collection"]["source_files"][0]
            self.assertEqual(source["path"], "host/var/log/audit/audit.log")
            self.assertEqual(source["sha256"], hashlib.sha256(AUDIT_RAW.encode()).hexdigest())
            self.assertEqual(merged["summary"]["audit_events"], 1)

            # Exercise the full derived-artifact -> replay -> timeline -> reconstruction path.
            replayed = replay_case(artifacts)
            audit_rows = [row for row in replayed["timeline"] if row.get("source") == "auditd"]
            self.assertEqual(len(audit_rows), 1)
            enriched = enrich_and_rank_report(replayed, artifacts)
            audit_activity = enriched["reconstructed_attack"]["auditd_activity"]
            self.assertEqual(audit_activity["event_count"], 1)
            self.assertEqual(audit_activity["observations"][0]["file_path"], "/home/test/watched.txt")

    def test_replay_timeline_and_reconstruction_include_non_suspicious_audit_observation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case_dir = Path(tmp)
            logs_dir = case_dir / "logs"
            logs_dir.mkdir()
            event = parse_auditd_lines(AUDIT_RAW)[0]
            event["source_artifact"] = "host/var/log/audit/audit.log"
            logs_payload = {
                "collected_at_utc": "2025-12-16T11:31:00Z",
                "logs": [],
                "file_metadata_checks": [],
                "audit_events": [event],
            }
            (logs_dir / "logs_and_files.json").write_text(json.dumps(logs_payload), encoding="utf-8")

            raw_report = replay_case(case_dir)
            audit_rows = [row for row in raw_report["timeline"] if row.get("source") == "auditd"]
            self.assertEqual(len(audit_rows), 1)
            self.assertEqual(audit_rows[0]["timestamp_utc"], "2025-12-16T11:30:05.123456Z")
            self.assertEqual(audit_rows[0]["file_path"], "/home/test/watched.txt")
            self.assertEqual(audit_rows[0]["audit_serial"], 55)

            enriched = enrich_and_rank_report(raw_report, case_dir)
            activity = enriched["reconstructed_attack"]["auditd_activity"]
            self.assertEqual(activity["event_count"], 1)
            self.assertEqual(activity["suspicious_indicator_count"], 0)
            self.assertEqual(activity["unclassified_observation_count"], 1)
            self.assertEqual(activity["observations"][0]["classification"], "OBSERVED_UNCLASSIFIED")
            # Ordinary watched-file activity remains visible but is not promoted to an attack stage.
            self.assertEqual(enriched["reconstructed_attack"]["stage_count"], 0)

    def test_missing_raw_audit_log_is_reported_without_erasing_existing_events(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            artifacts = Path(tmp)
            (artifacts / "host").mkdir()
            existing_event = {"timestamp_utc": "2025-12-16T11:30:05Z", "audit_serial": 7}
            logs_path = artifacts / "logs/logs_and_files.json"
            logs_path.parent.mkdir(parents=True)
            logs_path.write_text(json.dumps({"audit_events": [existing_event], "logs": []}), encoding="utf-8")

            derive_host_records(artifacts, 1765884660.0)
            merged = json.loads(logs_path.read_text(encoding="utf-8"))
            self.assertEqual(merged["audit_events"], [existing_event])
            self.assertEqual(merged["audit_collection"]["status"], "NOT_PRESENT_IN_RAW_HOST_SNAPSHOT")
            self.assertEqual(merged["summary"]["audit_events"], 1)

    def test_timeline_preserves_journald_microseconds(self) -> None:
        timeline = build_timeline(
            host_info={"collected_at_utc": "2025-12-16T11:31:00Z"},
            journal_events=[{"__REALTIME_TIMESTAMP": "1765884605123456", "MESSAGE": "test"}],
        )
        row = next(item for item in timeline if item["source"] == "journald")
        self.assertEqual(row["timestamp_utc"], "2025-12-16T11:30:05.123456Z")


if __name__ == "__main__":
    unittest.main(verbosity=2)
