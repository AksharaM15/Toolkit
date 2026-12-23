"""Unit tests for raw journald ingestion, timestamp provenance, and missing-event gap analysis."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from analysis.reconstruct import reconstruct_attack
from analysis.timeline import analyze_timeline_gaps, build_timeline, parse_journald_export
from collectors.logs_and_files import parse_auditd_lines
from detection.replay import replay_case


class TimelineJournaldGapTests(unittest.TestCase):
    def test_parse_journald_export_and_provenance(self) -> None:
        raw_lines = [
            json.dumps({
                "__REALTIME_TIMESTAMP": "1765884600000000",
                "__SEQNUM": "10",
                "__SEQNUM_ID": "stream-a",
                "_BOOT_ID": "boot-1",
                "SYSLOG_IDENTIFIER": "sshd",
                "_COMM": "sshd",
                "_PID": "101",
                "MESSAGE": "Accepted publickey for root from 203.0.113.10 port 51234 ssh2",
            }),
            "not-json-line",
            json.dumps({
                "__REALTIME_TIMESTAMP": "1765886400000000",  # +1800s later
                "__SEQNUM": "15",  # 4 records missing (11,12,13,14)
                "__SEQNUM_ID": "stream-a",
                "_BOOT_ID": "boot-1",
                "SYSLOG_IDENTIFIER": "sudo",
                "_COMM": "sudo",
                "_PID": "102",
                "MESSAGE": "root : TTY=pts/0 ; COMMAND=/bin/sh",
            }),
        ]
        events = parse_journald_export("\n".join(raw_lines))
        self.assertEqual(len(events), 2)

        timeline = build_timeline(
            host_info={"collected_at_utc": "2026-12-16T12:00:00Z", "boot_time_unix": 1765880000, "clk_tck": 100},
            logs_and_files_data={
                "collected_at_utc": "2026-12-16T12:00:00Z",
                "logs": [],
                "file_metadata_checks": [
                    {
                        "path": "/tmp/.hidden_payload",
                        "status": "OK",
                        "mtime_utc": "2026-12-16T10:00:00Z",
                        "ctime_utc": "2026-12-16T11:30:00Z",
                        "anomalies": ["MTIME_OLDER_THAN_CTIME"],
                    },
                    {
                        "path": "/tmp/future_file",
                        "status": "OK",
                        "mtime_utc": "2026-12-17T00:00:00Z",
                        "anomalies": [],
                    },
                ],
            },
            journal_events=events,
        )

        j_rows = [r for r in timeline if r["source"] == "journald"]
        self.assertEqual(len(j_rows), 2)
        for row in j_rows:
            self.assertEqual(row["timestamp_provenance"], "journald_realtime_us")
            self.assertEqual(row["collected_at_utc"], "2026-12-16T12:00:00Z")

        gaps = analyze_timeline_gaps(timeline, min_quiet_gap_seconds=900)
        gap_types = {g["gap_type"] for g in gaps}
        self.assertIn("JOURNAL_SEQUENCE_GAP", gap_types)
        self.assertIn("QUIET_LOG_GAP", gap_types)
        self.assertIn("TIMESTAMP_PROVENANCE_ANOMALY", gap_types)
        self.assertIn("FUTURE_EVENT_TIMESTAMP", gap_types)

        seq_gap = next(g for g in gaps if g["gap_type"] == "JOURNAL_SEQUENCE_GAP")
        self.assertEqual(seq_gap["missing_events_count"], 4)

    def test_replay_auto_loads_journald_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case_dir = Path(tmp)
            (case_dir / "host_info.json").write_text(
                json.dumps({"collected_at_utc": "2026-12-16T12:00:00Z"}),
                encoding="utf-8",
            )
            (case_dir / "journal_export.jsonl").write_text(
                "\n".join([
                    json.dumps({
                        "__REALTIME_TIMESTAMP": "1765884600000000",
                        "__SEQNUM": "1",
                        "__SEQNUM_ID": "s1",
                        "SYSLOG_IDENTIFIER": "sshd",
                        "MESSAGE": "Accepted password for admin",
                    }),
                    json.dumps({
                        "__REALTIME_TIMESTAMP": "1765884660000000",
                        "__SEQNUM": "5",
                        "__SEQNUM_ID": "s1",
                        "SYSLOG_IDENTIFIER": "sshd",
                        "MESSAGE": "Session opened",
                    }),
                ]) + "\n",
                encoding="utf-8",
            )
            report = replay_case(case_dir)
            self.assertGreaterEqual(report["summary"]["timeline_gaps"], 1)
            self.assertEqual(report["timeline_gaps"][0]["gap_type"], "JOURNAL_SEQUENCE_GAP")
            self.assertEqual(report["timeline_gaps"][0]["missing_events_count"], 3)

    def test_auditd_log_parsing_and_timeline_provenance(self) -> None:
        raw_audit = (
            'type=SYSCALL msg=audit(1765884605.123:55): arch=c000003e syscall=59 success=yes exit=0 uid=0 comm="sh" exe="/usr/bin/sh" key="recon"\n'
            'type=EXECVE msg=audit(1765884605.123:55): argc=3 a0="sh" a1="-c" a2=2F746D702F2E63616368655F757064\n'
        )
        events = parse_auditd_lines(raw_audit)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event_type"], "EXECVE")
        self.assertEqual(events[0]["audit_key"], "recon")
        self.assertEqual(events[0]["cmdline"], "sh -c /tmp/.cache_upd")

        tl = build_timeline(logs_and_files_data={"collected_at_utc": "2026-12-16T12:00:00Z", "logs": [], "file_metadata_checks": [], "audit_events": events})
        a_rows = [r for r in tl if r["source"] == "auditd"]
        self.assertEqual(len(a_rows), 1)
        self.assertEqual(a_rows[0]["timestamp_provenance"], "auditd_msg_epoch")
        self.assertIn("/tmp/.cache_upd", a_rows[0]["summary"])

        recon = reconstruct_attack(
            processes=[],
            extra={"audit_events": events},
            ranked_findings=[],
            timeline=tl,
        )
        self.assertEqual(recon["stage_count"], 1)
        self.assertEqual(recon["stages"][0]["tactic"], "Execution")
        self.assertTrue(any(l["relation"] == "audited_execution" for l in recon["causal_links"]))


if __name__ == "__main__":
    unittest.main()
