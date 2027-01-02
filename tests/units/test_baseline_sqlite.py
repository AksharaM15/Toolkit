"""Tests for longitudinal 3-collection SQLite baselining, trends, and dirty initial baselines."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from store.sqlite_store import EvidenceStore  # noqa: E402


class TestLongitudinalBaselineStore(unittest.TestCase):
    def test_three_collections_trend_and_dirty_initial_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "baseline.sqlite3"
            store = EvidenceStore(db_path)
            try:
                snap1 = {
                    "persistence": {"items": [{"path": "/etc/cron.d/preexisting", "sha256": "aaa"}]},
                    "processes": [{"pid": 1, "comm": "systemd", "exe_path": "/sbin/init", "flags": {}}],
                    "sockets": [],
                }
                rep1 = {
                    "case_id": "run-1-dirty-baseline",
                    "overall_verdict": "HIGH RISK",
                    "overall_risk_score": 90,
                    "host_info": {"hostname": "vm-01", "boot_id": "b1", "collected_at_utc": "2026-12-20T01:00:00Z"},
                    "ranked_findings": [{"id": "M3-SIGMA-PERSIST-001", "severity": "HIGH", "display_path": "/etc/cron.d/preexisting"}],
                }
                snap2 = {
                    "persistence": {"items": [
                        {"path": "/etc/cron.d/preexisting", "sha256": "aaa"},
                        {"path": "/etc/systemd/system/evil.service", "sha256": "bbb"},
                    ]},
                    "users": [
                        {"username": "root", "uid": "0", "shell": "/bin/bash"},
                        {"username": "backdoor0", "uid": "0", "shell": "/bin/sh"},
                    ],
                    "processes": [
                        {"pid": 1, "comm": "systemd", "exe_path": "/sbin/init", "flags": {}},
                        {"pid": 222, "comm": "agent", "exe_path": "/tmp/agent", "flags": {"exec_from_tmp_or_shm": True}},
                    ],
                    "sockets": [{"protocol": "tcp", "local_addr": "10.0.0.5", "local_port": 4444, "remote_addr": "198.51.100.1", "remote_port": 9001, "state": "ESTABLISHED"}],
                }
                rep2 = {
                    "case_id": "run-2-escalation",
                    "overall_verdict": "CRITICAL RISK",
                    "overall_risk_score": 98,
                    "host_info": {"hostname": "vm-01", "boot_id": "b1", "collected_at_utc": "2026-12-20T04:00:00Z"},
                    "ranked_findings": [
                        {"id": "M3-SIGMA-PERSIST-001", "severity": "HIGH", "display_path": "/etc/cron.d/preexisting"},
                        {"id": "CHAIN-PROC-SOCK-PERSIST", "severity": "CRITICAL", "display_path": "/tmp/agent"},
                    ],
                }
                snap3 = {
                    "persistence": snap2["persistence"],
                    "users": snap2["users"],
                    "processes": snap2["processes"],
                    "sockets": [],
                }
                rep3 = {
                    "case_id": "run-3-contained",
                    "overall_verdict": "HIGH RISK",
                    "overall_risk_score": 90,
                    "host_info": {"hostname": "vm-01", "boot_id": "b2-reboot", "collected_at_utc": "2026-12-20T05:00:00Z"},
                    "ranked_findings": [{"id": "M3-SIGMA-PERSIST-001", "severity": "HIGH", "display_path": "/etc/cron.d/preexisting"}],
                }

                store.record_collection_snapshot("run-1-dirty-baseline", snap1, rep1, elapsed_ms=180, rss_kb=12000, bundle_bytes=50000)
                store.record_collection_snapshot("run-2-escalation", snap2, rep2, elapsed_ms=220, rss_kb=14000, bundle_bytes=65000)
                store.record_collection_snapshot("run-3-contained", snap3, rep3, elapsed_ms=190, rss_kb=13000, bundle_bytes=62000)

                trend = store.generate_baseline_trend_report("vm-01")
                self.assertEqual(trend["collections_count"], 3)
                self.assertTrue(trend["pre_existing_compromise_in_baseline"])
                self.assertEqual(trend["reboots_detected"], 1)
                self.assertGreaterEqual(trend["missed_collections_total"], 1)
                self.assertEqual(trend["pre_existing_baseline_findings"][0]["id"], "M3-SIGMA-PERSIST-001")
                self.assertEqual(len(trend["transitions"]), 2)
                self.assertEqual(trend["transitions"][0]["risk_score_delta"], 8)
                self.assertEqual(trend["transitions"][0]["classification"], "SUSPICIOUS_DRIFT")
                self.assertEqual(trend["transitions"][0]["diff_summary"]["services_changes"], 1)
                self.assertEqual(trend["transitions"][0]["diff_summary"]["users_changes"], 2)
                self.assertTrue(trend["transitions"][1]["reboot_detected"])
                self.assertEqual(trend["transitions"][1]["classification"], "NORMAL_OPERATIONAL_DRIFT")

                # Multi-host grouping & failure logging test
                snap_other = {"persistence": {"items": []}, "processes": [{"pid": 1, "comm": "init", "flags": {}}], "sockets": []}
                rep_other = {
                    "case_id": "host2-run1",
                    "overall_verdict": "CLEAN / LOW RISK",
                    "overall_risk_score": 0,
                    "host_info": {"hostname": "vm-02", "boot_id": "b-vm2", "collected_at_utc": "2026-12-20T02:00:00Z"},
                    "ranked_findings": [],
                }
                store.record_collection_snapshot("host2-run1", snap_other, rep_other, elapsed_ms=100, rss_kb=8000, bundle_bytes=12000)
                store.record_collection_failure("host2-run-fail", "vm-02", 3, "permission denied on audit.log")

                all_trend = store.generate_baseline_trend_report()
                self.assertEqual(all_trend["distinct_hosts_count"], 2)
                self.assertEqual(len(all_trend["transitions"]), 2)  # vm-02 has 1 run, not diffed against vm-01
                self.assertEqual(all_trend["failures_count"], 1)
                self.assertTrue(all_trend["timestamp_integrity_check"]["all_monotonic_non_backdated"])
                self.assertEqual(all_trend["hosts_summary"]["vm-02"]["failures_count"], 1)
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
