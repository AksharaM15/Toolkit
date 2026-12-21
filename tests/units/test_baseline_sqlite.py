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
                    "host_info": {"hostname": "vm-01", "boot_id": "b1", "collected_at_utc": "2026-12-20T02:00:00Z"},
                    "ranked_findings": [
                        {"id": "M3-SIGMA-PERSIST-001", "severity": "HIGH", "display_path": "/etc/cron.d/preexisting"},
                        {"id": "CHAIN-PROC-SOCK-PERSIST", "severity": "CRITICAL", "display_path": "/tmp/agent"},
                    ],
                }
                snap3 = {
                    "persistence": snap2["persistence"],
                    "processes": snap2["processes"],
                    "sockets": [],
                }
                rep3 = {
                    "case_id": "run-3-contained",
                    "overall_verdict": "HIGH RISK",
                    "overall_risk_score": 90,
                    "host_info": {"hostname": "vm-01", "boot_id": "b1", "collected_at_utc": "2026-12-20T03:00:00Z"},
                    "ranked_findings": [{"id": "M3-SIGMA-PERSIST-001", "severity": "HIGH", "display_path": "/etc/cron.d/preexisting"}],
                }

                store.record_collection_snapshot("run-1-dirty-baseline", snap1, rep1)
                store.record_collection_snapshot("run-2-escalation", snap2, rep2)
                store.record_collection_snapshot("run-3-contained", snap3, rep3)

                trend = store.generate_baseline_trend_report("vm-01")
                self.assertEqual(trend["collections_count"], 3)
                self.assertTrue(trend["pre_existing_compromise_in_baseline"])
                self.assertEqual(trend["pre_existing_baseline_findings"][0]["id"], "M3-SIGMA-PERSIST-001")
                self.assertEqual(len(trend["transitions"]), 2)
                self.assertEqual(trend["transitions"][0]["risk_score_delta"], 8)
                self.assertEqual(trend["transitions"][0]["diff_summary"]["persistence_changes"], 1)
                self.assertEqual(trend["transitions"][1]["diff_summary"]["socket_changes"], 1)
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
