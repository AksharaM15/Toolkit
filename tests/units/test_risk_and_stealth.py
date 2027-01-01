"""Tests for cross-domain attack chains, stealth detectors, allowlisting, and risk scoring."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

from analysis.risk_and_chains import (  # noqa: E402
    build_attack_chains,
    compute_risk_score,
    enrich_and_rank_report,
)
from analysis.correlate import correlate_findings  # noqa: E402
from analysis.diff import diff_snapshots  # noqa: E402
from collectors.stealth import collect_stealth_indicators  # noqa: E402
from exports.bsa_s63 import render_bsa_s63_html  # noqa: E402
from exports.navigator_export import build_navigator_layer  # noqa: E402
from reporting.report import render_html  # noqa: E402


class TestRiskChainsAndStealth(unittest.TestCase):
    def test_weak_log_signal_does_not_create_attack_chain_or_high_risk_score(self) -> None:
        extra = {
            "crossview": [],
            "log_items": [{"path": "/var/log/lastlog", "meta": {"zero_byte_anomaly": True}}],
            "stealth_items": [],
        }
        chains = build_attack_chains([], extra, [{"id": "M3-SIGMA-TIMESTOMP-001"}])
        self.assertEqual(chains, [])
        self.assertLessEqual(compute_risk_score("MEDIUM", "HIGH", "CONSISTENT"), 64)

    def test_normal_empty_session_log_and_sticky_temp_dirs_are_not_leads(self) -> None:
        leads = correlate_findings(logs_and_files_data={
            "logs": [{
                "kind": "lastlog",
                "path": "/var/log/lastlog",
                "meta": {"zero_byte_anomaly": True},
            }],
            "file_metadata_checks": [{
                "path": "/tmp",
                "mode": "0o1777",
                "anomalies": ["WORLD_WRITABLE"],
            }],
        })
        self.assertEqual(leads, [])

    def test_evasion_chain_requires_separate_evasion_and_implant_evidence(self) -> None:
        extra = {"crossview": [], "log_items": [], "stealth_items": []}
        preload_only = {"pid": 10, "flags": {"env_ld_preload": True}}
        history_evasive = {"pid": 10, "flags": {"env_hist_evasion": True}}
        implant = {"pid": 11, "flags": {"exe_deleted": True}}
        same_process = {"pid": 10, "flags": {"env_hist_evasion": True, "exe_deleted": True}}
        rwx_only = {"pid": 12, "flags": {"anon_rwx_count": 8}}
        self.assertEqual(build_attack_chains([preload_only], extra, []), [])
        self.assertEqual(build_attack_chains([rwx_only], extra, []), [])
        self.assertEqual(build_attack_chains([same_process], extra, []), [])
        self.assertEqual(build_attack_chains([preload_only, implant], extra, []), [])
        self.assertEqual(len(build_attack_chains([history_evasive, implant], extra, [])), 1)

    def test_stealth_collectors_detect_history_dns_webshell_and_docker(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "root").mkdir()
            (root / "etc").mkdir()
            (root / "var" / "www").mkdir(parents=True)

            # Truncated history + custom hosts override + unexpected nameserver + webshell
            (root / "root" / ".bash_history").write_bytes(b"")
            (root / "etc" / "hosts").write_text("198.51.100.44 updates.vendor.example\n", encoding="utf-8")
            (root / "etc" / "resolv.conf").write_text("nameserver 203.0.113.53\n", encoding="utf-8")
            (root / "var" / "www" / "shell.php").write_text("<?php eval($_POST['cmd']); ?>", encoding="utf-8")

            res = collect_stealth_indicators(root)
            cats = {i["category"] for i in res["items"]}
            self.assertIn("shell_history", cats)
            self.assertIn("dns_hijack", cats)
            self.assertIn("webshell", cats)

    def test_cross_domain_chains_and_allowlist_ranking(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            case_dir = Path(tmpdir)
            (case_dir / "volatile").mkdir()
            (case_dir / "crossview").mkdir()
            (case_dir / "persistence").mkdir()

            (case_dir / "volatile" / "sockets.jsonl").write_text(
                json.dumps({"local_addr": "10.0.0.5", "local_port": 4444, "remote_addr": "198.51.100.9", "remote_port": 9001}) + "\n",
                encoding="utf-8",
            )
            (case_dir / "crossview" / "checks.jsonl").write_text(
                json.dumps({"domain": "processes", "status": "OBSERVATION_TAMPERED", "view_a_name": "a", "view_b_name": "b", "view_a_count": 10, "view_b_count": 11}) + "\n",
                encoding="utf-8",
            )
            (case_dir / "persistence" / "persistence.json").write_text(
                json.dumps({
                    "items": [
                        {"path": "/etc/cron.d/evil", "kind": "cron_d", "suspicious": True, "content": "/tmp/beacon"},
                        {"path": "/root/.ssh/authorized_keys", "kind": "ssh_authorized_keys", "forced_command": True, "content": "command=/tmp/beacon"},
                        {"path": "/etc/sudoers.d/backdoor", "kind": "sudoers", "permissive_mode": True},
                    ]
                }),
                encoding="utf-8",
            )

            base_report = {
                "case_id": "chain-test",
                "source": "case",
                "artifact_count": 3,
                "integrity": {"manifest": {"valid": True, "signature": {"valid": True}}, "custody": {"valid": True}},
                "summary": {"sigma_detections": 1, "yara_detections": 0, "correlation_leads": 0, "timeline_entries": 0},
                "processes": [{
                    "pid": 999,
                    "ppid": 1,
                    "comm": "beacon",
                    "exe_path": "/tmp/beacon (deleted)",
                    "consistency": "CONSISTENT",
                    "flags": {"exe_deleted": True, "exe_memfd": False, "exec_from_tmp_or_shm": True, "anon_rwx_count": 1, "env_ld_preload": True, "env_hist_evasion": True},
                }],
                "findings": [
                    {"id": "M3-SIGMA-VOLATILE-001", "severity": "HIGH", "title": "Deleted exe", "evidence": {"pid": 999, "path": "/tmp/beacon (deleted)"}},
                    {"id": "NOISE-RULE", "severity": "LOW", "title": "Muted noise", "path": "/usr/local/bin/agent"},
                ],
                "timeline": [],
            }

            allow_file = case_dir / "allow.yaml"
            allow_file.write_text(json.dumps({"ignored_rule_ids": ["NOISE-RULE"]}), encoding="utf-8")

            enriched = enrich_and_rank_report(base_report, case_dir, allow_file)
            chain_ids = {c["id"] for c in enriched["attack_chains"]}
            self.assertIn("CHAIN-PROC-SOCK-PERSIST", chain_ids)
            self.assertIn("CHAIN-AUTH-PRIVESC", chain_ids)
            self.assertIn("CHAIN-EVASION-IMPLANT", chain_ids)
            self.assertEqual(enriched["muted_by_allowlist"], 1)
            self.assertGreaterEqual(enriched["overall_risk_score"], 90)
            self.assertEqual(enriched["overall_verdict"], "CRITICAL RISK")

            html_doc = render_html(enriched)
            self.assertIn("default-src 'none'", html_doc)
            self.assertIn("CHAIN-PROC-SOCK-PERSIST", html_doc)
            self.assertIn("Automatic Attack Reconstruction", html_doc)
            self.assertIn("MITRE ATT&amp;CK", html_doc)

            # Verify automatic reconstruction, MITRE matrix & dual tamper assessment
            recon = enriched["reconstructed_attack"]
            self.assertGreaterEqual(recon["stage_count"], 2)
            self.assertTrue(len(recon["causal_links"]) >= 1)
            mitre_ids = {m["technique_id"] for m in enriched["mitre_attack"]}
            self.assertTrue({"T1014", "T1053.003", "T1571", "T1620"} & mitre_ids)
            nav = build_navigator_layer(enriched)
            self.assertGreaterEqual(len(nav["techniques"]), 2)
            self.assertTrue(enriched["tamper_assessment"]["host_anti_forensics_detected"])

            cert_html = render_bsa_s63_html(enriched, manifest={"case_id": "chain-test", "bundle_id": "bnd_1"})
            self.assertIn("Section 63", cert_html)
            self.assertIn("default-src 'none'", cert_html)

    def test_historical_baseline_diff_detects_volatile_socket_crossview_and_stealth_drift(self) -> None:
        baseline = {
            "persistence": {"items": []},
            "packages": {"dpkg_packages": [{"package": "bash", "version": "5.2", "status": "install ok installed"}]},
            "logs_and_files": {"file_metadata_checks": []},
            "processes": [{"pid": 1, "comm": "systemd", "exe_path": "/sbin/init", "flags": {}}],
            "sockets": [{"protocol": "tcp", "local_addr": "127.0.0.1", "local_port": 22, "remote_addr": "0.0.0.0", "remote_port": 0, "state": "LISTEN"}],
            "crossview": [{"domain": "processes", "status": "CONSISTENT"}],
            "stealth": {"snapshots": [{"path": "/etc/hosts", "sha256": "aaa"}]},
        }
        current = {
            "persistence": {"items": [{"path": "/etc/cron.d/backdoor", "sha256": "bad"}]},
            "packages": {"dpkg_packages": [{"package": "bash", "version": "5.2", "status": "install ok installed"}]},
            "logs_and_files": {"file_metadata_checks": []},
            "processes": [
                {"pid": 1, "comm": "systemd", "exe_path": "/sbin/init", "flags": {}},
                {"pid": 444, "comm": "implant", "exe_path": "/tmp/implant (deleted)", "flags": {"exe_deleted": True}},
            ],
            "sockets": [
                {"protocol": "tcp", "local_addr": "127.0.0.1", "local_port": 22, "remote_addr": "0.0.0.0", "remote_port": 0, "state": "LISTEN"},
                {"protocol": "tcp", "local_addr": "10.0.0.5", "local_port": 55123, "remote_addr": "198.51.100.7", "remote_port": 4444, "state": "ESTABLISHED"},
            ],
            "crossview": [{"domain": "processes", "status": "OBSERVATION_TAMPERED"}],
            "stealth": {"snapshots": [{"path": "/etc/hosts", "sha256": "bbb"}]},
        }
        delta = diff_snapshots(baseline, current)
        self.assertEqual(delta["summary"]["persistence_changes"], 1)
        self.assertEqual(delta["summary"]["process_changes"], 1)
        self.assertEqual(delta["summary"]["socket_changes"], 1)
        self.assertEqual(delta["summary"]["crossview_changes"], 1)
        self.assertEqual(delta["summary"]["stealth_changes"], 1)
        self.assertTrue(delta["process_changes"][0]["suspicious"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
