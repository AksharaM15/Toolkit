"""Unified CLI end-to-end integration test covering local collection -> verify -> triage -> exports."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CLI = [sys.executable, str(REPO_ROOT / "cli.py")]


class TestUnifiedCliEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        subprocess.run(
            ["make", "-C", str(REPO_ROOT / "collector-c"), "static"],
            check=True,
        )

    def test_doctor_profiles_and_version(self) -> None:
        v = subprocess.run([*CLI, "version"], capture_output=True, text=True, check=True)
        self.assertIn("toolkit", v.stdout)

        d = subprocess.run([*CLI, "doctor"], capture_output=True, text=True, check=True)
        info = json.loads(d.stdout)
        self.assertTrue(info["collector_c_static_exists"])
        self.assertGreaterEqual(info["sigma_rules_count"], 5)
        self.assertGreaterEqual(info["yara_rules_count"], 2)

        p = subprocess.run([*CLI, "profiles", "list"], capture_output=True, text=True, check=True)
        for name in ("quick", "standard", "full", "targeted"):
            self.assertIn(name, p.stdout)

    def test_full_local_collect_verify_triage_report_export_and_cert(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            case_dir = td / "case-ci-001"
            collect_cmd = [
                *CLI,
                "local",
                "collect",
                "--profile",
                "quick",
                "--case-id",
                "case-ci-001",
                "--examiner",
                "CI Examiner",
                "--authority",
                "IR-CI-01",
                "--tlp",
                "AMBER",
                "--output",
                str(case_dir),
                # CI temporary directories may share the root filesystem;
                # this test explicitly exercises local case generation.
                "--allow-same-dev",
            ]
            if os.geteuid() != 0:
                collect_cmd.append("--seccomp-only")

            subprocess.run(collect_cmd, check=True, capture_output=True, text=True)
            self.assertTrue((case_dir / "bundle.tar").is_file())
            self.assertTrue((case_dir / "manifest.json").is_file())
            self.assertTrue((case_dir / "manifest.sig").is_file())
            self.assertTrue((case_dir / "custody.jsonl").is_file())
            self.assertTrue((case_dir / "case.sqlite3").is_file())

            ver = subprocess.run(
                [*CLI, "evidence", "verify", str(case_dir), "--json"],
                capture_output=True,
                text=True,
                check=True,
            )
            ver_obj = json.loads(ver.stdout)
            self.assertTrue(ver_obj["tar_verification"]["signature_valid"])
            self.assertTrue(ver_obj["tar_verification"]["all_hashes_match"])
            self.assertTrue(ver_obj["custody_valid"])

            ver_human = subprocess.run(
                [*CLI, "verify", str(case_dir)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("[VERIFIED]", ver_human.stdout)

            tri = subprocess.run(
                [*CLI, "triage", str(case_dir)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("case-ci-001", tri.stdout)

            html_path = td / "report.html"
            subprocess.run(
                [
                    *CLI,
                    "report",
                    str(case_dir),
                    "--format",
                    "html",
                    "--redact-secrets",
                    "--output",
                    str(html_path),
                ],
                check=True,
            )
            html_body = html_path.read_text(encoding="utf-8")
            self.assertIn("default-src &#x27;none&#x27;", html_body.replace("'", "&#x27;"))

            for fmt in ("stix", "navigator", "plaso"):
                ex = subprocess.run(
                    [*CLI, "export", str(case_dir), "--format", fmt],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertTrue(ex.stdout.strip())

            cert = subprocess.run(
                [*CLI, "certificate", str(case_dir), "--template", "bsa-s63"],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("SECTION 63", cert.stdout)
            self.assertIn("case-ci-001", cert.stdout)

            diff_res = subprocess.run(
                [*CLI, "diff", str(case_dir), str(case_dir)],
                capture_output=True,
                text=True,
                check=True,
            )
            diff_obj = json.loads(diff_res.stdout)
            self.assertEqual(diff_obj["summary"]["persistence_changes"], 0)

            # Dynamic tamper-detection & reconstruction checks
            rec = subprocess.run(
                [*CLI, "reconstruct", str(case_dir), "--json"],
                capture_output=True,
                text=True,
                check=True,
            )
            rec_obj = json.loads(rec.stdout)
            self.assertIn("reconstructed_attack", rec_obj)
            self.assertIn("tamper_assessment", rec_obj)
            self.assertFalse(rec_obj["tamper_assessment"]["bundle_tamper_detected"])

            # Mutate manifest signature & confirm verify catches tampering (exit != 0)
            import shutil

            tampered_case = td / "case-tampered"
            shutil.copytree(case_dir, tampered_case)
            sig_bytes = bytearray((tampered_case / "manifest.sig").read_bytes())
            sig_bytes[0] ^= 0xFF
            (tampered_case / "manifest.sig").write_bytes(bytes(sig_bytes))
            tampered_ver = subprocess.run(
                [*CLI, "verify", str(tampered_case)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(tampered_ver.returncode, 0)
            self.assertIn("FAIL", tampered_ver.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
