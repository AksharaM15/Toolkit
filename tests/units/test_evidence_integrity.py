"""Unit tests for custody chain integrity, SSH target validation, and collector checks."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from collectors.logs_and_files import collect_logs_and_files
from collectors.packages import collect_packages
from collectors.persistence import collect_persistence
from cli import _verification_state
from evidence.custody import (
    append_custody_event_jsonl,
    sign_custody_jsonl,
    verify_custody_chain_jsonl,
)
from evidence.signing import generate_ed25519_keypair
from evidence.manifest import canonicalize_manifest_bytes, jcs
from transport.ssh_stream import (
    build_remote_collector_command,
    parse_ssh_target,
    validate_host,
)


class TestEvidenceIntegrity(unittest.TestCase):
    def test_jcs_dependency_uses_rfc8785_number_formatting(self) -> None:
        if jcs is None:
            self.skipTest("jcs dependency is installed by the supported project installer")
        self.assertEqual(canonicalize_manifest_bytes({"n": 1e-6}), b'{"n":0.000001}')

    def test_verification_requires_every_integrity_layer(self) -> None:
        self.assertEqual(_verification_state(True, True, True), "VERIFIED")
        self.assertEqual(_verification_state(True, None, True), "INCOMPLETE")
        self.assertEqual(_verification_state(True, True, None), "INCOMPLETE")
        self.assertEqual(_verification_state(True, False, True), "FAILED")
        self.assertEqual(_verification_state(False, None, None), "FAILED")

    def test_generated_private_key_is_owner_only_even_with_permissive_umask(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            priv = Path(tmpdir) / "keys" / "private.pem"
            pub = Path(tmpdir) / "keys" / "public.pem"
            previous_umask = os.umask(0o022)
            try:
                generate_ed25519_keypair(priv, pub)
            finally:
                os.umask(previous_umask)

            self.assertEqual(stat.S_IMODE(priv.stat().st_mode), 0o600)

    def test_custody_chain_valid_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            custody_file = Path(tmpdir) / "custody.jsonl"

            e1 = append_custody_event_jsonl(
                custody_file,
                actor="ssh_stream",
                event="TRANSPORT_STARTED",
                target_host="target-01",
                details={"max_bytes": 1024},
            )
            e2 = append_custody_event_jsonl(
                custody_file,
                actor="ssh_stream",
                event="TRANSPORT_COMPLETED",
                target_host="target-01",
                details={"bytes_written": 512},
            )

            self.assertEqual(e1["seq"], 1)
            self.assertEqual(e1["prev_event_hash"], "GENESIS")
            self.assertEqual(e2["seq"], 2)
            self.assertEqual(e2["prev_event_hash"], e1["event_hash"])

            valid, errors = verify_custody_chain_jsonl(custody_file)
            self.assertTrue(valid, f"Expected valid chain, got errors: {errors}")
            self.assertEqual(errors, [])

            # Tamper with line 1 payload without recomputing event_hash
            lines = custody_file.read_text(encoding="utf-8").splitlines()
            tampered_first = json.loads(lines[0])
            tampered_first["details"]["max_bytes"] = 999999
            lines[0] = json.dumps(tampered_first, separators=(",", ":"))
            custody_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

            valid_after_tamper, tamper_errors = verify_custody_chain_jsonl(custody_file)
            self.assertFalse(valid_after_tamper)
            self.assertTrue(len(tamper_errors) >= 1)

    def test_custody_tamper_cases_including_tail_deletion_multi_delete_and_partial_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            priv = td / "priv.pem"
            pub = td / "pub.pem"
            generate_ed25519_keypair(priv, pub)

            custody = td / "custody.jsonl"
            for idx in range(4):
                append_custody_event_jsonl(
                    custody,
                    actor="toolkit",
                    event=f"STEP_{idx + 1}",
                    target_host="host-a",
                    details={"step": idx + 1},
                )
            sig = td / "custody.sig"
            sign_custody_jsonl(custody, priv, sig)

            orig_lines = custody.read_text(encoding="utf-8").splitlines()
            ok, errs = verify_custody_chain_jsonl(custody, sig_path=sig, pub_key_path=pub)
            self.assertTrue(ok, errs)

            # 1. Delete ONLY the final record: unanchored hash chain cannot tell, signed tail anchor catches it
            custody.write_text("\n".join(orig_lines[:-1]) + "\n", encoding="utf-8")
            unanchored_ok, _ = verify_custody_chain_jsonl(custody)
            self.assertTrue(unanchored_ok)
            anchored_ok, anchored_errs = verify_custody_chain_jsonl(custody, sig_path=sig, pub_key_path=pub)
            self.assertFalse(anchored_ok)
            self.assertTrue(any("custody.sig mismatch" in e for e in anchored_errs))

            # 2. Delete multiple middle records -> seq + prev_event_hash + sig all fail
            custody.write_text("\n".join([orig_lines[0], orig_lines[3]]) + "\n", encoding="utf-8")
            multi_ok, multi_errs = verify_custody_chain_jsonl(custody, sig_path=sig, pub_key_path=pub)
            self.assertFalse(multi_ok)
            self.assertTrue(len(multi_errs) >= 2)

            # 3. Partial log truncation (cut last line mid-JSON)
            raw_text = "\n".join(orig_lines) + "\n"
            custody.write_text(raw_text[:-18], encoding="utf-8")
            trunc_ok, trunc_errs = verify_custody_chain_jsonl(custody, sig_path=sig, pub_key_path=pub)
            self.assertFalse(trunc_ok)
            self.assertTrue(any("invalid JSON" in e or "custody.sig mismatch" in e for e in trunc_errs))

            # 4. Modify existing record in place
            mod_lines = list(orig_lines)
            obj = json.loads(mod_lines[1])
            obj["details"]["step"] = 999
            mod_lines[1] = json.dumps(obj, separators=(",", ":"))
            custody.write_text("\n".join(mod_lines) + "\n", encoding="utf-8")
            mod_ok, mod_errs = verify_custody_chain_jsonl(custody, sig_path=sig, pub_key_path=pub)
            self.assertFalse(mod_ok)
            self.assertTrue(any("event_hash mismatch" in e for e in mod_errs))

    def test_ssh_target_validation(self) -> None:
        self.assertEqual(parse_ssh_target("forensic@192.168.1.50"), "forensic@192.168.1.50")
        self.assertEqual(validate_host("node-01.example.internal"), "node-01.example.internal")

        for bad_host in ["", "-oProxyCommand=id", "host;rm -rf /", "bad host"]:
            with self.assertRaises(ValueError):
                validate_host(bad_host)

        for bad_target in ["@host", "-user@host", "user@-host"]:
            with self.assertRaises(ValueError):
                parse_ssh_target(bad_target)

    def test_remote_command_quotes_values_and_rejects_shell_syntax_in_binary(self) -> None:
        import shlex

        injected = "$(touch /tmp/should-not-run); `id`"
        command = build_remote_collector_command(
            "toolkit-collect-static", "quick", "case-1", injected, "IR-1", "AMBER"
        )
        argv = shlex.split(command)
        self.assertEqual(argv[0], "toolkit-collect-static")
        self.assertEqual(argv[argv.index("--examiner") + 1], injected)
        with self.assertRaises(ValueError):
            build_remote_collector_command("toolkit;id", "quick", "case-1", "x", "y", "AMBER")

    def test_collectors_schema_and_symlink_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "etc/cron.d").mkdir(parents=True, exist_ok=True)
            (root / "var/log").mkdir(parents=True, exist_ok=True)
            (root / "var/lib/dpkg/info").mkdir(parents=True, exist_ok=True)

            cron_job = root / "etc/cron.d/check_job"
            cron_job.write_text("*/5 * * * * root echo ok\n", encoding="utf-8")

            # Create a symlink inside a watched persistence path to verify it is not followed
            outside_secret = Path(tmpdir) / "outside_secret.txt"
            outside_secret.write_text("do-not-read-via-symlink", encoding="utf-8")
            symlink_job = root / "etc/cron.d/link_job"
            os.symlink(outside_secret, symlink_job)

            # Create a zero-byte auth.log to flag ZERO_BYTE_LOG
            (root / "var/log/auth.log").write_bytes(b"")
            (root / "var/log/lastlog").write_bytes(b"")
            for rel in ("tmp", "var/tmp", "dev/shm"):
                directory = root / rel
                directory.mkdir(parents=True, exist_ok=True)
                directory.chmod(0o1777)
            public_dir = root / "public"
            public_dir.mkdir()
            public_dir.chmod(0o777)

            # Create minimal dpkg status file
            (root / "var/lib/dpkg/status").write_text(
                "Package: bash\nStatus: install ok installed\nVersion: 5.2\nArchitecture: amd64\n\n",
                encoding="utf-8",
            )

            pers = collect_persistence(root)
            self.assertEqual(pers["schema_version"], "1.0.0")
            self.assertIn("persistence/cron_all.jsonl", pers["outputs"])

            symlink_records = [r for r in pers["items"] if r["path"] == str(symlink_job)]
            self.assertEqual(len(symlink_records), 1)
            self.assertEqual(symlink_records[0]["status"], "SYMLINK_SKIPPED")
            self.assertFalse(stat.S_ISREG(os.lstat(symlink_job).st_mode))

            logs = collect_logs_and_files(root, extra_watch_paths=[public_dir])
            self.assertEqual(logs["schema_version"], "1.0.0")
            self.assertEqual(logs["summary"]["zero_byte_logs"], 1)
            lastlog = next(item for item in logs["logs"] if item["kind"] == "lastlog")
            self.assertFalse(lastlog["meta"]["zero_byte_anomaly"])
            self.assertTrue(lastlog["meta"]["empty_may_be_expected"])
            for check in logs["file_metadata_checks"]:
                if check["path"] in {str(root / "tmp"), str(root / "var/tmp"), str(root / "dev/shm")}:
                    self.assertNotIn("WORLD_WRITABLE", check["anomalies"])
            public_check = next(check for check in logs["file_metadata_checks"] if check["path"] == str(public_dir))
            self.assertIn("WORLD_WRITABLE", public_check["anomalies"])

            pkgs = collect_packages(root, verify_dpkg_hashes=False)
            self.assertEqual(pkgs["schema_version"], "1.0.0")
            self.assertEqual(pkgs["summary"]["dpkg_packages_parsed"], 1)


if __name__ == "__main__":
    unittest.main()
