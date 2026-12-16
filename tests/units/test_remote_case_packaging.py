"""Offline tests for building a complete signed case from a remote stream."""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import stat
import sys
import tarfile
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import cli  # noqa: E402
from evidence.custody import verify_custody_chain_jsonl  # noqa: E402
from evidence.signing import verify_tar_against_manifest  # noqa: E402


class TestRemoteCasePackaging(unittest.TestCase):
    def test_remote_tar_becomes_complete_signed_case(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            raw_tar = root / "remote.tar"
            host_info = {
                "schema_version": "1.0.0",
                "hostname": "target-host",
                "boot_id": "boot-12345678",
                "kernel_release": "test-kernel",
                "arch": "x86_64",
                "collected_at_utc": "2026-01-01T00:00:00Z",
                "proc_hidepid": "0",
                "kernel_tainted": 0,
                "sandbox_capabilities": {
                    "no_new_privs": True,
                    "seccomp_enforced": True,
                    "landlock_enforced": True,
                    "landlock_abi": 3,
                },
                "memory_imaging_performed": False,
            }
            with tarfile.open(raw_tar, "w") as tf:
                for name, content in (
                    ("volatile/host_info.json", json.dumps(host_info).encode()),
                    ("volatile/processes.jsonl", b""),
                    ("volatile/sockets.jsonl", b""),
                    ("crossview/checks.jsonl", b""),
                    ("ledger/impact_ledger.jsonl", b""),
                ):
                    member = tarfile.TarInfo(name)
                    member.size = len(content)
                    tf.addfile(member, io.BytesIO(content))

            case_dir = root / "remote-case"
            args = Namespace(
                profile="quick",
                output=str(case_dir),
                target="analyst@target-host",
                case_id="remote-001",
                examiner="A $(touch /tmp/nope); `id`",
                authority="IR-remote",
                tlp="AMBER",
                remote_bin="toolkit-collect-static",
                known_hosts=None,
                identity=None,
            )
            captured: dict[str, str] = {}

            def fake_stream(**kwargs: object) -> int:
                captured["command"] = str(kwargs["remote_command"])
                shutil.copyfile(raw_tar, Path(str(kwargs["output_tar_path"])))
                return raw_tar.stat().st_size

            stdout = io.StringIO()
            with patch("cli.stream_remote_collector", side_effect=fake_stream):
                with contextlib.redirect_stdout(stdout):
                    self.assertEqual(cli._cmd_remote_collect(args), 0)

            self.assertTrue((case_dir / "bundle.tar").is_file())
            self.assertTrue((case_dir / "manifest.json").is_file())
            self.assertTrue((case_dir / "manifest.sig").is_file())
            self.assertTrue((case_dir / "custody.jsonl").is_file())
            self.assertEqual(stat.S_IMODE(case_dir.stat().st_mode), 0o700)
            self.assertIn("--max-bytes", captured["command"])
            self.assertIn("'A $(touch /tmp/nope); `id`'", captured["command"])

            manifest = json.loads((case_dir / "manifest.json").read_text())
            signed = verify_tar_against_manifest(
                case_dir / "bundle.tar",
                manifest,
                (case_dir / "manifest.sig").read_bytes(),
                case_dir / "keys/ed25519_pub.pem",
            )
            self.assertTrue(signed["all_hashes_match"])
            self.assertTrue(signed["signature_valid"])
            self.assertTrue(verify_custody_chain_jsonl(case_dir / "custody.jsonl")[0])
            self.assertEqual(manifest["collector"]["binary_hash_status"], "NOT_ATTESTED_BY_REMOTE_HOST")
            self.assertIn("toolkit verify", stdout.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
