"""Adversarial and edge-case tests for the Member 1 static C collector."""

from __future__ import annotations

import json
import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
COLLECTOR_STATIC = REPO_ROOT / "collector-c" / "bin" / "toolkit-collect-static"


class TestCollectorAdversarial(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        subprocess.run(
            ["make", "-C", str(REPO_ROOT / "collector-c"), "static"],
            check=True,
        )

    def test_max_bytes_cap_refuses_oversized_bundle(self) -> None:
        res = subprocess.run(
            [str(COLLECTOR_STATIC), "--profile", "quick", "--stdout", "--max-bytes", "64"],
            capture_output=True,
        )
        self.assertNotEqual(res.returncode, 0)

    def test_symlink_output_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            real_target = td / "real.tar"
            symlink_out = td / "sym.tar"
            os.symlink(real_target, symlink_out)

            res = subprocess.run(
                [str(COLLECTOR_STATIC), "--allow-same-dev", "--output", str(symlink_out)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertFalse(real_target.exists())

    def test_seccomp_only_is_logged_as_documented_impact(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            tar_path = td / "seccomp.tar"
            manifest_path = td / "manifest.json"
            with open(tar_path, "wb") as tf_out:
                subprocess.run(
                    [
                        str(COLLECTOR_STATIC),
                        "--profile",
                        "quick",
                        "--seccomp-only",
                        # GitHub-hosted runners place the temporary directory
                        # on the same device as the collected host. This test
                        # is about sandbox metadata, so explicitly allow that
                        # test-only output placement.
                        "--allow-same-dev",
                        "--stdout",
                        "--manifest-out",
                        str(manifest_path),
                    ],
                    stdout=tf_out,
                    stderr=subprocess.PIPE,
                    check=True,
                )

            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            sb = manifest["collector"]["sandbox"]
            self.assertTrue(sb["no_new_privs"])
            self.assertTrue(sb["seccomp_enforced"])
            self.assertFalse(sb["landlock_enforced"])
            self.assertEqual(sb["impact_level"], "DOCUMENTED_IMPACT")

    def test_deterministic_tar_headers_and_sorted_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tar_path = Path(tmpdir) / "det.tar"
            with open(tar_path, "wb") as tf_out:
                subprocess.run(
                    [str(COLLECTOR_STATIC), "--profile", "quick", "--stdout"],
                    stdout=tf_out,
                    stderr=subprocess.PIPE,
                    check=True,
                )

            with tarfile.open(tar_path, "r:*") as tf:
                members = tf.getmembers()
                names = [m.name for m in members]
                self.assertEqual(names, sorted(names))
                for m in members:
                    self.assertFalse(m.name.startswith("/"))
                    self.assertNotIn("..", m.name.split("/"))
                    self.assertTrue(m.isreg())
                    self.assertEqual(m.mtime, 0)
                    self.assertEqual(m.uid, 0)
                    self.assertEqual(m.gid, 0)
                    self.assertEqual(m.mode, 0o644)


if __name__ == "__main__":
    unittest.main(verbosity=2)
