"""Deterministic fuzz/property tests for tar, JSONL, custody, and output sanitization parsers."""

from __future__ import annotations

import io
import random
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

from detection.replay import ReplayError, replay_case  # noqa: E402
from evidence.custody import verify_custody_chain_jsonl  # noqa: E402
from reporting.sanitize import terminal_safe  # noqa: E402


class TestParserFuzzing(unittest.TestCase):
    def test_hostile_tar_paths_and_symlinks_rejected_or_ignored(self) -> None:
        rng = random.Random(20261216)
        bad_names = ["../etc/passwd", "/abs/path.json", "a/../../b.json", "dir\\evil.json"]
        with tempfile.TemporaryDirectory() as tmpdir:
            for idx, bad_name in enumerate(bad_names):
                tar_path = Path(tmpdir) / f"hostile_{idx}.tar"
                with tarfile.open(tar_path, "w") as tf:
                    data = b'{"x":1}\n'
                    ti = tarfile.TarInfo(name=bad_name)
                    ti.size = len(data)
                    tf.addfile(ti, io.BytesIO(data))
                with self.assertRaises(ReplayError):
                    replay_case(tar_path)

            # Symlink member should never be extracted or followed
            sym_tar = Path(tmpdir) / "sym.tar"
            with tarfile.open(sym_tar, "w") as tf:
                ti = tarfile.TarInfo(name="volatile/link.json")
                ti.type = tarfile.SYMTYPE
                ti.linkname = "/etc/shadow"
                tf.addfile(ti)
            res = replay_case(sym_tar)
            self.assertEqual(res["artifact_count"], 0)
            _ = rng.randint(1, 10)

    def test_malformed_jsonl_and_custody_fuzz(self) -> None:
        rng = random.Random(42)
        with tempfile.TemporaryDirectory() as tmpdir:
            for i in range(25):
                # Fuzz custody lines with random garbage/truncations
                cpath = Path(tmpdir) / f"custody_{i}.jsonl"
                garbage = "".join(chr(rng.randint(32, 126)) for _ in range(rng.randint(5, 80)))
                cpath.write_text(f"{garbage}\n", encoding="utf-8")
                valid, errs = verify_custody_chain_jsonl(cpath)
                self.assertFalse(valid)
                self.assertTrue(len(errs) >= 1)

            # Invalid JSON inside .jsonl artifact must raise ReplayError cleanly
            bad_jsonl = Path(tmpdir) / "bad.jsonl"
            bad_jsonl.write_text('{"ok":1}\n{not-json\n', encoding="utf-8")
            with self.assertRaises(ReplayError):
                replay_case(bad_jsonl)

    def test_terminal_safe_strips_ansi_and_control_chars(self) -> None:
        hostile = "\x1b[31mFAKE_ALERT\x1b[0m\r\n\x07\x1b]0;pwned\x07normal"
        cleaned = terminal_safe(hostile)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\x07", cleaned)
        self.assertIn("FAKE_ALERT", cleaned)
        self.assertIn("normal", cleaned)


if __name__ == "__main__":
    unittest.main(verbosity=2)
