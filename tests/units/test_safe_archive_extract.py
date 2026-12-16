"""Tests for the Python 3.11-compatible safe tar extraction path."""

from __future__ import annotations

import io
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from cli import _extract_tar_safely  # noqa: E402
from detection.replay import MAX_TOTAL_BYTES  # noqa: E402


class TestSafeArchiveExtract(unittest.TestCase):
    def test_replay_cap_supports_full_collection_profile(self) -> None:
        self.assertEqual(MAX_TOTAL_BYTES, 512 * 1024 * 1024)

    def _archive(self, path: Path, entries: list[tuple[tarfile.TarInfo, bytes]]) -> None:
        with tarfile.open(path, "w") as tf:
            for info, content in entries:
                info.size = len(content) if info.isfile() else 0
                tf.addfile(info, io.BytesIO(content) if info.isfile() else None)

    def test_extracts_regular_files_and_rejects_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            archive = root / "safe.tar"
            info = tarfile.TarInfo("volatile/host_info.json")
            self._archive(archive, [(info, b'{"hostname":"test"}')])
            target = root / "out"
            with tarfile.open(archive) as tf:
                _extract_tar_safely(tf, target)
            self.assertEqual((target / "volatile/host_info.json").read_bytes(), b'{"hostname":"test"}')

            bad_archive = root / "bad.tar"
            bad = tarfile.TarInfo("../outside.txt")
            self._archive(bad_archive, [(bad, b"no")])
            with tarfile.open(bad_archive) as tf:
                with self.assertRaises(ValueError):
                    _extract_tar_safely(tf, root / "bad-out")
            self.assertFalse((root / "outside.txt").exists())

    def test_rejects_links_and_duplicate_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            link_archive = root / "link.tar"
            link = tarfile.TarInfo("volatile/link")
            link.type = tarfile.SYMTYPE
            link.linkname = "/tmp/elsewhere"
            self._archive(link_archive, [(link, b"")])
            with tarfile.open(link_archive) as tf:
                with self.assertRaises(ValueError):
                    _extract_tar_safely(tf, root / "link-out")

            duplicate_archive = root / "duplicate.tar"
            first = tarfile.TarInfo("same.txt")
            second = tarfile.TarInfo("./same.txt")
            self._archive(duplicate_archive, [(first, b"a"), (second, b"b")])
            with tarfile.open(duplicate_archive) as tf:
                with self.assertRaises(ValueError):
                    _extract_tar_safely(tf, root / "duplicate-out")


if __name__ == "__main__":
    unittest.main(verbosity=2)
