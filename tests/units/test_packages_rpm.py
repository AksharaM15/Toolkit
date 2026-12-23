"""Unit tests for read-only RPM SQLite package database extraction."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from collectors.packages import collect_packages


class PackageRpmTests(unittest.TestCase):
    def test_collect_packages_parses_rpm_sqlite_readonly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rpm_dir = root / "var" / "lib" / "rpm"
            rpm_dir.mkdir(parents=True, exist_ok=True)
            db_path = rpm_dir / "rpmdb.sqlite"
            with sqlite3.connect(db_path) as conn:
                conn.execute('CREATE TABLE "Name" (key BLOB, hnum INTEGER)')
                conn.execute('INSERT INTO "Name" VALUES (?, ?)', (b"openssh-server\x00", 1))
                conn.execute('INSERT INTO "Name" VALUES (?, ?)', (b"audit\x00", 2))
                conn.commit()

            out = collect_packages(root, verify_dpkg_hashes=False)
            self.assertEqual(out["summary"]["rpm_packages_parsed"], 2)
            names = {p["package"] for p in out["rpm_packages"]}
            self.assertEqual(names, {"openssh-server", "audit"})
            kinds = {d["kind"] for d in out["databases"]}
            self.assertIn("rpm_sqlite", kinds)


if __name__ == "__main__":
    unittest.main()
