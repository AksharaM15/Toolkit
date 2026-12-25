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

    def test_collect_packages_parses_apk_and_pacman(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            apk_dir = root / "lib" / "apk" / "db"
            apk_dir.mkdir(parents=True, exist_ok=True)
            (apk_dir / "installed").write_text("P:busybox\nV:1.36.1-r1\nA:x86_64\n\nP:musl\nV:1.2.4\n\n", encoding="utf-8")

            pac_dir = root / "var" / "lib" / "pacman" / "local" / "bash-5.2-1"
            pac_dir.mkdir(parents=True, exist_ok=True)
            (pac_dir / "desc").write_text("%NAME%\nbash\n\n%VERSION%\n5.2-1\n", encoding="utf-8")

            out = collect_packages(root, verify_dpkg_hashes=False)
            self.assertEqual(out["summary"]["apk_packages_parsed"], 2)
            self.assertEqual(out["summary"]["pacman_packages_parsed"], 1)
            self.assertEqual({p["package"] for p in out["apk_packages"]}, {"busybox", "musl"})
            self.assertEqual(out["pacman_packages"][0]["package"], "bash")

    def test_collect_packages_fedora_sysimage_rpm_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fed_dir = root / "usr" / "lib" / "sysimage" / "rpm"
            fed_dir.mkdir(parents=True, exist_ok=True)
            with sqlite3.connect(fed_dir / "rpmdb.sqlite") as conn:
                conn.execute('CREATE TABLE "Name" (key BLOB, hnum INTEGER)')
                conn.execute('INSERT INTO "Name" VALUES (?, ?)', (b"systemd\x00", 1))
                conn.commit()
            out = collect_packages(root, verify_dpkg_hashes=False)
            self.assertEqual(out["summary"]["rpm_packages_parsed"], 1)
            self.assertEqual(out["rpm_packages"][0]["package"], "systemd")


if __name__ == "__main__":
    unittest.main()
