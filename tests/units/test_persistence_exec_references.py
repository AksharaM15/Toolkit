"""Regression tests for files referenced by systemd Exec* directives."""

from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

from analysis.diff import diff_snapshots  # noqa: E402
from collectors.persistence import collect_persistence  # noqa: E402


class SystemdExecReferenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name) / "target-root"
        self.unit_dir = self.root / "etc/systemd/system"
        self.script = self.root / "tmp/toolkit-lab/worker.sh"
        self.unit_dir.mkdir(parents=True)
        self.script.parent.mkdir(parents=True)
        self.script.write_text("#!/bin/sh\nsleep 3600\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _write_unit(self, command: str, name: str = "toolkit-lab.service") -> Path:
        unit = self.unit_dir / name
        unit.write_text(f"[Unit]\nDescription=Scenario 5 test\n[Service]\n{command}\n", encoding="utf-8")
        return unit

    def _references(self, payload: dict) -> list[dict]:
        return payload["outputs"]["persistence/systemd_exec_references.jsonl"]

    def test_collects_script_argument_referenced_by_execstart(self) -> None:
        unit = self._write_unit("ExecStart=/bin/sh /tmp/toolkit-lab/worker.sh")

        payload = collect_persistence(self.root)
        matches = [item for item in self._references(payload) if item["path"] == str(self.script)]

        self.assertEqual(len(matches), 1)
        record = matches[0]
        self.assertEqual(record["kind"], "systemd_exec_reference")
        self.assertEqual(record["reference_type"], "systemd_exec")
        self.assertEqual(record["referenced_by"], [str(unit)])
        self.assertIn("ExecStart", record["directives"])
        self.assertEqual(record["sha256"], hashlib.sha256(self.script.read_bytes()).hexdigest())
        self.assertEqual(record["hash_scope"], "file_contents")
        self.assertEqual(record["content"], "#!/bin/sh\nsleep 3600\n")
        self.assertEqual(payload["summary"]["systemd_exec_references"], 1)

    def test_collects_absolute_script_path_inside_shell_c_argument(self) -> None:
        self._write_unit("ExecStart=/bin/sh -c 'exec /tmp/toolkit-lab/worker.sh'")

        payload = collect_persistence(self.root)

        self.assertIn(str(self.script), {item["path"] for item in self._references(payload)})

    def test_diff_reports_same_length_referenced_script_content_change(self) -> None:
        self._write_unit("ExecStart=/bin/sh /tmp/toolkit-lab/worker.sh")
        baseline = collect_persistence(self.root)

        # Same-length content change: detection must rely on content hash, not size.
        self.script.write_text("#!/bin/sh\nsleep 7200\n", encoding="utf-8")
        current = collect_persistence(self.root)

        delta = diff_snapshots(
            {"persistence": baseline},
            {"persistence": current},
        )
        matches = [item for item in delta["persistence_changes"] if item["path"] == str(self.script)]

        self.assertEqual(len(matches), 1)
        change = matches[0]
        self.assertEqual(change["change"], "MODIFIED")
        self.assertEqual(change["kind"], "systemd_exec_reference")
        self.assertIn("SYSTEMD_EXEC_REFERENCED_FILE_INTEGRITY_CHANGED", change["change_reason"])
        self.assertIn("sha256", change["changed_fields"])
        self.assertEqual(change["referenced_by"], [str(self.unit_dir / "toolkit-lab.service")])
        self.assertEqual(delta["summary"]["persistence_changes"], 1)
        self.assertEqual(delta["summary"]["systemd_exec_reference_changes"], 1)

    def test_multiple_units_are_preserved_as_reference_context(self) -> None:
        self._write_unit("ExecStart=/bin/sh /tmp/toolkit-lab/worker.sh", "first.service")
        self._write_unit("ExecStartPre=/bin/sh /tmp/toolkit-lab/worker.sh", "second.service")

        payload = collect_persistence(self.root)
        record = next(item for item in self._references(payload) if item["path"] == str(self.script))

        self.assertEqual(
            set(record["referenced_by"]),
            {str(self.unit_dir / "first.service"), str(self.unit_dir / "second.service")},
        )
        self.assertEqual(set(record["directives"]), {"ExecStart", "ExecStartPre"})

    def test_does_not_follow_referenced_symlink(self) -> None:
        outside = Path(self.temp_dir.name) / "outside-secret.sh"
        outside.write_text("secret content must not be read\n", encoding="utf-8")
        self.script.unlink()
        self.script.symlink_to(outside)
        self._write_unit("ExecStart=/bin/sh /tmp/toolkit-lab/worker.sh")

        payload = collect_persistence(self.root)
        record = next(item for item in self._references(payload) if item["path"] == str(self.script))

        self.assertEqual(record["status"], "SYMLINK_SKIPPED")
        self.assertEqual(record["hash_scope"], "symlink_target_text")
        self.assertNotIn("content", record)
        self.assertEqual(record["symlink_target"], str(outside))
        self.assertNotEqual(record["sha256"], hashlib.sha256(outside.read_bytes()).hexdigest())

    def test_rejects_parent_traversal_in_exec_reference(self) -> None:
        outside = Path(self.temp_dir.name) / "outside.sh"
        outside.write_text("do not collect\n", encoding="utf-8")
        self._write_unit("ExecStart=/bin/sh /../../outside.sh", "escape.service")

        payload = collect_persistence(self.root)

        self.assertNotIn(str(outside), {item["path"] for item in self._references(payload)})


if __name__ == "__main__":
    unittest.main(verbosity=2)
