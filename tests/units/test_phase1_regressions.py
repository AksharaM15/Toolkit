"""Regressions found in the Phase 1 review (fixtures only, not live-system proof)."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from analysis.reconstruct import reconstruct_attack  # noqa: E402
from collectors.logs_and_files import parse_auditd_lines  # noqa: E402
from analysis.timeline import analyze_timeline_gaps  # noqa: E402
from evidence.custody import append_custody_event_jsonl, verify_custody_chain_jsonl  # noqa: E402


class Phase1Regressions(unittest.TestCase):
    def test_package_mismatch_without_persistence_does_not_crash(self) -> None:
        result = reconstruct_attack([], {}, [{"type": "PACKAGE_HASH_MISMATCH", "path": "/bin/x"}], [])
        self.assertEqual(result["stages"][-1]["timestamp_utc"], "")

    def test_missing_custody_signature_fails_when_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "custody.jsonl"
            append_custody_event_jsonl(log, actor="t", event="E")
            valid, errors = verify_custody_chain_jsonl(log, require_signature=True)
        self.assertFalse(valid)
        self.assertIn("missing", errors[0])

    def test_journal_without_seqnum_is_reported_not_evaluated(self) -> None:
        row = {"source": "journald", "timestamp_utc": "2027-01-01T00:00:00Z", "seqnum": None}
        kinds = [g["gap_type"] for g in analyze_timeline_gaps([row])]
        self.assertIn("SEQUENCE_CHECK_NOT_EVALUATED", kinds)

    def test_execve_arguments_are_kept_for_sigma(self) -> None:
        line = 'type=EXECVE msg=audit(1798800000.1:5): argc=2 a0="nc" a1="-e"'
        event = parse_auditd_lines(line)[0]
        self.assertEqual((event["a0"], event["a1"]), ("nc", "-e"))


if __name__ == "__main__":
    unittest.main()
