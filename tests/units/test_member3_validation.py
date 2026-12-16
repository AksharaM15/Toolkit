"""Offline ground-truth and evidence-validation tests for Member 3."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from analysis.correlate import correlate_findings
from detection.replay import ReplayError, replay_case
from lab.score_ground_truth import score_cases
from exports.navigator_export import build_navigator_layer
from exports.plaso_export import export_jsonl as export_plaso_jsonl
from exports.stix_export import build_stix_bundle
from reporting.report import render_markdown
from tui.views.findings import render as render_findings

ROOT = Path(__file__).resolve().parents[2]
GROUND_TRUTH = ROOT / "lab" / "ground_truth.yaml"
FIXTURE_ROOT = ROOT / "tests" / "fixtures" / "member3"
SCHEMA_ROOT = ROOT / "schemas"


# evidence/__init__.py currently exports signing names that evidence/signing.py does
# not define. Load the independently implemented custody module by file so these
# tests can still exercise its real functions without changing another member's code.
_CUSTODY_SPEC = importlib.util.spec_from_file_location(
    "member3_custody_under_test", ROOT / "evidence" / "custody.py"
)
assert _CUSTODY_SPEC is not None and _CUSTODY_SPEC.loader is not None
_CUSTODY_MODULE = importlib.util.module_from_spec(_CUSTODY_SPEC)
sys.modules[_CUSTODY_SPEC.name] = _CUSTODY_MODULE
_CUSTODY_SPEC.loader.exec_module(_CUSTODY_MODULE)
append_custody_event_jsonl = _CUSTODY_MODULE.append_custody_event_jsonl
verify_custody_chain_jsonl = _CUSTODY_MODULE.verify_custody_chain_jsonl


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _matches_schema(value: Any, schema: dict[str, Any], location: str = "$", errors: list[str] | None = None) -> list[str]:
    """Validate the JSON Schema keywords used by the repository's five schemas."""
    if errors is None:
        errors = []
    expected_type = schema.get("type")
    if isinstance(expected_type, list):
        types = expected_type
    elif expected_type is None:
        types = []
    else:
        types = [expected_type]

    type_checks = {
        "object": lambda v: isinstance(v, dict),
        "array": lambda v: isinstance(v, list),
        "string": lambda v: isinstance(v, str),
        "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
        "boolean": lambda v: isinstance(v, bool),
        "null": lambda v: v is None,
    }
    if types and not any(type_checks[t](value) for t in types):
        errors.append(f"{location}: expected type {expected_type}")
        return errors
    if "const" in schema and value != schema["const"]:
        errors.append(f"{location}: expected constant {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{location}: value {value!r} is outside enum")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{location}: below minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{location}: above maximum {schema['maximum']}")
    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                errors.append(f"{location}: missing required property {key!r}")
        for key, child_schema in schema.get("properties", {}).items():
            if key in value:
                _matches_schema(value[key], child_schema, f"{location}.{key}", errors)
    if isinstance(value, list) and "items" in schema:
        for index, child in enumerate(value):
            _matches_schema(child, schema["items"], f"{location}[{index}]", errors)
    return errors


def _correlate(fixture: dict[str, Any]) -> list[dict[str, Any]]:
    return correlate_findings(persistence_data=fixture)


class TestMember3GroundTruth(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # JSON is a strict subset of YAML 1.2; use stdlib parsing to avoid a YAML dependency.
        cls.ground_truth = _load_json(GROUND_TRUTH)

    def test_ground_truth_cases_and_fixture_paths_are_well_formed(self) -> None:
        self.assertEqual(self.ground_truth["format_version"], 1)
        cases = self.ground_truth["cases"]
        ids = [case["id"] for case in cases]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(cases), 6)
        self.assertEqual({case["level"] for case in cases}, {1, 2, 3})
        for case in cases:
            with self.subTest(case=case["id"]):
                self.assertTrue(case["name"])
                self.assertTrue(case["rationale"])
                self.assertIn("expected_evidence", case)
                self.assertIn("expected", case)
                fixture = ROOT / case["fixture"]
                if case["fixture"].startswith("tests/"):
                    self.assertTrue(fixture.exists(), case["fixture"])
                if case.get("scored"):
                    self.assertTrue(fixture.exists(), case["fixture"])

    def test_clean_baseline_has_no_correlation_leads(self) -> None:
        fixture = _load_json(FIXTURE_ROOT / "clean" / "persistence.json")
        self.assertEqual(fixture["schema_version"], "1.0.0")
        self.assertEqual(_correlate(fixture), [])

    def test_synthetic_suspicious_record_produces_expected_existing_lead(self) -> None:
        fixture = _load_json(FIXTURE_ROOT / "suspicious" / "persistence.json")
        first = _correlate(fixture)
        second = _correlate(fixture)
        self.assertEqual(first, second, "Correlation output should be deterministic for fixed input")
        self.assertEqual([lead["type"] for lead in first], ["PERSISTENCE_LEAD"])
        self.assertEqual(first[0]["severity"], "HIGH")
        self.assertEqual(first[0]["reasons"], ["SUSPICIOUS_COMMAND_PATTERN"])

    def test_replay_is_deterministic_and_finds_level_one_indicators(self) -> None:
        fixture = FIXTURE_ROOT / "suspicious" / "persistence.json"
        first = replay_case(fixture)
        second = replay_case(fixture)
        self.assertEqual(first, second)
        self.assertEqual(
            {finding.get("id", finding.get("type")) for finding in first["findings"]},
            {"M3-SIGMA-PERSIST-001", "M3_YARA_SUSPICIOUS_DOWNLOAD", "PERSISTENCE_LEAD"},
        )

    def test_tier_two_and_tier_three_rules_match_ground_truth(self) -> None:
        tier2 = replay_case(FIXTURE_ROOT / "tier2")
        tier3 = replay_case(FIXTURE_ROOT / "tier3")
        self.assertIn("M3-SIGMA-CROSSVIEW-001", {item.get("id") for item in tier2["findings"]})
        self.assertIn("PACKAGE_HASH_MISMATCH", {item.get("type") for item in tier2["findings"]})
        self.assertIn("M3-SIGMA-VOLATILE-001", {item.get("id") for item in tier3["findings"]})

    def test_blind_ground_truth_runner_reports_day_five_metrics(self) -> None:
        result = score_cases(blind=True)
        self.assertEqual(result["summary"]["scored_cases"], 4)
        self.assertEqual(result["summary"]["fp"], 0)
        self.assertEqual(result["summary"]["fn"], 0)
        self.assertEqual(result["summary"]["tn"], 1)
        self.assertEqual(result["summary"]["recall"], 1.0)

    def test_reports_and_interoperability_exports_are_stable(self) -> None:
        report = replay_case(FIXTURE_ROOT / "tier2")
        navigator = build_navigator_layer(report)
        stix = build_stix_bundle(report)
        self.assertEqual(navigator, build_navigator_layer(report))
        self.assertEqual(stix, build_stix_bundle(report))
        self.assertEqual([item["techniqueID"] for item in navigator["techniques"]], ["T1014"])
        self.assertEqual(stix["type"], "bundle")
        self.assertEqual(export_plaso_jsonl(report), export_plaso_jsonl(report))
        self.assertIn("M3-SIGMA-CROSSVIEW-001", render_markdown(report))
        self.assertTrue(render_findings(report))

    def test_replay_checks_manifest_artifact_hash(self) -> None:
        import hashlib
        import io
        import tarfile

        payload = b'{"items":[]}'
        manifest = json.dumps({
            "case_id": "hash-check",
            "artifacts": [{"path": "persistence.json", "sha256": hashlib.sha256(payload).hexdigest()}],
        }, sort_keys=True).encode()
        with tempfile.TemporaryDirectory(prefix="member3-manifest-") as tmp:
            archive_path = Path(tmp) / "case.tar"
            with tarfile.open(archive_path, "w") as archive:
                for name, data in (("manifest.json", manifest), ("persistence.json", payload)):
                    member = tarfile.TarInfo(name)
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
            report = replay_case(archive_path)
            self.assertTrue(report["integrity"]["manifest"]["valid"])
            self.assertEqual(report["case_id"], "hash-check")

    def test_replay_verifies_ed25519_manifest_signature_when_key_is_supplied(self) -> None:
        import hashlib
        import io
        import tarfile

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        payload = b'{"items":[]}'
        manifest_obj = {
            "case_id": "signed-case",
            "artifacts": [{"path": "persistence.json", "sha256": hashlib.sha256(payload).hexdigest()}],
        }
        manifest = json.dumps(manifest_obj, sort_keys=True, separators=(",", ":")).encode()
        try:
            import jcs

            canonical = jcs.canonicalize(manifest_obj)
        except ImportError:
            canonical = manifest
        private = Ed25519PrivateKey.generate()
        signature = private.sign(canonical)
        public_key = private.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        with tempfile.TemporaryDirectory(prefix="member3-signature-") as tmp:
            archive_path = Path(tmp) / "signed.tar"
            key_path = Path(tmp) / "public.pem"
            key_path.write_bytes(public_key)
            with tarfile.open(archive_path, "w") as archive:
                for name, data in (("manifest.json", manifest), ("manifest.sig", signature), ("persistence.json", payload)):
                    member = tarfile.TarInfo(name)
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
            report = replay_case(archive_path, public_key_path=key_path)
            self.assertTrue(report["integrity"]["manifest"]["signature"]["valid"])

    def test_replay_rejects_unsafe_tar_member_paths(self) -> None:
        import io
        import tarfile

        with tempfile.TemporaryDirectory(prefix="member3-archive-") as tmp:
            archive_path = Path(tmp) / "unsafe.tar"
            with tarfile.open(archive_path, "w") as archive:
                member = tarfile.TarInfo("../escape.json")
                payload = b"{}"
                member.size = len(payload)
                archive.addfile(member, io.BytesIO(payload))
            with self.assertRaises(ReplayError):
                replay_case(archive_path)


class TestMember3EvidenceValidation(unittest.TestCase):
    def test_schema_fixtures_match_checked_in_schema_contracts(self) -> None:
        for schema_path in sorted(SCHEMA_ROOT.glob("*.schema.json")):
            fixture_path = FIXTURE_ROOT / "schema_records" / f"{schema_path.stem.removesuffix('.schema')}.jsonl"
            with self.subTest(schema=schema_path.name):
                schema = _load_json(schema_path)
                records = [
                    json.loads(line)
                    for line in fixture_path.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                self.assertTrue(records)
                for record in records:
                    errors = _matches_schema(record, schema)
                    self.assertEqual(errors, [], f"{fixture_path.name}: {errors}")

    def test_malformed_missing_field_and_invalid_enum_are_rejected(self) -> None:
        schema = _load_json(SCHEMA_ROOT / "volatile_process.schema.json")
        record = json.loads((FIXTURE_ROOT / "schema_records" / "volatile_process.jsonl").read_text())
        missing = copy.deepcopy(record)
        del missing["pid"]
        invalid = copy.deepcopy(record)
        invalid["consistency"] = "NOT_A_STATUS"
        self.assertTrue(any("missing required property 'pid'" in e for e in _matches_schema(missing, schema)))
        self.assertTrue(any("outside enum" in e for e in _matches_schema(invalid, schema)))

    def test_custody_integrity_detects_payload_alteration(self) -> None:
        with tempfile.TemporaryDirectory(prefix="member3-custody-") as tmp:
            custody = Path(tmp) / "custody.jsonl"
            append_custody_event_jsonl(
                custody,
                actor="member3_fixture",
                event="SYNTHETIC_FIXTURE_CREATED",
                details={"fixture": "inert"},
                target_host="synthetic-host",
                timestamp_utc="2026-01-01T00:00:00Z",
            )
            append_custody_event_jsonl(
                custody,
                actor="member3_fixture",
                event="SYNTHETIC_FIXTURE_CHECKED",
                details={"result": "clean"},
                target_host="synthetic-host",
                timestamp_utc="2026-01-01T00:00:01Z",
            )
            valid, errors = verify_custody_chain_jsonl(custody)
            self.assertTrue(valid, errors)
            self.assertEqual(errors, [])

            rows = custody.read_text(encoding="utf-8").splitlines()
            changed = json.loads(rows[0])
            changed["details"]["fixture"] = "altered"
            rows[0] = json.dumps(changed, separators=(",", ":"))
            custody.write_text("\n".join(rows) + "\n", encoding="utf-8")
            valid_after_change, tamper_errors = verify_custody_chain_jsonl(custody)
            self.assertFalse(valid_after_change)
            self.assertTrue(tamper_errors)


if __name__ == "__main__":
    unittest.main()
