"""Deterministic STIX 2.1 bundle export for replay findings with file paths."""

from __future__ import annotations

import uuid
from typing import Any

_NAMESPACE = uuid.UUID("fe675730-3e95-49f1-b0ba-262f0f9ea3dd")
_FIXED_TIMESTAMP = "2000-01-01T00:00:00.000Z"


def _stix_id(kind: str, key: str) -> str:
    return f"{kind}--{uuid.uuid5(_NAMESPACE, key)}"


def build_stix_bundle(report: dict[str, Any]) -> dict[str, Any]:
    """Create a stable STIX 2.1 bundle of file-path indicators.

    Findings without a file path are omitted because this exporter does not
    invent network or process observables that the finding did not contain.
    """
    identity_id = _stix_id("identity", "toolkit-offline-analyzer")
    objects: list[dict[str, Any]] = [{
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": _FIXED_TIMESTAMP,
        "modified": _FIXED_TIMESTAMP,
        "name": "Toolkit Offline Analyzer",
        "identity_class": "system",
    }]
    seen: set[str] = set()
    for finding in report.get("findings", []):
        path = finding.get("artifact_path") or finding.get("path")
        if not isinstance(path, str) or not path or path in seen:
            continue
        seen.add(path)
        identity = str(finding.get("id", finding.get("type", "finding")))
        label = "malicious-activity" if str(finding.get("severity", "")).upper() in ("HIGH", "CRITICAL") else "anomalous-activity"
        escaped_path = path.replace("\\", "\\\\").replace("'", "\\'")
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": _stix_id("indicator", f"{report.get('case_id')}:{identity}:{path}"),
            "created": _FIXED_TIMESTAMP,
            "modified": _FIXED_TIMESTAMP,
            "created_by_ref": identity_id,
            "name": identity,
            "description": str(finding.get("title") or finding.get("type") or identity),
            "indicator_types": [label],
            "pattern_type": "stix",
            "pattern": f"[file:name = '{escaped_path}']",
            "valid_from": _FIXED_TIMESTAMP,
            "labels": [label],
        })
    bundle_id = _stix_id("bundle", str(report.get("case_id", "unknown")))
    return {"type": "bundle", "id": bundle_id, "objects": objects}
