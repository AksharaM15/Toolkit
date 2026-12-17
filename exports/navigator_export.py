"""Export detections to an ATT&CK Navigator layer."""

from __future__ import annotations

import re
from typing import Any


def build_navigator_layer(report: dict[str, Any], name: str = "Toolkit Findings") -> dict[str, Any]:
    techniques: dict[str, dict[str, Any]] = {}
    items = report.get("ranked_findings") or report.get("findings", [])
    for finding in items:
        for tag in finding.get("tags", []):
            match = re.fullmatch(r"attack\.(t[0-9]{4}(?:\.[0-9]{3})?)", str(tag), re.IGNORECASE)
            if not match:
                continue
            technique_id = match.group(1).upper()
            severity = str(finding.get("severity", "MEDIUM")).upper()
            score = {"CRITICAL": 100, "HIGH": 80, "MEDIUM": 50, "LOW": 25}.get(severity, 10)
            item = techniques.setdefault(technique_id, {"techniqueID": technique_id, "score": score, "comment": ""})
            item["score"] = max(item["score"], score)
            identity = finding.get("id", finding.get("type", "FINDING"))
            item["comment"] = "; ".join(sorted(set(filter(None, [item["comment"], str(identity)]))))
    return {
        "name": name,
        "versions": {"attack": "14", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Deterministic findings for case {report.get('case_id', 'unknown')}",
        "filters": {"platforms": ["Linux"]},
        "sorting": 0,
        "layout": {"layout": "side", "aggregateFunction": "average", "showName": False},
        "hideDisabled": False,
        "techniques": [techniques[key] for key in sorted(techniques)],
        "gradient": {"colors": ["#ff6666", "#ffe766", "#8ec843"], "minValue": 0, "maxValue": 100},
        "legendItems": [],
    }
