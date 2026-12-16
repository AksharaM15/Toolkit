"""Case overview view."""

from __future__ import annotations

from typing import Any


def render(report: dict[str, Any]) -> list[str]:
    summary = report.get("summary", {})
    integrity = report.get("integrity", {})
    manifest = integrity.get("manifest", {})
    custody = integrity.get("custody", {})
    signature = manifest.get("signature", {})
    return [
        f"Case: {report.get('case_id', 'unknown')}",
        f"Source: {report.get('source', 'report')}",
        f"Artifacts parsed: {report.get('artifact_count', 0)}",
        f"Detections: Sigma {summary.get('sigma_detections', 0)} | YARA {summary.get('yara_detections', 0)} | correlation leads {summary.get('correlation_leads', 0)}",
        f"Manifest: {'valid' if manifest.get('valid') is True else 'invalid' if manifest.get('valid') is False else 'not present'}",
        f"Manifest signature: {'valid' if signature.get('valid') is True else 'invalid' if signature.get('valid') is False else 'not checked'}",
        f"Custody chain: {'valid' if custody.get('valid') is True else 'invalid' if custody.get('valid') is False else 'not present'}",
        "",
        "Review high severity findings and integrity errors before relying on this case.",
    ]
