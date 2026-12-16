"""Finding list view."""

from __future__ import annotations

from typing import Any


def render(report: dict[str, Any]) -> list[str]:
    findings = report.get("findings", [])
    if not findings:
        return ["No detections or correlation leads."]
    lines: list[str] = []
    for index, item in enumerate(findings, start=1):
        identity = item.get("id", item.get("type", "FINDING"))
        title = item.get("title", item.get("path", ""))
        path = item.get("artifact_path", item.get("path"))
        lines.append(f"{index:>3}. [{item.get('severity', 'INFO')}] {identity} — {title}")
        if path:
            lines.append(f"     Evidence: {path}")
        details = item.get("reasons") or item.get("matched_strings") or item.get("tags") or []
        if details:
            lines.append(f"     Indicators: {', '.join(map(str, details))}")
    return lines
