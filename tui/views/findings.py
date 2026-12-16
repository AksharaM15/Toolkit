"""Detailed findings and explainability view."""

from __future__ import annotations

from typing import Any


def render(report: dict[str, Any]) -> list[str]:
    findings = report.get("ranked_findings") or report.get("findings") or []
    if not findings:
        return ["[OK] No detections, stealth hits, or correlation leads."]

    lines: list[str] = [
        f"ALL FINDINGS ({len(findings)} total, sorted by Risk Score)",
        "-" * 72,
    ]
    for index, item in enumerate(findings, start=1):
        identity = item.get("id", item.get("type", "FINDING"))
        title = item.get("title", item.get("path", ""))
        path = item.get("display_path") or item.get("artifact_path") or item.get("path")
        score = item.get("risk_score")
        score_str = f" | Score:{score}" if isinstance(score, int) else ""
        conf_str = f" | Conf:{item.get('confidence')}" if item.get("confidence") else ""
        qual_str = f" | Qual:{item.get('evidence_quality')}" if item.get("evidence_quality") else ""

        lines.append(f"{index:>3}. [{item.get('severity', 'INFO')}{score_str}{conf_str}{qual_str}] {identity} — {title}")
        if path:
            lines.append(f"     Evidence: {path}")
        details = item.get("reasons") or item.get("matched_strings") or item.get("tags") or []
        if details:
            lines.append(f"     Indicators: {', '.join(map(str, details))}")
        if item.get("why_it_matters"):
            lines.append(f"     Why: {item['why_it_matters']}")
        if item.get("recommended_action"):
            lines.append(f"     Next: {item['recommended_action']}")
        lines.append("")
    return lines
