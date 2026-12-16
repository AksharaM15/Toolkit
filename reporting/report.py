"""Markdown reporting for deterministic offline replay output."""

from __future__ import annotations

import re
from typing import Any

from .sanitize import terminal_safe


def _safe(value: Any) -> str:
    text = terminal_safe(value)
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace("`", "&#96;").replace("|", "\\|").replace("\r", " ").replace("\n", " "))


def render_markdown(report: dict[str, Any]) -> str:
    """Render stable Markdown without interpreting evidence as HTML."""
    summary = report.get("summary", {})
    integrity = report.get("integrity", {})
    lines = [
        f"# Forensic Triage Report: {_safe(report.get('case_id', 'unknown'))}",
        "",
        f"- Source: `{_safe(report.get('source', 'unknown'))}`",
        f"- Artifacts parsed: {_safe(report.get('artifact_count', 0))}",
        f"- Sigma detections: {_safe(summary.get('sigma_detections', 0))}",
        f"- YARA detections: {_safe(summary.get('yara_detections', 0))}",
        f"- Correlation leads: {_safe(summary.get('correlation_leads', 0))}",
        f"- Manifest verification: {_safe(integrity.get('manifest', {}).get('valid', 'not present'))}",
        f"- Custody verification: {_safe(integrity.get('custody', {}).get('valid', 'not present'))}",
        "",
        "## Findings",
        "",
        "| Severity | Rule or lead | Evidence |",
        "|---|---|---|",
    ]
    for finding in report.get("findings", []):
        identity = finding.get("id", finding.get("type", "FINDING"))
        evidence = finding.get("artifact_path", finding.get("path", ""))
        lines.append(f"| {_safe(finding.get('severity', 'INFO'))} | {_safe(identity)} | {_safe(evidence)} |")
    if not report.get("findings"):
        lines.append("| INFO | No detections or correlation leads | |")
    lines.extend(["", "## Timeline", "", "| Time (UTC) | Source | Summary |", "|---|---|---|"])
    for item in report.get("timeline", []):
        lines.append(f"| {_safe(item.get('timestamp_utc', ''))} | {_safe(item.get('source', ''))} | {_safe(item.get('summary', ''))} |")
    if not report.get("timeline"):
        lines.append("| | | No timeline events were parsed. |")
    lines.append("")
    return "\n".join(lines)
