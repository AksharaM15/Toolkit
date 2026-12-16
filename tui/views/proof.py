"""Evidence integrity and custody view."""

from __future__ import annotations

from typing import Any


def render(report: dict[str, Any]) -> list[str]:
    integrity = report.get("integrity", {})
    lines: list[str] = []
    for label in ("manifest", "custody"):
        result = integrity.get(label, {})
        state = "not present" if result.get("present") is False else "valid" if result.get("valid") is True else "invalid" if result.get("valid") is False else "not checked"
        lines.append(f"{label.title()}: {state}")
        for error in result.get("errors", []):
            lines.append(f"  ERROR: {error}")
        if label == "manifest" and isinstance(result.get("signature"), dict):
            signature = result["signature"]
            state = "valid" if signature.get("valid") is True else "invalid" if signature.get("valid") is False else "not checked"
            lines.append(f"Manifest signature: {state}")
            if signature.get("error"):
                lines.append(f"  ERROR: {signature['error']}")
    if len(lines) == 0:
        lines.append("No integrity metadata was available.")
    return lines
