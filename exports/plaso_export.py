"""Export normalized timeline entries as Plaso-friendly JSON Lines."""

from __future__ import annotations

import json
from typing import Any


def export_jsonl(report: dict[str, Any]) -> str:
    """Serialize timeline events in stable order for downstream conversion."""
    rows = []
    for item in report.get("timeline", []):
        rows.append({
            "datetime": item.get("timestamp_utc"),
            "source": item.get("source"),
            "message": item.get("summary"),
            "filename": item.get("path"),
            "sha256": item.get("sha256"),
            "tags": item.get("flags", []),
        })
    return "".join(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n" for row in rows)
