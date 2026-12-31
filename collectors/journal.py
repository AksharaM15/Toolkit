"""Export the live systemd journal with `journalctl -o json` and record how it was obtained."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Stays under the replay engine's 32 MiB per-artifact limit.
MAX_BYTES = 30 * 1024 * 1024


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def collect_journal(artifacts: Path, max_records: int = 20000) -> dict[str, Any]:
    """Write logs/journal.jsonl (unmodified journalctl output) and logs/jctl_meta.json."""
    out_dir = artifacts / "logs"
    out_dir.mkdir(parents=True, exist_ok=True)
    binary = shutil.which("journalctl")
    command = [binary or "journalctl", "-o", "json", "--no-pager", "--all", "-n", str(max_records)]
    meta: dict[str, Any] = {"command": command, "started_utc": _now()}
    data = b""
    if binary is None:
        meta["status"] = "UNAVAILABLE"
    else:
        try:
            res = subprocess.run(command, capture_output=True, timeout=180, check=False)
            meta["exit_code"] = res.returncode
            meta["stderr"] = res.stderr.decode("utf-8", errors="replace")[-2000:]
            data = res.stdout
            meta["status"] = "OK" if res.returncode == 0 else "FAILED"
        except (OSError, subprocess.TimeoutExpired) as exc:
            meta["status"] = "FAILED"
            meta["stderr"] = str(exc)
    truncated = len(data) > MAX_BYTES
    if truncated:
        # Drop whole records from the oldest end so the kept sequence stays contiguous.
        data = data[data.index(b"\n", len(data) - MAX_BYTES) + 1:]
    if data:
        (out_dir / "journal.jsonl").write_bytes(data)
    elif meta["status"] == "OK":
        meta["status"] = "EMPTY"
    meta.update({
        "finished_utc": _now(),
        "records": data.count(b"\n"),
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest() if data else None,
        "oldest_records_dropped_for_size": truncated,
        "record_limit": max_records,
    })
    (out_dir / "jctl_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta
