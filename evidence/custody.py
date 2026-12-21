"""Tamper-evident hash-chained custody log helpers (`custody.jsonl`)."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import jcs  # RFC 8785 JSON Canonicalization Scheme
except ImportError:  # pragma: no cover
    jcs = None

GENESIS_HASH = "GENESIS"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_event_bytes(event_obj: dict[str, Any]) -> bytes:
    """Return canonical bytes of an event excluding `event_hash`."""
    payload = {k: v for k, v in event_obj.items() if k != "event_hash"}
    if jcs is not None:
        return jcs.canonicalize(payload)
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def compute_event_hash(event_obj: dict[str, Any]) -> str:
    """Compute SHA-256 hex digest over the canonical event payload."""
    return hashlib.sha256(canonical_event_bytes(event_obj)).hexdigest()


def _read_last_entry(custody_path: Path) -> tuple[int, str]:
    """Return (next_seq, prev_event_hash) from an existing JSONL custody log."""
    if not custody_path.exists() or custody_path.stat().st_size == 0:
        return 1, GENESIS_HASH

    last_line = ""
    line_count = 0
    with open(custody_path, "r", encoding="utf-8") as f:
        for raw_line in f:
            stripped = raw_line.strip()
            if stripped:
                last_line = stripped
                line_count += 1

    if line_count == 0:
        return 1, GENESIS_HASH

    last_obj = json.loads(last_line)
    prev_seq = int(last_obj.get("seq", line_count))
    prev_hash = str(last_obj.get("event_hash") or GENESIS_HASH)
    return prev_seq + 1, prev_hash


def append_custody_event_jsonl(
    custody_path: Path,
    actor: str,
    event: str,
    details: dict[str, Any] | None = None,
    target_host: str | None = None,
    workstation_host: str | None = None,
    timestamp_utc: str | None = None,
) -> dict[str, Any]:
    """Append a hash-chained event record to `custody.jsonl` and return the record."""
    custody_path.parent.mkdir(parents=True, exist_ok=True)
    seq, prev_event_hash = _read_last_entry(custody_path)

    record: dict[str, Any] = {
        "seq": seq,
        "timestamp_utc": timestamp_utc or _utc_now_iso(),
        "actor": actor,
        "event": event,
    }
    if target_host is not None:
        record["target_host"] = target_host
    if workstation_host is not None:
        record["workstation_host"] = workstation_host

    record["details"] = details if details is not None else {}
    record["prev_event_hash"] = prev_event_hash
    record["event_hash"] = compute_event_hash(record)

    with open(custody_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n")

    return record


def sign_custody_jsonl(
    custody_path: Path,
    priv_key_path: Path,
    sig_out_path: Path,
) -> bytes:
    """Sign finalized custody.jsonl bytes with Ed25519 so tail-record deletions cannot go undetected."""
    from .signing import load_private_key

    payload = custody_path.read_bytes()
    signature = load_private_key(priv_key_path).sign(payload)
    sig_out_path.parent.mkdir(parents=True, exist_ok=True)
    sig_out_path.write_bytes(signature)
    return signature


def verify_custody_chain_jsonl(
    custody_path: Path,
    sig_path: Path | None = None,
    pub_key_path: Path | None = None,
    require_signature: bool = False,
) -> tuple[bool, list[str]]:
    """
    Verify sequence numbering, `prev_event_hash` links, `event_hash` digests,
    and optional Ed25519 custody tail/file signature (`custody.sig`).
    Returns (is_valid, errors).
    """
    errors: list[str] = []
    if not custody_path.exists():
        return False, [f"Custody log does not exist: {custody_path}"]

    expected_seq = 1
    expected_prev_hash = GENESIS_HASH

    with open(custody_path, "r", encoding="utf-8") as f:
        for line_num, raw_line in enumerate(f, start=1):
            line = raw_line.strip()
            if not line:
                continue

            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"Line {line_num}: invalid JSON ({exc})")
                continue

            if not isinstance(entry, dict):
                errors.append(f"Line {line_num}: entry must be a JSON object")
                continue

            seq = entry.get("seq")
            if seq != expected_seq:
                errors.append(
                    f"Line {line_num}: expected seq {expected_seq}, got {seq!r}"
                )

            prev_hash = entry.get("prev_event_hash")
            if prev_hash != expected_prev_hash:
                errors.append(
                    f"Line {line_num} (seq={seq}): prev_event_hash mismatch "
                    f"(expected {expected_prev_hash!r}, got {prev_hash!r})"
                )

            recorded_hash = entry.get("event_hash")
            calculated_hash = compute_event_hash(entry)
            if not isinstance(recorded_hash, str) or recorded_hash != calculated_hash:
                errors.append(
                    f"Line {line_num} (seq={seq}): event_hash mismatch "
                    f"(expected {calculated_hash}, got {recorded_hash!r})"
                )

            expected_seq += 1
            expected_prev_hash = (
                recorded_hash if isinstance(recorded_hash, str) else calculated_hash
            )

    resolved_sig = sig_path if sig_path is not None else custody_path.with_name("custody.sig")
    if require_signature and not resolved_sig.is_file():
        errors.append(f"Custody signature missing: {resolved_sig}")
    elif resolved_sig.is_file() and pub_key_path is not None:
        try:
            from cryptography.exceptions import InvalidSignature
            from .signing import load_public_key

            pub = load_public_key(pub_key_path)
            pub.verify(resolved_sig.read_bytes(), custody_path.read_bytes())
        except InvalidSignature:
            errors.append("Ed25519 custody.sig mismatch (tail truncation or tampering detected)")
        except Exception as exc:
            errors.append(f"Custody signature check failed: {exc}")

    return len(errors) == 0, errors
