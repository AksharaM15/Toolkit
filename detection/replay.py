"""Read-only, deterministic replay of collected JSON/JSONL evidence."""

from __future__ import annotations

import hashlib
import json
import tarfile
from pathlib import Path, PurePosixPath
from typing import Any, Iterator

try:
    import jcs
except ImportError:  # pragma: no cover - same fallback as evidence modules
    jcs = None

from analysis.correlate import correlate_findings
from analysis.timeline import analyze_timeline_gaps, build_timeline, parse_journald_export
from analysis.host_rules import scan_host_files
from .sigma_engine import scan_events
from .yara_scanner import scan_records

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SIGMA_RULES = REPO_ROOT / "rules" / "sigma"
DEFAULT_YARA_RULES = REPO_ROOT / "rules" / "yara"
MAX_ARTIFACT_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 20_000


class ReplayError(ValueError):
    """Evidence bundle cannot be safely parsed for replay."""


def _safe_archive_name(name: str) -> str:
    if any(part in ("", ".", "..") for part in name.split("/")):
        raise ReplayError(f"unsafe archive member path: {name!r}")
    path = PurePosixPath(name)
    if path.is_absolute() or "\\" in name or (path.parts and path.parts[0].endswith(":")):
        raise ReplayError(f"unsafe archive member path: {name!r}")
    return path.as_posix()


def _bundle_files(case_path: Path) -> Iterator[tuple[str, bytes]]:
    if case_path.is_symlink():
        raise ReplayError(f"case path must not be a symlink: {case_path}")
    if case_path.is_dir():
        root = case_path.resolve()
        has_sealed_layout = (root / "manifest.json").is_file() and (root / "artifacts").is_dir()
        total = 0
        for path in sorted(root.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            resolved = path.resolve()
            if not resolved.is_relative_to(root):
                raise ReplayError(f"artifact escapes case directory: {path}")
            rel = path.relative_to(root).as_posix()
            if has_sealed_layout:
                if rel.startswith("artifacts/"):
                    rel = rel[len("artifacts/"):]
                elif rel not in {"manifest.json", "manifest.sig", "custody.jsonl", "custody.sig"}:
                    continue
            size = path.stat().st_size
            total += size
            if total > MAX_TOTAL_BYTES:
                raise ReplayError(f"case exceeds {MAX_TOTAL_BYTES} total bytes")
            if size > MAX_ARTIFACT_BYTES:
                raise ReplayError(f"artifact exceeds {MAX_ARTIFACT_BYTES} bytes: {path}")
            yield rel, path.read_bytes()
        return

    if not case_path.is_file():
        raise FileNotFoundError(case_path)
    if case_path.suffix.lower() in (".json", ".jsonl"):
        size = case_path.stat().st_size
        if size > MAX_ARTIFACT_BYTES:
            raise ReplayError(f"artifact exceeds {MAX_ARTIFACT_BYTES} bytes: {case_path}")
        yield case_path.name, case_path.read_bytes()
        return
    with tarfile.open(case_path, "r:*") as archive:
        members = archive.getmembers()
        if len(members) > MAX_ARCHIVE_MEMBERS:
            raise ReplayError(f"archive has more than {MAX_ARCHIVE_MEMBERS} members")
        total = sum(member.size for member in members if member.isfile())
        if total > MAX_TOTAL_BYTES:
            raise ReplayError(f"archive exceeds {MAX_TOTAL_BYTES} total bytes")
        seen: set[str] = set()
        for member in sorted(members, key=lambda item: item.name):
            if not member.isfile():
                continue
            rel_path = _safe_archive_name(member.name)
            if rel_path in seen:
                raise ReplayError(f"duplicate archive member path: {rel_path}")
            seen.add(rel_path)
            if member.size > MAX_ARTIFACT_BYTES:
                raise ReplayError(f"artifact exceeds {MAX_ARTIFACT_BYTES} bytes: {rel_path}")
            stream = archive.extractfile(member)
            if stream is None:
                continue
            payload = stream.read(MAX_ARTIFACT_BYTES + 1)
            if len(payload) > MAX_ARTIFACT_BYTES:
                raise ReplayError(f"artifact exceeds {MAX_ARTIFACT_BYTES} bytes: {rel_path}")
            yield rel_path, payload


def _read_records(path: str, raw: bytes) -> tuple[list[dict[str, Any]], Any | None]:
    if not (path.endswith(".json") or path.endswith(".jsonl")):
        return [], None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ReplayError(f"{path}: JSON evidence is not UTF-8") from exc
    if path.endswith(".jsonl"):
        result: list[dict[str, Any]] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ReplayError(f"{path}:{line_number}: invalid JSON: {exc}") from exc
            if isinstance(value, dict):
                result.append(value)
        return result, result
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ReplayError(f"{path}: invalid JSON: {exc}") from exc
    if isinstance(payload, list):
        records = [value for value in payload if isinstance(value, dict)]
    elif isinstance(payload, dict):
        records = []
        for key, value in payload.items():
            if isinstance(value, list) and all(isinstance(item, dict) for item in value):
                records.extend(value)
        if not records:
            records = [payload]
    else:
        records = []
    return records, payload


def _add_source(records: list[dict[str, Any]], path: str) -> list[dict[str, Any]]:
    return [{**record, "_artifact_path": path, "_source_category": path.split("/", 1)[0]} for record in records]


def _is_evidence_artifact(path: str) -> bool:
    parts = PurePosixPath(path).parts
    if len(parts) == 1:
        return True
    return parts[0] in {"ledger", "volatile", "crossview", "persistence", "logs", "packages", "recovered"}


def _verify_manifest(files: dict[str, bytes], public_key_path: str | Path | None = None) -> dict[str, Any]:
    raw_manifest = files.get("manifest.json")
    if raw_manifest is None:
        return {"present": False, "valid": None, "errors": []}
    try:
        manifest = json.loads(raw_manifest)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {"present": True, "valid": False, "errors": [f"invalid manifest.json: {exc}"]}
    errors: list[str] = []
    if not isinstance(manifest, dict):
        return {"present": True, "valid": False, "errors": ["manifest.json must contain an object"]}
    artifacts = manifest.get("artifacts", [])
    if not isinstance(artifacts, list):
        return {"present": True, "valid": False, "errors": ["manifest.artifacts must be an array"]}
    listed: set[str] = set()
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            errors.append("manifest artifact must be an object")
            continue
        path = artifact.get("path")
        digest = artifact.get("sha256")
        if not isinstance(path, str) or not isinstance(digest, str):
            errors.append("manifest artifact is missing path or sha256")
            continue
        try:
            safe_path = _safe_archive_name(path)
        except ReplayError as exc:
            errors.append(str(exc))
            continue
        if safe_path in listed:
            errors.append(f"duplicate manifest artifact: {safe_path}")
            continue
        listed.add(safe_path)
        payload = files.get(safe_path)
        if payload is None:
            errors.append(f"missing artifact: {safe_path}")
        elif hashlib.sha256(payload).hexdigest() != digest:
            errors.append(f"sha256 mismatch: {safe_path}")
    signature_result: dict[str, Any] = {
        "present": "manifest.sig" in files,
        "valid": None,
        "checked": False,
    }
    if public_key_path is not None:
        signature = files.get("manifest.sig")
        if signature is None:
            signature_result.update({"valid": False, "checked": True, "error": "manifest.sig is missing"})
        else:
            try:
                from cryptography.exceptions import InvalidSignature
                from cryptography.hazmat.primitives import serialization
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

                key = serialization.load_pem_public_key(Path(public_key_path).read_bytes())
                if not isinstance(key, Ed25519PublicKey):
                    raise TypeError("public key is not Ed25519")
                canonical = jcs.canonicalize(manifest) if jcs is not None else json.dumps(
                    manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False
                ).encode("utf-8")
                key.verify(signature, canonical)
                signature_result.update({"valid": True, "checked": True})
            except Exception as exc:
                message = "signature verification failed" if exc.__class__.__name__ == "InvalidSignature" else str(exc)
                signature_result.update({"valid": False, "checked": True, "error": message})
    return {
        "present": True,
        "valid": not errors,
        "errors": errors,
        "case_id": manifest.get("case_id"),
        "signature": signature_result,
    }


def _load_custody(
    files: dict[str, bytes],
    public_key_path: str | Path | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    raw = files.get("custody.jsonl")
    if raw is None:
        return [], {"present": False, "valid": None, "errors": []}
    events: list[dict[str, Any]] = []
    errors: list[str] = []
    expected_prev = "GENESIS"
    expected_seq = 1
    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        return [], {"present": True, "valid": False, "errors": ["custody.jsonl is not UTF-8"]}
    for line_no, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"line {line_no}: invalid JSON ({exc})")
            continue
        if not isinstance(entry, dict):
            errors.append(f"line {line_no}: event must be an object")
            continue
        unsigned = {key: value for key, value in entry.items() if key != "event_hash"}
        canonical = jcs.canonicalize(unsigned) if jcs is not None else json.dumps(
            unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        calculated = hashlib.sha256(canonical).hexdigest()
        if entry.get("seq") != expected_seq:
            errors.append(f"line {line_no}: expected seq {expected_seq}")
        if entry.get("prev_event_hash") != expected_prev:
            errors.append(f"line {line_no}: prev_event_hash mismatch")
        if entry.get("event_hash") != calculated:
            errors.append(f"line {line_no}: event_hash mismatch")
        events.append(entry)
        expected_seq += 1
        expected_prev = entry.get("event_hash") if isinstance(entry.get("event_hash"), str) else calculated
    custody_sig = files.get("custody.sig")
    if custody_sig is None and public_key_path is not None and "manifest.sig" in files:
        errors.append("custody.sig is missing from a signed case")
    if custody_sig is not None and public_key_path is not None:
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

            key = serialization.load_pem_public_key(Path(public_key_path).read_bytes())
            if isinstance(key, Ed25519PublicKey):
                key.verify(custody_sig, raw)
        except InvalidSignature:
            errors.append("Ed25519 custody.sig mismatch (tail truncation or tampering detected)")
        except Exception as exc:
            errors.append(f"custody.sig check failed: {exc}")
    return events, {"present": True, "valid": not errors, "errors": errors}


def replay_case(
    case_path: str | Path,
    sigma_rule_dir: str | Path | None = None,
    yara_rule_dir: str | Path | None = None,
    public_key_path: str | Path | None = None,
) -> dict[str, Any]:
    """Parse a case directory or tar bundle and replay its evidence without extraction."""
    path = Path(case_path)
    files = dict(_bundle_files(path))
    records: list[dict[str, Any]] = []
    parsed_payloads: dict[str, Any] = {}
    for rel_path, raw in files.items():
        if rel_path in {"manifest.json", "manifest.sig", "custody.jsonl", "custody.sig"}:
            continue
        if rel_path.startswith("host/"):  # raw suspect files, read by host_rules
            continue
        parsed, payload = _read_records(rel_path, raw)
        if payload is not None:
            parsed_payloads[rel_path] = payload
            if _is_evidence_artifact(rel_path):
                records.extend(_add_source(parsed, rel_path))

    persistence: dict[str, Any] = {"items": []}
    logs: dict[str, Any] = {"logs": [], "file_metadata_checks": []}
    packages: dict[str, Any] = {"dpkg_md5_mismatches": [], "dpkg_packages": []}
    stealth: dict[str, Any] = {"items": []}
    host_info: dict[str, Any] = {}
    volatile_processes: list[dict[str, Any]] = []
    crossview: list[dict[str, Any]] = []
    impact_ledger: list[dict[str, Any]] = []
    journal_events: list[dict[str, Any]] = []
    for rel_path, raw in files.items():
        low = rel_path.lower()
        if ("journal" in low or "journald" in low) and low.endswith((".json", ".jsonl")):
            jevs = parse_journald_export(raw)
            journal_events.extend(jevs)
            records.extend(_add_source(jevs, rel_path))
    for rel_path, payload in parsed_payloads.items():
        low = rel_path.lower()
        if low.endswith("host_info.json") and isinstance(payload, dict):
            host_info = payload
        if "persistence" in low and isinstance(payload, dict):
            persistence["items"].extend(payload.get("items", []))
            persistence.setdefault("collected_at_utc", payload.get("collected_at_utc"))
        if "logs" in low and isinstance(payload, dict):
            logs["logs"].extend(payload.get("logs", []))
            logs["file_metadata_checks"].extend(payload.get("file_metadata_checks", []))
            auth_list = [e for e in payload.get("auth_events", []) if isinstance(e, dict)]
            logs.setdefault("auth_events", []).extend(auth_list)
            records.extend(_add_source(auth_list, "logs/auth_events"))
            audit_list = [e for e in payload.get("audit_events", []) if isinstance(e, dict)]
            logs.setdefault("audit_events", []).extend(audit_list)
            records.extend(_add_source(audit_list, "logs/audit_events"))
            journal_events.extend(payload.get("journal_events", []))
            logs.setdefault("collected_at_utc", payload.get("collected_at_utc"))
        if "package" in low and isinstance(payload, dict):
            packages["dpkg_md5_mismatches"].extend(payload.get("dpkg_md5_mismatches", []))
            packages["dpkg_packages"].extend(payload.get("dpkg_packages", []))
            packages.setdefault("collected_at_utc", payload.get("collected_at_utc"))
        if "stealth" in low and isinstance(payload, dict):
            stealth["items"].extend(payload.get("items", []))
            stealth.setdefault("collected_at_utc", payload.get("collected_at_utc"))
        if "process" in low:
            process_values = payload if isinstance(payload, list) else payload.get("processes", []) if isinstance(payload, dict) else []
            if isinstance(process_values, list):
                volatile_processes.extend(item for item in process_values if isinstance(item, dict))
        if "crossview" in low or "checks.jsonl" in low:
            crossview.extend(payload if isinstance(payload, list) else [payload] if isinstance(payload, dict) else [])
        if "impact_ledger" in low:
            impact_ledger.extend(payload if isinstance(payload, list) else [payload] if isinstance(payload, dict) else [])

    proc_by_pid = {
        r["pid"]: r for r in records
        if isinstance(r.get("pid"), int) and "process" in str(r.get("_artifact_path", "")).lower()
    }
    for r in records:
        ppid = r.get("ppid")
        if isinstance(ppid, int) and ppid in proc_by_pid:
            par = proc_by_pid[ppid]
            r.setdefault("parent_comm", par.get("comm"))
            r.setdefault("parent_exe", par.get("exe_path") or par.get("comm"))
            r.setdefault("parent_cmdline", par.get("cmdline"))

    sigma_dir = Path(sigma_rule_dir) if sigma_rule_dir else DEFAULT_SIGMA_RULES
    yara_dir = Path(yara_rule_dir) if yara_rule_dir else DEFAULT_YARA_RULES
    sigma_findings = scan_events(records, sigma_dir)
    yara_findings = scan_records(records, yara_dir)
    leads = correlate_findings(
        persistence_data=persistence if persistence["items"] else None,
        logs_and_files_data=logs if logs["logs"] or logs["file_metadata_checks"] or logs.get("audit_events") else None,
        packages_data=packages if packages["dpkg_md5_mismatches"] or packages["dpkg_packages"] else None,
        volatile_processes=volatile_processes or None,
        crossview_checks=crossview or None,
    )
    custody_events, custody_status = _load_custody(files, public_key_path=public_key_path)
    timeline = build_timeline(
        persistence_data=persistence if persistence["items"] else None,
        logs_and_files_data=logs if logs["logs"] or logs["file_metadata_checks"] or logs.get("audit_events") else None,
        custody_events=custody_events,
        volatile_processes=volatile_processes or None,
        crossview_checks=crossview or None,
        impact_ledger=impact_ledger or None,
        packages_data=packages if packages["dpkg_md5_mismatches"] else None,
        stealth_data=stealth if stealth["items"] else None,
        host_info=host_info or None,
        journal_events=journal_events or None,
    )
    timeline_gaps = analyze_timeline_gaps(timeline)
    findings = sigma_findings + yara_findings + leads + scan_host_files(files)
    findings.sort(key=lambda item: (str(item.get("id", item.get("type", ""))), str(item.get("path", item.get("artifact_path", "")))))
    manifest_status = _verify_manifest(files, public_key_path)
    manifest_case = manifest_status.get("case_id")
    process_records = [
        {key: value for key, value in record.items() if not key.startswith("_")}
        for record in records
        if "process" in str(record.get("_artifact_path", "")).lower()
        and isinstance(record.get("pid"), int)
    ]
    return {
        "format_version": 1,
        "case_id": manifest_case or path.stem,
        "source": path.name,
        "artifact_count": len(files),
        "integrity": {"manifest": manifest_status, "custody": custody_status},
        "findings": findings,
        "processes": process_records,
        "summary": {
            "sigma_detections": len(sigma_findings),
            "yara_detections": len(yara_findings),
            "correlation_leads": len(leads),
            "timeline_entries": len(timeline),
            "timeline_gaps": len(timeline_gaps),
        },
        "timeline": timeline,
        "timeline_gaps": timeline_gaps,
    }

