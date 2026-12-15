import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import jcs  # RFC 8785 JSON Canonicalization Scheme
except ImportError:  # pragma: no cover
    jcs = None


def hash_file(file_path: Path, chunk_size: int = 65536) -> tuple[int, str, str]:
    """Return (size_bytes, sha256_hex, sha512_hex) for a file."""
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    total_bytes = 0

    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            total_bytes += len(chunk)
            sha256.update(chunk)
            sha512.update(chunk)

    return total_bytes, sha256.hexdigest(), sha512.hexdigest()


def build_manifest(
    source_dir: Path,
    case_id: str,
    bundle_id: str,
    host_info: dict[str, Any],
    collector_info: dict[str, Any],
    provenance_info: dict[str, Any],
    key_id: str = "local-ed25519",
) -> dict[str, Any]:
    """Build manifest dictionary from all regular files under source_dir."""
    if not source_dir.is_dir():
        raise FileNotFoundError(f"Source directory not found: {source_dir}")

    artifacts: list[dict[str, Any]] = []
    files = sorted(
        [p for p in source_dir.rglob("*") if p.is_file() and not p.is_symlink()],
        key=lambda p: p.relative_to(source_dir).as_posix(),
    )

    for idx, file_path in enumerate(files, start=1):
        rel_path = file_path.relative_to(source_dir).as_posix()
        category = rel_path.split("/", 1)[0] if "/" in rel_path else "general"
        size_bytes, sha256_hex, sha512_hex = hash_file(file_path)

        artifacts.append(
            {
                "artifact_id": f"art_{idx:03d}",
                "path": rel_path,
                "category": category,
                "size_bytes": size_bytes,
                "sha256": sha256_hex,
                "sha512": sha512_hex,
                "consistency": "CONSISTENT",
                "impact_level": "MINIMIZED_IMPACT",
            }
        )

    return {
        "schema_version": "1.0.0",
        "case_id": case_id,
        "bundle_id": bundle_id,
        "collected_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": host_info,
        "collector": collector_info,
        "provenance": provenance_info,
        "artifacts": artifacts,
        "signature": {
            "algorithm": "Ed25519",
            "key_id": key_id,
            "sig_file": "manifest.sig",
        },
    }


def canonicalize_manifest_bytes(manifest: dict[str, Any]) -> bytes:
    """Serialize manifest deterministically using RFC 8785 when available."""
    if jcs is not None:
        return jcs.canonicalize(manifest)
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def write_manifest(manifest: dict[str, Any], output_path: Path) -> bytes:
    """Write canonical manifest JSON to output_path and return canonical bytes."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    canonical_bytes = canonicalize_manifest_bytes(manifest)
    with open(output_path, "wb") as f:
        f.write(canonical_bytes)
    return canonical_bytes