"""Baseline vs. current snapshot comparison for persistence items, file metadata, and packages."""

from __future__ import annotations

from typing import Any


def _index_by_path(items: list[dict[str, Any]], key: str = "path") -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for item in items:
        ident = item.get(key)
        if isinstance(ident, str) and ident:
            indexed[ident] = item
    return indexed


def diff_snapshots(
    baseline: dict[str, Any],
    current: dict[str, Any],
) -> dict[str, Any]:
    """
    Compare a baseline collection snapshot against a current snapshot.
    Expects optional keys: 'persistence', 'logs_and_files', 'packages'.
    """
    base_pers = _index_by_path((baseline.get("persistence") or {}).get("items", []))
    curr_pers = _index_by_path((current.get("persistence") or {}).get("items", []))

    persistence_changes: list[dict[str, Any]] = []
    for path in sorted(set(base_pers) | set(curr_pers)):
        b_item = base_pers.get(path)
        c_item = curr_pers.get(path)
        if b_item is None and c_item is not None:
            persistence_changes.append({"path": path, "change": "ADDED", "current_sha256": c_item.get("sha256")})
        elif c_item is None and b_item is not None:
            persistence_changes.append({"path": path, "change": "REMOVED", "baseline_sha256": b_item.get("sha256")})
        elif b_item is not None and c_item is not None:
            if b_item.get("sha256") != c_item.get("sha256") or b_item.get("stat") != c_item.get("stat"):
                persistence_changes.append({
                    "path": path,
                    "change": "MODIFIED",
                    "baseline_sha256": b_item.get("sha256"),
                    "current_sha256": c_item.get("sha256"),
                })

    base_pkgs = {
        p["package"]: p
        for p in (baseline.get("packages") or {}).get("dpkg_packages", [])
        if p.get("package")
    }
    curr_pkgs = {
        p["package"]: p
        for p in (current.get("packages") or {}).get("dpkg_packages", [])
        if p.get("package")
    }

    package_changes: list[dict[str, Any]] = []
    for pkg in sorted(set(base_pkgs) | set(curr_pkgs)):
        bp = base_pkgs.get(pkg)
        cp = curr_pkgs.get(pkg)
        if bp is None and cp is not None:
            package_changes.append({"package": pkg, "change": "INSTALLED", "version": cp.get("version")})
        elif cp is None and bp is not None:
            package_changes.append({"package": pkg, "change": "REMOVED", "version": bp.get("version")})
        elif bp is not None and cp is not None:
            if bp.get("version") != cp.get("version") or bp.get("status") != cp.get("status"):
                package_changes.append({
                    "package": pkg,
                    "change": "UPDATED",
                    "baseline_version": bp.get("version"),
                    "current_version": cp.get("version"),
                    "baseline_status": bp.get("status"),
                    "current_status": cp.get("status"),
                })

    base_meta = _index_by_path((baseline.get("logs_and_files") or {}).get("file_metadata_checks", []))
    curr_meta = _index_by_path((current.get("logs_and_files") or {}).get("file_metadata_checks", []))

    metadata_changes: list[dict[str, Any]] = []
    for path in sorted(set(base_meta) & set(curr_meta)):
        bm = base_meta[path]
        cm = curr_meta[path]
        if bm.get("status") != "OK" or cm.get("status") != "OK":
            continue
        diffs = {}
        for field in ("mode", "uid", "gid", "size_bytes", "mtime_utc", "ctime_utc", "anomalies"):
            if bm.get(field) != cm.get(field):
                diffs[field] = {"baseline": bm.get(field), "current": cm.get(field)}
        if diffs:
            metadata_changes.append({"path": path, "diffs": diffs})

    return {
        "summary": {
            "persistence_changes": len(persistence_changes),
            "package_changes": len(package_changes),
            "metadata_changes": len(metadata_changes),
        },
        "persistence_changes": persistence_changes,
        "package_changes": package_changes,
        "metadata_changes": metadata_changes,
    }
