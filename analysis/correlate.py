"""Cross-artifact correlation across persistence, logs/files, packages, and volatile/crossview data."""

from __future__ import annotations

from typing import Any


def correlate_findings(
    persistence_data: dict[str, Any] | None = None,
    logs_and_files_data: dict[str, Any] | None = None,
    packages_data: dict[str, Any] | None = None,
    volatile_processes: list[dict[str, Any]] | None = None,
    crossview_checks: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """
    Correlate suspicious persistence items, package hash mismatches, timestamp anomalies,
    and cross-view/volatile findings into structured leads.
    """
    leads: list[dict[str, Any]] = []

    if persistence_data:
        for item in persistence_data.get("items", []):
            reasons: list[str] = []
            if item.get("suspicious"):
                reasons.append("SUSPICIOUS_COMMAND_PATTERN")
            if item.get("forced_command"):
                reasons.append("SSH_FORCED_COMMAND")
            if item.get("permissive_mode"):
                reasons.append("PERMISSIVE_PERMISSIONS")
            if reasons:
                leads.append({
                    "severity": "HIGH" if ("SUSPICIOUS_COMMAND_PATTERN" in reasons or "SSH_FORCED_COMMAND" in reasons) else "MEDIUM",
                    "type": "PERSISTENCE_LEAD",
                    "path": item.get("path"),
                    "reasons": reasons,
                    "sha256": item.get("sha256"),
                })

    if packages_data:
        for mismatch in packages_data.get("dpkg_md5_mismatches", []):
            leads.append({
                "severity": "HIGH",
                "type": "PACKAGE_HASH_MISMATCH",
                "package": mismatch.get("package"),
                "path": mismatch.get("path"),
                "reasons": ["DPKG_MD5_MISMATCH"],
                "details": mismatch,
            })

    if logs_and_files_data:
        for check in logs_and_files_data.get("file_metadata_checks", []):
            anomalies = list(check.get("anomalies") or [])
            try:
                mode = int(str(check.get("mode", "0")), 8)
            except ValueError:
                mode = 0
            # A sticky, world-writable temporary directory is the standard safe
            # shared-temp pattern; older cases may still record WORLD_WRITABLE.
            if mode & 0o1000 and mode & 0o002:
                anomalies = [anomaly for anomaly in anomalies if anomaly != "WORLD_WRITABLE"]
            if anomalies:
                leads.append({
                    "severity": "MEDIUM",
                    "type": "FILE_METADATA_ANOMALY",
                    "path": check.get("path"),
                    "reasons": anomalies,
                })
        for log in logs_and_files_data.get("logs", []):
            meta = log.get("meta") or {}
            expected_empty_kinds = {"lastlog", "wtmp", "btmp", "utmp_run", "utmp_var_run"}
            if meta.get("zero_byte_anomaly") and log.get("kind") not in expected_empty_kinds:
                leads.append({
                    "severity": "MEDIUM",
                    "type": "TRUNCATED_OR_ZERO_BYTE_LOG",
                    "path": log.get("path"),
                    "reasons": ["ZERO_BYTE_LOG"],
                })

    if crossview_checks:
        for chk in crossview_checks:
            if chk.get("discrepancy") or chk.get("hidden"):
                leads.append({
                    "severity": "HIGH",
                    "type": "CROSSVIEW_DISCREPANCY",
                    "pid": chk.get("pid"),
                    "reasons": ["CROSSVIEW_MISMATCH"],
                    "details": chk,
                })

    if volatile_processes:
        for proc in volatile_processes:
            exe_path = str(proc.get("exe") or "")
            if any(exe_path.startswith(prefix) for prefix in ("/tmp/", "/var/tmp/", "/dev/shm/")) or proc.get("deleted_exe"):
                leads.append({
                    "severity": "HIGH",
                    "type": "SUSPICIOUS_VOLATILE_PROCESS",
                    "pid": proc.get("pid"),
                    "path": exe_path,
                    "reasons": ["UNUSUAL_EXE_PATH_OR_DELETED"],
                })

    return leads
