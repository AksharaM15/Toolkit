"""Bharatiya Sakshya Adhiniyam (BSA) Section 63 electronic evidence certificate template."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from reporting.sanitize import terminal_safe


def render_bsa_s63_certificate(
    report: dict[str, Any],
    manifest: dict[str, Any] | None = None,
    manifest_bytes: bytes | None = None,
) -> str:
    """
    Generate a structured BSA Section 63 electronic record certificate draft.
    Requires review and formal execution by legal counsel / competent authority.
    """
    case_id = terminal_safe(report.get("case_id", "unknown"))
    manifest = manifest or {}
    host = manifest.get("host") or {}
    collector = manifest.get("collector") or {}
    provenance = manifest.get("provenance") or {}
    sandbox = collector.get("sandbox") or {}
    integrity = report.get("integrity") or {}
    manifest_status = integrity.get("manifest") or {}
    custody_status = integrity.get("custody") or {}

    manifest_sha256 = (
        hashlib.sha256(manifest_bytes).hexdigest()
        if manifest_bytes is not None
        else hashlib.sha256(
            json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if manifest
        else "unavailable"
    )

    lines = [
        "# DRAFT CERTIFICATE UNDER SECTION 63, BHARATIYA SAKSHYA ADHINIYAM (BSA), 2023",
        "",
        "> **LEGAL REVIEW NOTICE:** This is an automated technical draft generated from verified",
        "> forensic bundle metadata. It must be reviewed, completed, and signed by the person in",
        "> lawful control of the system and an authorized forensic expert prior to legal submission.",
        "",
        "## 1. Case & Provenance Metadata",
        f"- **Case ID:** `{case_id}`",
        f"- **Bundle ID:** `{terminal_safe(manifest.get('bundle_id', 'unspecified'))}`",
        f"- **Examiner:** `{terminal_safe(provenance.get('examiner', 'unspecified'))}`",
        f"- **Legal Authority / Incident Ref:** `{terminal_safe(provenance.get('legal_authority', 'unspecified'))}`",
        f"- **TLP Classification:** `{terminal_safe(provenance.get('tlp', 'AMBER'))}`",
        f"- **Generated At (UTC):** `{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}`",
        "",
        "## 2. Device & Acquisition Environment (Part A / Technical Particulars)",
        f"- **Target Hostname:** `{terminal_safe(host.get('hostname', 'unknown'))}`",
        f"- **Host Boot ID:** `{terminal_safe(host.get('boot_id', 'unknown'))}`",
        f"- **OS / Kernel:** `{terminal_safe(host.get('os_id', 'linux'))} {terminal_safe(host.get('os_version', ''))} ({terminal_safe(host.get('kernel_release', 'unknown'))}, {terminal_safe(host.get('arch', ''))})`",
        f"- **Collector Binary:** `{terminal_safe(collector.get('name', 'toolkit-collect'))} v{terminal_safe(collector.get('version', 'unknown'))}`",
        f"- **Acquisition Transport:** `{terminal_safe(collector.get('transport', 'unknown'))}`",
        f"- **Kernel Read-Only Isolation:** `no_new_privs={sandbox.get('no_new_privs')}, seccomp={sandbox.get('seccomp_enforced')}, landlock={sandbox.get('landlock_enforced')}`",
        "",
        "## 3. Cryptographic Integrity & Hash Anchors (Part B)",
        f"- **Manifest Schema Version:** `{terminal_safe(manifest.get('schema_version', '1.0.0'))}`",
        f"- **Manifest Canonical SHA-256:** `{manifest_sha256}`",
        f"- **Artifacts Verified:** `{report.get('artifact_count', 0)}`",
        f"- **Manifest Hash Check Valid:** `{manifest_status.get('valid')}`",
        f"- **Ed25519 Signature Status:** `{manifest_status.get('signature', {}).get('valid')}`",
        f"- **Custody Chain Valid:** `{custody_status.get('valid')}`",
        "",
        "## 4. Affirmation Placeholders",
        "- [ ] Person in lawful control signature & designation verified",
        "- [ ] Expert (Part B) signature, date, and seal verified",
        "- [ ] Legal counsel review completed",
        "",
    ]
    return "\n".join(lines)
