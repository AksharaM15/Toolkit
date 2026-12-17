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


def render_bsa_s63_html(
    report: dict[str, Any],
    manifest: dict[str, Any] | None = None,
    manifest_bytes: bytes | None = None,
) -> str:
    """Render a clean, printable CSP-hardened HTML BSA Section 63 draft certificate."""
    import html as _html

    manifest = manifest or {}
    host = manifest.get("host") or {}
    collector = manifest.get("collector") or {}
    provenance = manifest.get("provenance") or {}
    sandbox = collector.get("sandbox") or {}
    integrity = report.get("integrity") or {}
    m_status = integrity.get("manifest") or {}
    c_status = integrity.get("custody") or {}
    m_sha = (
        hashlib.sha256(manifest_bytes).hexdigest()
        if manifest_bytes is not None
        else hashlib.sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        if manifest
        else "unavailable"
    )

    def e(v: Any) -> str:
        return _html.escape(terminal_safe(v), quote=True)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
  <title>BSA Section 63 Draft Certificate — {e(report.get('case_id', 'unknown'))}</title>
  <style>
    body{{font-family:Georgia,'Times New Roman',serif;background:#ffffff;color:#0f172a;margin:0;padding:28px}}
    .sheet{{max-width:860px;margin:0 auto;background:#ffffff;border:1.5px solid #0f172a;padding:34px 40px}}
    h1{{font-size:1.28rem;text-align:center;text-transform:uppercase;letter-spacing:.04em;margin:0 0 6px}}
    .sub{{text-align:center;color:#475569;font-size:.9rem;margin-bottom:18px}}
    .notice{{background:#fffbeb;border:1px solid #fde68a;border-left:4px solid #b45309;padding:11px 14px;font-family:system-ui,sans-serif;font-size:.86rem;margin-bottom:20px;color:#78350f}}
    h2{{font-size:1rem;border-bottom:1px solid #cbd5e1;padding-bottom:4px;margin-top:20px;font-family:system-ui,sans-serif;text-transform:uppercase;letter-spacing:.03em}}
    table{{width:100%;border-collapse:collapse;font-family:system-ui,sans-serif;font-size:.88rem;margin-top:8px}}
    td{{padding:7px 10px;border-bottom:1px solid #e2e8f0;vertical-align:top}}
    td:first-child{{width:38%;font-weight:600;color:#334155}}
    code{{font-family:ui-monospace,SFMono-Regular,monospace;background:#f1f5f9;padding:2px 6px;border-radius:3px;word-break:break-all;font-size:.83rem}}
    .sig-box{{display:grid;grid-template-columns:1fr 1fr;gap:24px;margin-top:28px;font-family:system-ui,sans-serif;font-size:.88rem}}
    .sig-line{{border-top:1px solid #0f172a;padding-top:8px;margin-top:42px}}
    @media print{{body{{padding:0}}.sheet{{border-width:1px}}}}
  </style>
</head>
<body>
<div class="sheet">
  <h1>Draft Certificate Under Section 63, Bharatiya Sakshya Adhiniyam (BSA), 2023</h1>
  <div class="sub">Electronic Evidence Acquisition &amp; Cryptographic Integrity Record</div>
  <div class="notice"><strong>LEGAL REVIEW NOTICE:</strong> Automated technical draft generated from verified forensic bundle metadata. Review and complete with legal counsel before court submission.</div>

  <h2>1. Case &amp; Provenance Metadata</h2>
  <table>
    <tr><td>Case Identifier</td><td><code>{e(report.get('case_id', 'unknown'))}</code></td></tr>
    <tr><td>Bundle Identifier</td><td><code>{e(manifest.get('bundle_id', 'unspecified'))}</code></td></tr>
    <tr><td>Examiner</td><td>{e(provenance.get('examiner', 'unspecified'))}</td></tr>
    <tr><td>Legal Authority / Ref</td><td><code>{e(provenance.get('legal_authority', 'unspecified'))}</code></td></tr>
    <tr><td>TLP Classification</td><td>{e(provenance.get('tlp', 'AMBER'))}</td></tr>
    <tr><td>Generated At (UTC)</td><td><code>{e(datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))}</code></td></tr>
  </table>

  <h2>2. Part A — Acquisition Device &amp; Kernel Sandbox Particulars</h2>
  <table>
    <tr><td>Target Hostname / Boot ID</td><td><code>{e(host.get('hostname', 'unknown'))}</code> / <code>{e(host.get('boot_id', 'unknown'))}</code></td></tr>
    <tr><td>Operating System &amp; Kernel</td><td>{e(host.get('os_id', 'linux'))} {e(host.get('os_version', ''))} (<code>{e(host.get('kernel_release', 'unknown'))}</code>, {e(host.get('arch', ''))})</td></tr>
    <tr><td>Collector &amp; Transport</td><td><code>{e(collector.get('name', 'toolkit-collect'))} v{e(collector.get('version', 'unknown'))}</code> via <code>{e(collector.get('transport', 'unknown'))}</code></td></tr>
    <tr><td>Read-Only Sandbox Lock</td><td><code>no_new_privs={e(sandbox.get('no_new_privs'))}, seccomp={e(sandbox.get('seccomp_enforced'))}, landlock={e(sandbox.get('landlock_enforced'))}</code></td></tr>
  </table>

  <h2>3. Part B — Cryptographic Hash &amp; Custody Verification</h2>
  <table>
    <tr><td>Manifest Canonical SHA-256</td><td><code>{e(m_sha)}</code></td></tr>
    <tr><td>Artifacts Verified</td><td>{e(report.get('artifact_count', 0))}</td></tr>
    <tr><td>Manifest Hash Integrity</td><td><code>{e(m_status.get('valid'))}</code></td></tr>
    <tr><td>Ed25519 Detached Signature</td><td><code>{e((m_status.get('signature') or {}).get('valid'))}</code></td></tr>
    <tr><td>Hash-Chained Custody Log</td><td><code>{e(c_status.get('valid'))}</code></td></tr>
  </table>

  <div class="sig-box">
    <div><div class="sig-line"><strong>Part A Affirmation:</strong> Person in Lawful Control (Name, Designation, Date)</div></div>
    <div><div class="sig-line"><strong>Part B Affirmation:</strong> Authorized Forensic Expert (Name, Seal, Date)</div></div>
  </div>
</div>
</body>
</html>
"""
