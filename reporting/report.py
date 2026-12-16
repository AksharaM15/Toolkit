"""Markdown reporting for deterministic offline replay output."""

from __future__ import annotations

import re
from typing import Any

from .sanitize import terminal_safe


def _safe(value: Any) -> str:
    text = terminal_safe(value)
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace("`", "&#96;").replace("|", "\\|").replace("\r", " ").replace("\n", " "))


def render_markdown(report: dict[str, Any]) -> str:
    """Render stable Markdown without interpreting evidence as HTML."""
    summary = report.get("summary", {})
    integrity = report.get("integrity", {})
    lines = [
        f"# Forensic Triage Report: {_safe(report.get('case_id', 'unknown'))}",
        "",
        f"- Source: `{_safe(report.get('source', 'unknown'))}`",
        f"- Artifacts parsed: {_safe(report.get('artifact_count', 0))}",
        f"- Sigma detections: {_safe(summary.get('sigma_detections', 0))}",
        f"- YARA detections: {_safe(summary.get('yara_detections', 0))}",
        f"- Correlation leads: {_safe(summary.get('correlation_leads', 0))}",
        f"- Manifest verification: {_safe(integrity.get('manifest', {}).get('valid', 'not present'))}",
        f"- Custody verification: {_safe(integrity.get('custody', {}).get('valid', 'not present'))}",
        "",
        "## Findings",
        "",
        "| Severity | Rule or lead | Evidence |",
        "|---|---|---|",
    ]
    for finding in report.get("findings", []):
        identity = finding.get("id", finding.get("type", "FINDING"))
        evidence = finding.get("artifact_path", finding.get("path", ""))
        lines.append(f"| {_safe(finding.get('severity', 'INFO'))} | {_safe(identity)} | {_safe(evidence)} |")
    if not report.get("findings"):
        lines.append("| INFO | No detections or correlation leads | |")
    lines.extend(["", "## Timeline", "", "| Time (UTC) | Source | Summary |", "|---|---|---|"])
    for item in report.get("timeline", []):
        lines.append(f"| {_safe(item.get('timestamp_utc', ''))} | {_safe(item.get('source', ''))} | {_safe(item.get('summary', ''))} |")
    if not report.get("timeline"):
        lines.append("| | | No timeline events were parsed. |")
    lines.append("")
    return "\n".join(lines)


def render_html(report: dict[str, Any], redact_fn: Any | None = None) -> str:
    """Render an offline, CSP-hardened visual HTML triage & forensics report."""
    import html as _html

    def esc(val: Any) -> str:
        s = terminal_safe(val)
        if redact_fn is not None:
            s = redact_fn(s)
        return _html.escape(s, quote=True)

    case_id = esc(report.get("case_id", "unknown"))
    verdict = esc(report.get("overall_verdict") or ("HIGH RISK" if report.get("findings") else "CLEAN"))
    score = report.get("overall_risk_score", 0)
    summary = report.get("summary") or {}
    integrity = report.get("integrity") or {}
    m_val = integrity.get("manifest", {}).get("valid")
    s_val = (integrity.get("manifest", {}).get("signature") or {}).get("valid")
    c_val = integrity.get("custody", {}).get("valid")
    host = report.get("host_info") or {}

    findings = report.get("ranked_findings") or report.get("findings") or []
    finding_rows = []
    for item in findings:
        sev = str(item.get("severity", "INFO")).upper()
        badge_cls = "crit" if sev in ("CRITICAL", "HIGH") else "warn" if sev == "MEDIUM" else "ok"
        fid = esc(item.get("id") or item.get("type") or "FINDING")
        title = esc(item.get("title") or "")
        path = esc(item.get("display_path") or item.get("artifact_path") or item.get("path") or "n/a")
        why = esc(item.get("why_it_matters") or "")
        act = esc(item.get("recommended_action") or "")
        rscore = esc(item.get("risk_score", "-"))
        conf = esc(item.get("confidence", "-"))
        qual = esc(item.get("evidence_quality", "-"))
        finding_rows.append(
            f"<tr><td><span class='pill {badge_cls}'>{esc(sev)}</span></td>"
            f"<td><b>{rscore}</b></td><td><code>{fid}</code><div class='sub'>{title}</div></td>"
            f"<td><code>{path}</code></td><td>{conf} / {qual}</td>"
            f"<td>{why}<div class='sub'><b>Next:</b> {act}</div></td></tr>"
        )
    if not finding_rows:
        finding_rows.append("<tr><td colspan='6' class='muted'>No suspicious detections or leads.</td></tr>")

    cv_rows = []
    for chk in report.get("crossview_checks") or []:
        st = str(chk.get("status", "UNKNOWN"))
        cls = "crit" if st == "OBSERVATION_TAMPERED" else "ok" if st == "CONSISTENT" else "warn"
        cv_rows.append(
            f"<tr><td><code>{esc(chk.get('domain'))}</code></td>"
            f"<td><span class='pill {cls}'>{esc(st)}</span></td>"
            f"<td>{esc(chk.get('view_a_name'))}={esc(chk.get('view_a_count'))} vs "
            f"{esc(chk.get('view_b_name'))}={esc(chk.get('view_b_count'))}</td>"
            f"<td>{esc(chk.get('unavailable_reason') or 'ok')}</td></tr>"
        )
    if not cv_rows:
        cv_rows.append("<tr><td colspan='4' class='muted'>No cross-view records in bundle.</td></tr>")

    proc_rows = []
    for p in report.get("processes") or []:
        flags = p.get("flags") or {}
        active = [k for k, v in flags.items() if v is True]
        if int(flags.get("anon_rwx_count") or 0) > 0:
            active.append(f"anon_rwx={flags['anon_rwx_count']}")
        if not active:
            continue
        proc_rows.append(
            f"<tr><td>{esc(p.get('pid'))}</td><td>{esc(p.get('ppid'))}</td>"
            f"<td><code>{esc(p.get('comm'))}</code></td><td><code>{esc(p.get('exe_path') or 'n/a')}</code></td>"
            f"<td><span class='pill warn'>{esc(', '.join(active))}</span></td>"
            f"<td><code>{esc(p.get('recovered_artifact_path') or '-')}</code></td></tr>"
        )
    if not proc_rows:
        proc_rows.append("<tr><td colspan='6' class='muted'>No flagged volatile processes.</td></tr>")

    tl_rows = []
    for row in report.get("timeline") or []:
        tl_rows.append(
            f"<tr><td><code>{esc(row.get('timestamp_utc'))}</code></td>"
            f"<td>{esc(row.get('source'))}</td><td>{esc(row.get('summary'))}</td></tr>"
        )
    if not tl_rows:
        tl_rows.append("<tr><td colspan='3' class='muted'>No timeline events parsed.</td></tr>")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
  <title>Toolkit Forensic Report — {case_id}</title>
  <style>
    body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:28px;line-height:1.5}}
    .wrap{{max-width:1180px;margin:0 auto}}
    h1,h2{{margin:0 0 12px;color:#f8fafc}}
    h2{{margin-top:28px;font-size:1.15rem;border-bottom:1px solid #334155;padding-bottom:6px}}
    .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;margin:18px 0}}
    .card{{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:14px}}
    .label{{font-size:.78rem;text-transform:uppercase;color:#94a3b8;letter-spacing:.04em}}
    .val{{font-size:1.25rem;font-weight:700;margin-top:4px}}
    table{{width:100%;border-collapse:collapse;background:#1e293b;border:1px solid #334155;border-radius:8px;overflow:hidden;margin-top:10px;font-size:.9rem}}
    th,td{{padding:10px 12px;border-bottom:1px solid #334155;text-align:left;vertical-align:top}}
    th{{background:#0b1220;color:#94a3b8;font-weight:600}}
    code{{background:#0b1220;padding:2px 6px;border-radius:4px;color:#38bdf8;word-break:break-all}}
    .pill{{display:inline-block;padding:2px 8px;border-radius:999px;font-size:.75rem;font-weight:700}}
    .crit{{background:#7f1d1d;color:#fecaca}} .warn{{background:#78350f;color:#fde68a}} .ok{{background:#14532d;color:#bbf7d0}}
    .sub{{color:#94a3b8;font-size:.82rem;margin-top:4px}} .muted{{color:#94a3b8;text-align:center}}
  </style>
</head>
<body>
<div class="wrap">
  <h1>Linux Host Forensics Triage Report — {case_id}</h1>
  <div class="sub">Host: {esc(host.get('hostname', 'unknown'))} · Kernel: {esc(host.get('kernel_release', 'unknown'))} · Source: {esc(report.get('source', 'bundle'))}</div>

  <div class="grid">
    <div class="card"><div class="label">Overall Verdict</div><div class="val">{verdict} ({esc(score)}/100)</div></div>
    <div class="card"><div class="label">Detections</div><div class="val">Sigma {esc(summary.get('sigma_detections', 0))} · YARA {esc(summary.get('yara_detections', 0))} · Chains {esc(len(report.get('attack_chains', [])))}</div></div>
    <div class="card"><div class="label">Integrity Proof</div><div class="val">Manifest={esc(m_val)} · Sig={esc(s_val)} · Custody={esc(c_val)}</div></div>
    <div class="card"><div class="label">Artifacts / Processes</div><div class="val">{esc(report.get('artifact_count', 0))} files · {esc(len(report.get('processes', [])))} procs</div></div>
  </div>

  <h2>Ranked Findings &amp; Correlated Attack Chains</h2>
  <table>
    <thead><tr><th>Severity</th><th>Score</th><th>Rule / Chain</th><th>Evidence Path</th><th>Conf / Qual</th><th>Explanation &amp; Next Step</th></tr></thead>
    <tbody>{''.join(finding_rows)}</tbody>
  </table>

  <h2>Flagged Volatile Processes</h2>
  <table>
    <thead><tr><th>PID</th><th>PPID</th><th>Comm</th><th>Executable</th><th>Flags</th><th>Recovered Artifact</th></tr></thead>
    <tbody>{''.join(proc_rows)}</tbody>
  </table>

  <h2>Cross-View Hidden-Artifact Checks</h2>
  <table>
    <thead><tr><th>Domain</th><th>Status</th><th>View A vs View B</th><th>Notes</th></tr></thead>
    <tbody>{''.join(cv_rows)}</tbody>
  </table>

  <h2>Chronological UTC Timeline</h2>
  <table>
    <thead><tr><th>Timestamp (UTC)</th><th>Source</th><th>Summary</th></tr></thead>
    <tbody>{''.join(tl_rows)}</tbody>
  </table>
</div>
</body>
</html>
"""
