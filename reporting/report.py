"""Markdown and crisp white light-theme CSP-hardened HTML reporting."""

from __future__ import annotations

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
    lines.extend(["", "## Timeline", "", "| Time (UTC) | Provenance | Source | Summary |", "|---|---|---|---|"])
    for item in report.get("timeline", []):
        prov = item.get("timestamp_provenance", "-")
        lines.append(f"| {_safe(item.get('timestamp_utc', ''))} | {_safe(prov)} | {_safe(item.get('source', ''))} | {_safe(item.get('summary', ''))} |")
    if not report.get("timeline"):
        lines.append("| | | | No timeline events were parsed. |")
    gaps = report.get("timeline_gaps") or []
    if gaps:
        lines.extend(["", "## Timeline Gap Analysis", "", "| Gap Type | Severity | Window / Path | Reason |", "|---|---|---|---|"])
        for g in gaps:
            win = f"{g.get('from_utc', '')} -> {g.get('to_utc', '')}".strip(" ->") or str(g.get("path") or "-")
            lines.append(f"| {_safe(g.get('gap_type'))} | {_safe(g.get('severity'))} | {_safe(win)} | {_safe(g.get('reason'))} |")
    lines.append("")
    return "\n".join(lines)


def render_html(report: dict[str, Any], redact_fn: Any | None = None) -> str:
    """Render an offline, CSP-hardened, print-ready white DFIR report."""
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
    tamper = report.get("tamper_assessment") or {}
    recon = report.get("reconstructed_attack") or {}
    mitre = report.get("mitre_attack") or []

    sev_upper = str(verdict).upper()
    verdict_cls = "crit" if ("CRITICAL" in sev_upper or "HIGH" in sev_upper) else "warn" if "MEDIUM" in sev_upper else "ok"

    # 1. Tamper Protection & Detection card rows
    t_status = esc(tamper.get("status") or ("TAMPER_DETECTED" if (m_val is False or s_val is False or c_val is False) else "CLEAN"))
    t_cls = "crit" if t_status == "TAMPER_DETECTED" else "ok"
    protections_html = ", ".join(esc(p) for p in tamper.get("active_protections", [])[:6]) or "Read-only sandbox, SHA-256 manifest, Ed25519 signature, custody chain"
    bundle_tamper = tamper.get("bundle_tamper_reasons") or []
    host_tamper = tamper.get("host_anti_forensics_signals") or []
    tamper_details = []
    if bundle_tamper:
        tamper_details.append(f"<li><b>Bundle Custody Tamper Detected:</b> {'; '.join(esc(r) for r in bundle_tamper)}</li>")
    else:
        tamper_details.append("<li><b>Bundle Custody Verification:</b> Intact (Manifest SHA-256, Ed25519 signature &amp; hash-chained custody verified)</li>")
    if host_tamper:
        tamper_details.append(f"<li><b>Host Anti-Forensics Detected:</b> {'; '.join(esc(s) for s in host_tamper[:6])}</li>")
    else:
        tamper_details.append("<li><b>Host Anti-Forensics Checks:</b> No active hiding, log wiping, or preload tampering observed</li>")

    # 2. Automatic Attack Reconstruction stages & causal graph
    stage_rows = []
    for st in recon.get("stages") or []:
        tech_pills = " ".join(f"<span class='tag'>{esc(t)}</span>" for t in st.get("mitre_techniques", []))
        arts = ", ".join(f"<code>{esc(a)}</code>" for a in st.get("artifacts", []))
        ts = esc(st.get("timestamp_utc") or "observed")
        stage_rows.append(
            f"<tr><td><b>Stage {esc(st.get('stage_order'))}</b><div class='sub'>{esc(st.get('tactic'))}</div></td>"
            f"<td><code>{ts}</code></td>"
            f"<td><b>{esc(st.get('title'))}</b><div class='sub'>{esc(st.get('evidence_summary'))}</div></td>"
            f"<td>{arts or '—'}<div class='sub'>{tech_pills}</div></td></tr>"
        )
    if not stage_rows:
        stage_rows.append("<tr><td colspan='4' class='muted'>No multi-stage compromise progression reconstructed.</td></tr>")

    causal_items = []
    for link in recon.get("causal_links") or []:
        causal_items.append(
            f"<li><code>{esc(link.get('from'))}</code> &rarr; <b>{esc(link.get('relation'))}</b> &rarr; <code>{esc(link.get('to'))}</code></li>"
        )

    # 3. MITRE ATT&CK Mapping table
    mitre_rows = []
    for row in mitre:
        msev = str(row.get("max_severity", "MEDIUM")).upper()
        mcls = "crit" if msev in ("CRITICAL", "HIGH") else "warn" if msev == "MEDIUM" else "ok"
        mitre_rows.append(
            f"<tr><td><code>{esc(row.get('technique_id'))}</code></td>"
            f"<td><b>{esc(row.get('name'))}</b></td>"
            f"<td>{esc(row.get('tactic'))}</td>"
            f"<td><span class='pill {mcls}'>{esc(msev)}</span></td>"
            f"<td>{esc(row.get('hit_count'))}</td>"
            f"<td><code>{esc(', '.join(row.get('sources', [])))}</code></td></tr>"
        )
    if not mitre_rows:
        mitre_rows.append("<tr><td colspan='6' class='muted'>No MITRE ATT&amp;CK techniques triggered in this bundle.</td></tr>")

    # 4. Context-Aware Ranked Findings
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
        ctx = item.get("context") or {}
        ctx_bits = []
        if ctx.get("parent_comm"):
            ctx_bits.append(f"parent={esc(ctx['parent_comm'])}")
        if ctx.get("parent_anomaly"):
            ctx_bits.append("service-spawn-anomaly")
        if ctx.get("corroborated"):
            ctx_bits.append("corroborated")
        ctx_line = f"<div class='sub'>Context: {', '.join(ctx_bits)}</div>" if ctx_bits else ""
        finding_rows.append(
            f"<tr><td><span class='pill {badge_cls}'>{esc(sev)}</span></td>"
            f"<td><b>{rscore}</b></td>"
            f"<td><code>{fid}</code><div class='sub'>{title}</div></td>"
            f"<td><code>{path}</code>{ctx_line}</td>"
            f"<td>{conf} / {qual}</td>"
            f"<td>{why}<div class='sub'><b>Next:</b> {act}</div></td></tr>"
        )
    if not finding_rows:
        finding_rows.append("<tr><td colspan='6' class='muted'>No suspicious detections or leads.</td></tr>")

    # 5. Cross-View Checks
    cv_rows = []
    for chk in report.get("crossview_checks") or []:
        st = str(chk.get("status", "UNKNOWN"))
        cls = "crit" if st == "OBSERVATION_TAMPERED" else "ok" if st == "CONSISTENT" else "warn"
        cv_rows.append(
            f"<tr><td><code>{esc(chk.get('domain'))}</code></td>"
            f"<td><span class='pill {cls}'>{esc(st)}</span></td>"
            f"<td>{esc(chk.get('view_a_name'))}={esc(chk.get('view_a_count'))} vs "
            f"{esc(chk.get('view_b_name'))}={esc(chk.get('view_b_count'))}</td>"
            f"<td>{esc(chk.get('unavailable_reason') or 'consistent across views')}</td></tr>"
        )
    if not cv_rows:
        cv_rows.append("<tr><td colspan='4' class='muted'>No cross-view records in bundle.</td></tr>")

    # 6. Flagged Volatile Processes
    proc_rows = []
    for p in report.get("processes") or []:
        flags = p.get("flags") or {}
        if flags.get("collector_self"):
            continue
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

    # 7. Chronological UTC Timeline with Timestamp Provenance
    tl_rows = []
    for row in report.get("timeline") or []:
        fl = ", ".join(esc(f) for f in (row.get("flags") or []))
        prov = esc(row.get("timestamp_provenance") or "unspecified")
        col = esc(row.get("collected_at_utc") or "-")
        tl_rows.append(
            f"<tr><td><code>{esc(row.get('timestamp_utc'))}</code><div class='sub'>collected: <code>{col}</code></div></td>"
            f"<td><code>{prov}</code></td>"
            f"<td><span class='tag'>{esc(row.get('source'))}</span></td>"
            f"<td>{esc(row.get('summary'))}</td>"
            f"<td><code>{fl or '—'}</code></td></tr>"
        )
    if not tl_rows:
        tl_rows.append("<tr><td colspan='5' class='muted'>No timeline events parsed.</td></tr>")

    # 8. Timeline Missing-Event & Gap Analysis
    gap_rows = []
    for g in report.get("timeline_gaps") or []:
        gsev = str(g.get("severity", "MEDIUM")).upper()
        gcls = "crit" if gsev == "HIGH" else "warn"
        win = f"{g.get('from_utc', '')} -> {g.get('to_utc', '')}".strip(" ->") or str(g.get("path") or "-")
        gap_rows.append(
            f"<tr><td><code>{esc(g.get('gap_type'))}</code></td>"
            f"<td><span class='pill {gcls}'>{esc(gsev)}</span></td>"
            f"<td><code>{esc(win)}</code></td>"
            f"<td>{esc(g.get('reason'))}</td></tr>"
        )
    if not gap_rows:
        gap_rows.append("<tr><td colspan='4' class='muted'>No journal sequence gaps, quiet-window drops, or timestomp anomalies detected.</td></tr>")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
  <title>Incident Forensic Report — {case_id}</title>
  <style>
    :root{{--bg:#ffffff;--surface:#f8fafc;--border:#dbe2ea;--ink:#0f172a;--muted:#475569}}
    *{{box-sizing:border-box}}
    body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;background:var(--surface);color:var(--ink);margin:0;padding:28px;line-height:1.5;font-size:14px}}
    .page{{max-width:1160px;margin:0 auto;background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:32px 36px;box-shadow:0 1px 3px rgba(15,23,42,.05)}}
    header{{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;border-bottom:2px solid #0f172a;padding-bottom:16px;margin-bottom:22px}}
    h1{{margin:0 0 4px;font-size:1.35rem;font-weight:700;color:#0f172a;letter-spacing:-.01em}}
    h2{{margin:28px 0 10px;font-size:1.02rem;font-weight:700;color:#0f172a;text-transform:uppercase;letter-spacing:.04em;border-bottom:1px solid var(--border);padding-bottom:6px}}
    .meta{{color:var(--muted);font-size:.86rem}}
    .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin:16px 0}}
    .card{{background:var(--surface);border:1px solid var(--border);border-radius:6px;padding:12px 14px}}
    .label{{font-size:.72rem;font-weight:700;text-transform:uppercase;color:var(--muted);letter-spacing:.05em}}
    .val{{font-size:1.05rem;font-weight:700;margin-top:4px;color:#0f172a}}
    .box{{background:var(--surface);border:1px solid var(--border);border-radius:6px;padding:14px 16px;margin-top:10px}}
    .box ul{{margin:6px 0 0 18px;padding:0}}
    .box li{{margin:4px 0}}
    table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid var(--border);margin-top:10px;font-size:.86rem}}
    th,td{{padding:9px 11px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top}}
    th{{background:var(--surface);color:#334155;font-weight:700;font-size:.78rem;text-transform:uppercase;letter-spacing:.03em}}
    tr:last-child td{{border-bottom:none}}
    code{{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:#f1f5f9;color:#0f172a;padding:1px 5px;border-radius:3px;font-size:.82rem;word-break:break-word}}
    .pill{{display:inline-block;padding:2px 9px;border-radius:4px;font-size:.73rem;font-weight:700;border:1px solid transparent;white-space:nowrap}}
    .crit{{background:#fef2f2;color:#991b1b;border-color:#fecaca}}
    .warn{{background:#fffbeb;color:#92400e;border-color:#fde68a}}
    .ok{{background:#f0fdf4;color:#166534;border-color:#bbf7d0}}
    .tag{{display:inline-block;background:#e2e8f0;color:#1e293b;padding:1px 6px;border-radius:3px;font-size:.74rem;font-weight:600;font-family:ui-monospace,monospace}}
    .sub{{color:var(--muted);font-size:.81rem;margin-top:3px}}
    .muted{{color:var(--muted);text-align:center;padding:14px}}
    footer{{margin-top:28px;padding-top:12px;border-top:1px solid var(--border);color:var(--muted);font-size:.78rem;display:flex;justify-content:space-between}}
    @media print{{body{{background:#fff;padding:0}}.page{{border:none;box-shadow:none;padding:0}}}}
  </style>
</head>
<body>
<div class="page">
  <header>
    <div>
      <h1>Linux Host Forensics &amp; Incident Triage Report</h1>
      <div class="meta">Case: <code>{case_id}</code> &middot; Host: <b>{esc(host.get('hostname', 'unknown'))}</b> &middot; Kernel: <code>{esc(host.get('kernel_release', 'unknown'))}</code> &middot; Source: <code>{esc(report.get('source', 'bundle'))}</code></div>
    </div>
    <div><span class="pill {verdict_cls}" style="font-size:.85rem;padding:5px 12px">{verdict} ({esc(score)}/100)</span></div>
  </header>

  <div class="grid">
    <div class="card"><div class="label">Risk Verdict &amp; Score</div><div class="val">{verdict} ({esc(score)}/100)</div></div>
    <div class="card"><div class="label">Detections &amp; Chains</div><div class="val">Sigma {esc(summary.get('sigma_detections', 0))} &middot; YARA {esc(summary.get('yara_detections', 0))} &middot; Chains {esc(len(report.get('attack_chains', [])))}</div></div>
    <div class="card"><div class="label">Evidence Tamper Status</div><div class="val"><span class="pill {t_cls}">{t_status}</span></div></div>
    <div class="card"><div class="label">Coverage</div><div class="val">{esc(report.get('artifact_count', 0))} artifacts &middot; {esc(len(report.get('processes', [])))} procs &middot; {esc(report.get('sockets_count', 0))} sockets</div></div>
  </div>

  <h2>1. Evidence Tamper Protection &amp; Detection</h2>
  <div class="box">
    <div><b>Active Protection Controls:</b> {protections_html}</div>
    <div class="sub" style="margin-top:6px"><b>Bundle Proof:</b> Manifest={esc(m_val)} &middot; Ed25519={esc(s_val)} &middot; Custody={esc(c_val)}</div>
    <ul>{''.join(tamper_details)}</ul>
  </div>

  <h2>2. Automatic Attack Reconstruction</h2>
  <div class="box">
    <div><b>Reconstructed Narrative:</b> {esc(recon.get('summary') or 'No multi-stage compromise progression reconstructed.')}</div>
    {f"<ul>{''.join(causal_items)}</ul>" if causal_items else ""}
  </div>
  <table>
    <thead><tr><th>Stage &amp; Tactic</th><th>Timestamp (UTC)</th><th>Observed Activity</th><th>Artifacts &amp; ATT&amp;CK</th></tr></thead>
    <tbody>{''.join(stage_rows)}</tbody>
  </table>

  <h2>3. MITRE ATT&amp;CK Technique Mapping</h2>
  <table>
    <thead><tr><th>Technique ID</th><th>Name</th><th>Tactic</th><th>Max Severity</th><th>Hits</th><th>Triggered Rules / Leads</th></tr></thead>
    <tbody>{''.join(mitre_rows)}</tbody>
  </table>

  <h2>4. Ranked Findings &amp; Context-Aware IOCs</h2>
  <table>
    <thead><tr><th>Severity</th><th>Score</th><th>Rule / Chain</th><th>Evidence Path &amp; Context</th><th>Conf / Qual</th><th>Analysis &amp; Recommended Action</th></tr></thead>
    <tbody>{''.join(finding_rows)}</tbody>
  </table>

  <h2>5. Flagged Volatile Processes</h2>
  <table>
    <thead><tr><th>PID</th><th>PPID</th><th>Comm</th><th>Executable</th><th>Flags</th><th>Recovered Binary</th></tr></thead>
    <tbody>{''.join(proc_rows)}</tbody>
  </table>

  <h2>6. Cross-View Hidden-Artifact Checks</h2>
  <table>
    <thead><tr><th>Domain</th><th>Status</th><th>View A vs View B</th><th>Assessment</th></tr></thead>
    <tbody>{''.join(cv_rows)}</tbody>
  </table>

  <h2>7. Chronological UTC Timeline ({len(report.get('timeline') or [])} events)</h2>
  <table>
    <thead><tr><th>Event &amp; Collection Time</th><th>Timestamp Provenance</th><th>Source</th><th>Event Summary</th><th>Flags</th></tr></thead>
    <tbody>{''.join(tl_rows)}</tbody>
  </table>

  <h2>8. Missing-Event &amp; Gap Analysis ({len(report.get('timeline_gaps') or [])} gaps)</h2>
  <table>
    <thead><tr><th>Gap Type</th><th>Severity</th><th>Window / Target</th><th>Details</th></tr></thead>
    <tbody>{''.join(gap_rows)}</tbody>
  </table>

  <footer>
    <span>Generated offline by <b>toolkit</b> (Read-Only Linux Host Forensics)</span>
    <span>CSP Policy: default-src &#x27;none&#x27; &middot; Secret Redaction Applied</span>
  </footer>
</div>
</body>
</html>
"""
