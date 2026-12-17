"""60-second executive triage view with Risk Score ranker and correlated attack chains."""

from __future__ import annotations

from typing import Any


def render(report: dict[str, Any]) -> list[str]:
    summary = report.get("summary", {})
    integrity = report.get("integrity", {})
    manifest = integrity.get("manifest", {})
    custody = integrity.get("custody", {})
    signature = manifest.get("signature", {})
    host_info = report.get("host_info") or {}

    m_state = "valid" if manifest.get("valid") is True else "invalid" if manifest.get("valid") is False else "not present"
    s_state = "valid" if signature.get("valid") is True else "invalid" if signature.get("valid") is False else "not checked"
    c_state = "valid" if custody.get("valid") is True else "invalid" if custody.get("valid") is False else "not present"

    verdict = report.get("overall_verdict") or ("HIGH RISK" if report.get("findings") else "CLEAN / LOW RISK")
    score = report.get("overall_risk_score")
    score_txt = f"{score}/100" if isinstance(score, int) else ("0/100" if not report.get("findings") else "N/A")

    lines: list[str] = [
        f"VERDICT: {verdict} (Risk Score: {score_txt})",
        "-" * 72,
        f"Case: {report.get('case_id', 'unknown')}  |  Host: {host_info.get('hostname', 'unknown')} ({host_info.get('kernel_release', 'unknown')})",
        f"Artifacts parsed: {report.get('artifact_count', 0)}  |  Processes: {len(report.get('processes', []))}  |  Sockets: {report.get('sockets_count', 0)}",
        f"Detections: Sigma {summary.get('sigma_detections', 0)} | YARA {summary.get('yara_detections', 0)} | Chains {len(report.get('attack_chains', []))} | Corr {summary.get('correlation_leads', 0)}",
        f"Integrity: Manifest={m_state} | Ed25519={s_state} | Custody={c_state}",
    ]
    if report.get("muted_by_allowlist"):
        lines.append(f"Allowlist: {report['muted_by_allowlist']} benign item(s) muted")

    chains = report.get("attack_chains", [])
    if chains:
        lines.extend(["", "CORRELATED ATTACK CHAINS", "-" * 72])
        for ch in chains:
            lines.append(f"  [!] {ch.get('id')}: {ch.get('title')} (sev={ch.get('severity')}, conf={ch.get('confidence')})")
            lines.append(f"      Target: {ch.get('path')}")

    recon = report.get("reconstructed_attack") or {}
    if recon.get("stages"):
        lines.extend(["", f"RECONSTRUCTED ATTACK SEQUENCE ({recon.get('stage_count', 0)} stages)", "-" * 72])
        for st in recon["stages"]:
            ts = f"[{st['timestamp_utc']}] " if st.get("timestamp_utc") else ""
            lines.append(f"  Stage {st['stage_order']} ({st['tactic']}): {ts}{st['title']}")
            lines.append(f"      Evidence: {st.get('evidence_summary')}")
        if recon.get("causal_links"):
            for lk in recon["causal_links"][:4]:
                lines.append(f"      Causal: {lk['from']} --[{lk['relation']}]--> {lk['to']}")

    mitre = report.get("mitre_attack") or []
    if mitre:
        lines.extend(["", f"MITRE ATT&CK MAPPING ({len(mitre)} techniques)", "-" * 72])
        for row in mitre[:8]:
            lines.append(f"  [{row['max_severity']}] {row['technique_id']:<10} {row['tactic']:<20} {row['name']} ({', '.join(row['sources'])})")

    top_5 = report.get("top_5") or report.get("ranked_findings") or report.get("findings") or []
    lines.extend(["", "TOP 5 THINGS TO LOOK AT", "-" * 72])
    if not top_5:
        lines.append("  [OK] No suspicious findings or tampering detected.")
    else:
        for idx, item in enumerate(top_5[:5], start=1):
            fid = item.get("id", item.get("type", "FINDING"))
            rscore = item.get("risk_score")
            score_lbl = f"Score {rscore}/100" if isinstance(rscore, int) else "Ranked"
            sev = item.get("severity", "INFO")
            conf = item.get("confidence", "-")
            qual = item.get("evidence_quality", "-")
            lines.append(f"  #{idx} [{sev} | {score_lbl} | Conf:{conf} | Qual:{qual}] {fid}")
            lines.append(f"     Title:  {item.get('title', item.get('path', 'Finding'))}")
            lines.append(f"     Target: {item.get('display_path') or item.get('artifact_path') or item.get('path') or 'n/a'}")
            if item.get("why_it_matters"):
                lines.append(f"     Why:    {item['why_it_matters']}")
            if item.get("recommended_action"):
                lines.append(f"     Action: {item['recommended_action']}")
            lines.append("")

    return lines
