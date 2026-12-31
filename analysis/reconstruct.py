"""Automatic attack reconstruction, MITRE ATT&CK aggregation, and dual-layer tamper assessment."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

MITRE_TECHNIQUES: dict[str, dict[str, str]] = {
    "T1071": {"name": "Application Layer Protocol", "tactic": "Command and Control"},
    "T1204": {"name": "User Execution", "tactic": "Execution"},
    "T1136.001": {"name": "Create Account: Local Account", "tactic": "Persistence"},
    "T1110.001": {"name": "Brute Force: Password Guessing", "tactic": "Credential Access"},
    "T1078": {"name": "Valid Accounts", "tactic": "Initial Access"},
    "T1548.001": {"name": "Abuse Elevation Control: Setuid and Setgid", "tactic": "Privilege Escalation"},
    "T1014": {"name": "Rootkit", "tactic": "Defense Evasion"},
    "T1036": {"name": "Masquerading", "tactic": "Defense Evasion"},
    "T1053.003": {"name": "Scheduled Task/Job: Cron", "tactic": "Persistence"},
    "T1059.004": {"name": "Command and Scripting Interpreter: Unix Shell", "tactic": "Execution"},
    "T1070.002": {"name": "Indicator Removal: Clear Linux or Mac System Logs", "tactic": "Defense Evasion"},
    "T1070.004": {"name": "Indicator Removal: File Deletion", "tactic": "Defense Evasion"},
    "T1070.006": {"name": "Indicator Removal: Timestomp", "tactic": "Defense Evasion"},
    "T1098.004": {"name": "Account Manipulation: SSH Authorized Keys", "tactic": "Persistence"},
    "T1105": {"name": "Ingress Tool Transfer", "tactic": "Command and Control"},
    "T1505.003": {"name": "Server Software Component: Web Shell", "tactic": "Persistence"},
    "T1543.002": {"name": "Create or Modify System Process: Systemd Service", "tactic": "Persistence"},
    "T1548": {"name": "Abuse Elevation Control Mechanism", "tactic": "Privilege Escalation"},
    "T1554": {"name": "Compromise Host Software Binary", "tactic": "Persistence"},
    "T1562.003": {"name": "Impair Defenses: Impair Command History Logging", "tactic": "Defense Evasion"},
    "T1565.001": {"name": "Data Manipulation: Stored Data Manipulation", "tactic": "Impact"},
    "T1571": {"name": "Non-Standard Port", "tactic": "Command and Control"},
    "T1574.006": {"name": "Hijack Execution Flow: Dynamic Linker Hijacking", "tactic": "Defense Evasion"},
    "T1584.002": {"name": "Compromise Infrastructure: DNS Server", "tactic": "Resource Development"},
    "T1611": {"name": "Escape to Host", "tactic": "Privilege Escalation"},
    "T1620": {"name": "Reflective Code Loading", "tactic": "Defense Evasion"},
}

_TECH_RE = re.compile(r"attack\.(t[0-9]{4}(?:\.[0-9]{3})?)", re.IGNORECASE)
_SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def load_attack_stix(stix_path: str | Path) -> dict[str, Any]:
    """Ingest official MITRE ATT&CK STIX 2.1 JSON (enterprise-attack.json) into MITRE_TECHNIQUES."""
    data = json.loads(Path(stix_path).read_text(encoding="utf-8"))
    objects = data.get("objects") or []
    loaded_total = 0
    linux_count = 0
    tactics: set[str] = set()
    for obj in objects:
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ext_id = None
        for ref in obj.get("external_references") or []:
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                ext_id = str(ref["external_id"]).upper()
                break
        if not ext_id:
            continue
        phases = [
            p.get("phase_name", "").replace("-", " ").title()
            for p in obj.get("kill_chain_phases") or []
            if p.get("kill_chain_name") == "mitre-attack"
        ]
        tactic_str = phases[0] if phases else "Unknown"
        tactics.update(phases)
        platforms = obj.get("x_mitre_platforms") or []
        is_linux = "Linux" in platforms
        if is_linux:
            linux_count += 1
        MITRE_TECHNIQUES[ext_id] = {
            "name": str(obj.get("name") or ext_id),
            "tactic": tactic_str,
            "stix_id": str(obj.get("id") or ""),
            "platforms": platforms,
        }
        loaded_total += 1
    return {
        "stix_bundle_id": data.get("id"),
        "techniques_loaded": loaded_total,
        "linux_techniques_count": linux_count,
        "tactics_count": len(tactics),
        "tactics": sorted(tactics),
    }


def extract_technique_ids(tags: list[str] | None) -> list[str]:
    out: set[str] = set()
    for tag in tags or []:
        m = _TECH_RE.fullmatch(str(tag).strip())
        if m:
            out.add(m.group(1).upper())
    return sorted(out)


def build_mitre_matrix(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Aggregate MITRE ATT&CK techniques across all Sigma, YARA, stealth, and chain findings."""
    bucket: dict[str, dict[str, Any]] = {}
    for item in findings:
        fid = str(item.get("id") or item.get("type") or "FINDING")
        sev = str(item.get("severity") or "MEDIUM").upper()
        for tid in extract_technique_ids(item.get("tags")):
            meta = MITRE_TECHNIQUES.get(tid, {"name": f"MITRE {tid}", "tactic": "Multi-Tactic"})
            row = bucket.setdefault(
                tid,
                {
                    "technique_id": tid,
                    "name": meta["name"],
                    "tactic": meta["tactic"],
                    "hit_count": 0,
                    "sources": set(),
                    "max_severity": sev,
                },
            )
            row["hit_count"] += 1
            row["sources"].add(fid)
            if _SEV_ORDER.get(sev, 0) > _SEV_ORDER.get(row["max_severity"], 0):
                row["max_severity"] = sev

    matrix: list[dict[str, Any]] = []
    for tid in sorted(bucket):
        entry = dict(bucket[tid])
        entry["sources"] = sorted(entry["sources"])
        matrix.append(entry)
    return matrix


def reconstruct_attack(
    processes: list[dict[str, Any]],
    extra: dict[str, Any],
    ranked_findings: list[dict[str, Any]],
    timeline: list[dict[str, Any]],
) -> dict[str, Any]:
    """
    Reconstruct an ordered kill-chain sequence and causal artifact graph dynamically
    from observed volatile processes, sockets, persistence, cross-view, and stealth records.
    """
    non_self = [p for p in processes if not (p.get("flags") or {}).get("collector_self")]
    proc_by_pid = {p.get("pid"): p for p in non_self if isinstance(p.get("pid"), int)}
    proc_ts: dict[str, str] = {}
    for row in timeline:
        if row.get("source") == "volatile_process" and row.get("summary"):
            m = re.match(r"PID\s+(\d+)", str(row["summary"]))
            if m:
                proc_ts[m.group(1)] = str(row.get("timestamp_utc") or "")

    stealth_items = extra.get("stealth_items", [])
    pers_items = extra.get("persistence_items", [])
    crossview = extra.get("crossview", [])
    sockets = extra.get("sockets", [])
    log_items = extra.get("log_items", [])
    auth_events = extra.get("auth_events", [])
    audit_events = extra.get("audit_events", [])

    def _is_susp_audit(ev: dict[str, Any]) -> bool:
        hay = " ".join(
            str(ev.get(k) or "") for k in ("exe_path", "cmdline", "comm", "audit_key", "key", "line")
        ).lower()
        return any(
            tok in hay
            for tok in (
                "/tmp/", "/var/tmp/", "/dev/shm/", "/dev/tcp", "base64",
                "chmod", "ld.so.preload", "histfile=/dev/null", "auditctl",
                "susp_activity", "eval-exec", "nc -e", "python -c",
            )
        )

    susp_audit = [ev for ev in audit_events if _is_susp_audit(ev)]
    # Keep all parsed auditd observations visible to the investigation output,
    # while separately classifying only the heuristic subset as suspicious.
    # This prevents ordinary watched-file activity from being mislabeled as an attack.
    auditd_observations = [
        {
            "timestamp_utc": ev.get("timestamp_utc"),
            "timestamp_provenance": "auditd_msg_epoch",
            "audit_serial": ev.get("audit_serial"),
            "event_type": ev.get("event_type"),
            "record_types": ev.get("record_types", []),
            "audit_key": ev.get("audit_key"),
            "pid": ev.get("pid"),
            "ppid": ev.get("ppid"),
            "uid": ev.get("uid"),
            "auid": ev.get("auid"),
            "comm": ev.get("comm"),
            "exe_path": ev.get("exe_path"),
            "file_path": ev.get("file_path"),
            "syscall": ev.get("syscall"),
            "success": ev.get("success"),
            "cmdline": ev.get("cmdline"),
            "source_artifact": ev.get("source_artifact") or ev.get("path"),
            "classification": "SUSPICIOUS_INDICATOR" if _is_susp_audit(ev) else "OBSERVED_UNCLASSIFIED",
        }
        for ev in sorted(
            audit_events,
            key=lambda item: (str(item.get("timestamp_utc") or ""), int(item.get("audit_serial") or 0)),
        )
    ][-1000:]

    susp_procs = sorted(
        (
            p for p in non_self
            if (p.get("flags") or {}).get("exe_deleted")
            or (p.get("flags") or {}).get("exe_memfd")
            or (p.get("flags") or {}).get("exec_from_tmp_or_shm")
            or (p.get("flags") or {}).get("env_ld_preload")
            or (p.get("flags") or {}).get("env_hist_evasion")
            or int((p.get("flags") or {}).get("anon_rwx_count") or 0) > 0
        ),
        key=lambda p: (
            int(bool((p.get("flags") or {}).get("exe_deleted"))),
            int(bool((p.get("flags") or {}).get("exe_memfd"))),
            int(bool((p.get("flags") or {}).get("exec_from_tmp_or_shm"))),
            int(bool((p.get("flags") or {}).get("env_ld_preload") or (p.get("flags") or {}).get("env_hist_evasion"))),
            int((p.get("flags") or {}).get("anon_rwx_count") or 0),
        ),
        reverse=True,
    )

    stages: list[dict[str, Any]] = []
    causal_links: list[dict[str, str]] = []

    # Stage 1: Initial Access / Auth Failures & Login / Web Shell / Forced SSH
    webshells = [s for s in stealth_items if s.get("category") == "webshell"]
    ssh_forced = [p for p in pers_items if p.get("forced_command")]
    auth_alerts = [
        f for f in ranked_findings
        if str(f.get("id", "")) in ("HOST-LOGIN-AFTER-FAILURES", "HOST-BRUTE-FORCE")
    ]
    accepted_auth = [
        e for e in auth_events
        if any(tok in str(e.get("line", "")) for tok in ("Accepted ", "session opened", "COMMAND="))
    ]
    audit_auth = [
        e for e in audit_events
        if str(e.get("event_type", "")).upper() in ("USER_LOGIN", "USER_AUTH", "USER_START")
    ]
    service_parents = {"nginx", "apache2", "httpd", "php-fpm", "sshd", "cron"}
    anomalous_spawns = []
    for p in susp_procs:
        parent = proc_by_pid.get(p.get("ppid"))
        if parent and str(parent.get("comm", "")).lower() in service_parents:
            anomalous_spawns.append((parent, p))
            causal_links.append({
                "from": f"{parent.get('comm')} (pid={parent.get('pid')})",
                "relation": "spawned_untrusted_child",
                "to": f"{p.get('exe_path') or p.get('comm')} (pid={p.get('pid')})",
            })

    if webshells or ssh_forced or anomalous_spawns or auth_alerts or accepted_auth or audit_auth:
        artifacts = (
            [str(w.get("path")) for w in webshells]
            + [str(s.get("path")) for s in ssh_forced]
            + [str(a.get("title") or a.get("path")) for a in auth_alerts]
        )
        if accepted_auth and not auth_alerts:
            artifacts.append(str(accepted_auth[-1].get("line", ""))[:90])
        if audit_auth:
            artifacts.append(f"auditd:{audit_auth[-1].get('event_type')} serial={audit_auth[-1].get('audit_serial')}")
        artifacts += [f"parent={par.get('comm')}->pid={ch.get('pid')}" for par, ch in anomalous_spawns]
        auth_ts = (
            str(accepted_auth[-1].get("timestamp_utc")) if accepted_auth
            else (str(audit_auth[-1].get("timestamp_utc")) if audit_auth
                  else (str(auth_events[0].get("timestamp_utc")) if auth_events else ""))
        )
        ts_val = (
            proc_ts.get(str(anomalous_spawns[0][1]["pid"])) if anomalous_spawns
            else (auth_ts or (timeline[0].get("timestamp_utc") if timeline else ""))
        )
        stages.append({
            "stage_order": 1,
            "tactic": "Initial Access",
            "title": "Authentication Compromise / Service Entry / Forced SSH",
            "timestamp_utc": ts_val,
            "actor": anomalous_spawns[0][0].get("comm") if anomalous_spawns else ("auth/ssh" if (auth_alerts or accepted_auth or audit_auth or ssh_forced) else "web"),
            "artifacts": artifacts[:5],
            "mitre_techniques": sorted({
                t for t in (["T1505.003"] if webshells else [])
                + (["T1098.004"] if ssh_forced else [])
                + (["T1059.004"] if anomalous_spawns else [])
                + (["T1110.001", "T1078"] if (auth_alerts or accepted_auth or audit_auth) else [])
            }),
            "evidence_summary": f"{len(auth_alerts)} auth alert(s), {len(accepted_auth)} login/session event(s), {len(audit_auth)} auditd auth event(s), {len(webshells)} webshell(s), {len(ssh_forced)} forced SSH key(s), {len(anomalous_spawns)} unexpected service spawn(s).",
        })

    # Rank recovered_artifact_path and deleted/memfd/tmp binaries ahead of generic RWX mappings,
    # and include matching suspicious auditd EXECVE/SYSCALL records.
    implant_procs = [
        p for p in susp_procs
        if (p.get("flags") or {}).get("exe_deleted")
        or (p.get("flags") or {}).get("exe_memfd")
        or (p.get("flags") or {}).get("exec_from_tmp_or_shm")
        or int((p.get("flags") or {}).get("anon_rwx_count") or 0) > 0
    ]
    if implant_procs or susp_audit:
        first_p = implant_procs[0] if implant_procs else None
        for p in implant_procs[:3]:
            if p.get("recovered_artifact_path"):
                causal_links.append({
                    "from": f"pid={p.get('pid')} ({p.get('exe_path') or p.get('comm')})",
                    "relation": "recovered_elf_payload",
                    "to": str(p.get("recovered_artifact_path")),
                })
        for ev in susp_audit[:3]:
            causal_links.append({
                "from": f"auditd serial={ev.get('audit_serial')} ({ev.get('exe_path') or ev.get('comm') or 'exec'})",
                "relation": "audited_execution",
                "to": str(ev.get("cmdline") or ev.get("line", ""))[:120],
            })
        exec_artifacts = [f"pid={p.get('pid')} {p.get('exe_path') or p.get('comm')}" for p in implant_procs[:4]] + [
            f"auditd:serial={ev.get('audit_serial')} {ev.get('cmdline') or ev.get('exe_path') or ''}"[:80]
            for ev in susp_audit[:4]
        ]
        exec_ts = (
            proc_ts.get(str(first_p.get("pid")), "") if first_p
            else str(susp_audit[0].get("timestamp_utc") or "")
        )
        exec_actor = (
            f"uid={first_p.get('uid')} ({first_p.get('comm')})" if first_p
            else f"uid={susp_audit[0].get('uid', '?')} ({susp_audit[0].get('comm') or 'auditd'})"
        )
        stages.append({
            "stage_order": len(stages) + 1,
            "tactic": "Execution",
            "title": "Untrusted / Fileless / Audited Execution",
            "timestamp_utc": exec_ts,
            "actor": exec_actor,
            "artifacts": exec_artifacts[:6],
            "mitre_techniques": ["T1059.004", "T1070.004", "T1620"],
            "evidence_summary": f"{len(implant_procs)} suspicious live process(es) and {len(susp_audit)} suspicious auditd execution record(s).",
        })

    # Stage 3: Persistence & Host Software Compromise
    susp_pers = [p for p in pers_items if p.get("suspicious") or p.get("forced_command") or p.get("permissive_mode")]
    pkg_mismatches = [f for f in ranked_findings if f.get("type") == "PACKAGE_HASH_MISMATCH"]
    if susp_pers or pkg_mismatches:
        pers_tokens = {str(p.get("exe_path") or "").replace(" (deleted)", "") for p in susp_procs} | {str(p.get("comm") or "") for p in susp_procs}
        for item in susp_pers:
            content = str(item.get("content") or "")
            for tok in sorted(pers_tokens):
                if tok and len(tok) > 2 and tok in content:
                    causal_links.append({
                        "from": str(item.get("path")),
                        "relation": "persists_active_executable",
                        "to": tok,
                    })
                    break
        stages.append({
            "stage_order": len(stages) + 1,
            "tactic": "Persistence",
            "title": "System Persistence / Binary Replacement",
            # susp_pers is empty when only a package mismatch triggered this stage.
            "timestamp_utc": str((susp_pers[0].get("stat") or {}).get("mtime_utc") or "") if susp_pers else "",
            "actor": "root/cron/systemd",
            "artifacts": ([str(p.get("path")) for p in susp_pers] + [str(f.get("path")) for f in pkg_mismatches])[:5],
            "mitre_techniques": sorted({t for f in ranked_findings if "PERSIST" in str(f.get("id", "")).upper() or f.get("type") == "PACKAGE_HASH_MISMATCH" for t in extract_technique_ids(f.get("tags"))} or {"T1053.003", "T1543.002"}),
            "evidence_summary": f"{len(susp_pers)} suspicious persistence entry/entries and {len(pkg_mismatches)} package binary hash mismatch(es).",
        })

    # Stage 4: Defense Evasion & Anti-Forensics
    tampered_cv = [c for c in crossview if c.get("status") == "OBSERVATION_TAMPERED"]
    evasive_envs = [p for p in susp_procs if (p.get("flags") or {}).get("env_ld_preload") or (p.get("flags") or {}).get("env_hist_evasion")]
    hist_dns = [s for s in stealth_items if s.get("category") in ("shell_history", "dns_hijack")]
    zero_logs = [l for l in log_items if (l.get("meta") or {}).get("zero_byte_anomaly")]
    if tampered_cv or evasive_envs or hist_dns or zero_logs:
        for p in evasive_envs[:3]:
            ev_tags = []
            if (p.get("flags") or {}).get("env_ld_preload"):
                ev_tags.append("LD_PRELOAD")
            if (p.get("flags") or {}).get("env_hist_evasion"):
                ev_tags.append("HISTFILE=/dev/null")
            causal_links.append({
                "from": f"pid={p.get('pid')} ({p.get('comm')})",
                "relation": "active_evasion",
                "to": ", ".join(ev_tags),
            })
        stages.append({
            "stage_order": len(stages) + 1,
            "tactic": "Defense Evasion",
            "title": "Anti-Forensics, Preload Hiding & History/Log Suppression",
            "timestamp_utc": proc_ts.get(str(evasive_envs[0].get("pid")), "") if evasive_envs else "",
            "actor": evasive_envs[0].get("comm") if evasive_envs else "host/evasion",
            "artifacts": ([f"crossview:{c.get('domain')}" for c in tampered_cv] + [f"pid={p.get('pid')}:environ" for p in evasive_envs] + [str(s.get("path")) for s in hist_dns] + [str(l.get("path")) for l in zero_logs])[:6],
            "mitre_techniques": sorted({t for t in (["T1014"] if tampered_cv else []) + ["T1574.006", "T1562.003"] + (["T1070.002"] if zero_logs else [])}),
            "evidence_summary": f"{len(tampered_cv)} cross-view tamper discrepancy, {len(evasive_envs)} evasive process env(s), {len(hist_dns)} history/DNS override(s).",
        })

    # Stage 5: C2 / External Network / Container Escape
    outbound = [
        s for s in sockets
        if str(s.get("remote_addr", "")) not in ("", "0.0.0.0", "::", "127.0.0.1", "::1")
        and int(s.get("remote_port") or 0) > 0
    ]
    esc = [s for s in stealth_items if s.get("category") == "container_escape"]
    if (outbound and susp_procs) or esc:
        if outbound and susp_procs:
            causal_links.append({
                "from": f"pid={susp_procs[0].get('pid')} ({susp_procs[0].get('comm')})",
                "relation": "network_corroborated_host",
                "to": f"{outbound[0].get('remote_addr')}:{outbound[0].get('remote_port')}",
            })
        stages.append({
            "stage_order": len(stages) + 1,
            "tactic": "Command & Control / Impact",
            "title": "External Socket Activity / Container Escape Exposure",
            "timestamp_utc": "",
            "actor": susp_procs[0].get("comm") if susp_procs else "network",
            "artifacts": ([f"{s.get('protocol')}:{s.get('remote_addr')}:{s.get('remote_port')}" for s in outbound[:3]] + [str(e.get("path")) for e in esc]),
            "mitre_techniques": (["T1571"] if outbound else []) + (["T1611"] if esc else []),
            "evidence_summary": f"{len(outbound)} active remote socket connection(s), {len(esc)} container escape exposure(s).",
        })

    if not stages:
        summary = "No multi-stage attack progression reconstructed from collected evidence."
    elif len(stages) == 1:
        summary = f"Single-stage suspicious indicator observed: {stages[0]['title']} ({stages[0]['tactic']})."
    else:
        summary = " -> ".join(f"{s['tactic']} ({s['title']})" for s in stages)

    return {
        "stage_count": len(stages),
        "summary": summary,
        "stages": stages,
        "causal_links": causal_links,
        "auditd_activity": {
            "event_count": len(audit_events),
            "suspicious_indicator_count": len(susp_audit),
            "unclassified_observation_count": len(audit_events) - len(susp_audit),
            "observations": auditd_observations,
        },
    }


def assess_tampering(
    integrity: dict[str, Any],
    extra: dict[str, Any],
    processes: list[dict[str, Any]],
) -> dict[str, Any]:
    """Summarize both Evidence Tamper Protection controls and Active Tamper Detection signals."""
    manifest = integrity.get("manifest") or {}
    sig = manifest.get("signature") or {}
    custody = integrity.get("custody") or {}

    bundle_reasons: list[str] = []
    if manifest.get("valid") is False:
        bundle_reasons.extend(manifest.get("errors") or ["Manifest SHA-256 verification failed"])
    if sig.get("valid") is False:
        bundle_reasons.append(sig.get("error") or "Ed25519 signature verification failed")
    if custody.get("valid") is False:
        bundle_reasons.extend(custody.get("errors") or ["Custody hash chain verification failed"])

    host_signals: list[str] = []
    for chk in extra.get("crossview", []):
        if chk.get("status") == "OBSERVATION_TAMPERED":
            host_signals.append(f"Cross-view mismatch in {chk.get('domain')}")
    for l in extra.get("log_items", []):
        if (l.get("meta") or {}).get("zero_byte_anomaly"):
            host_signals.append(f"Truncated zero-byte log: {l.get('path')}")
    for s in extra.get("stealth_items", []):
        if s.get("category") in ("shell_history", "dns_hijack"):
            host_signals.append(f"{s.get('category')}: {s.get('path')}")
    for p in processes:
        flags = p.get("flags") or {}
        if flags.get("collector_self"):
            continue
        if flags.get("exe_deleted"):
            host_signals.append(f"Deleted running binary pid={p.get('pid')} ({p.get('exe_path')})")
        if flags.get("env_ld_preload"):
            host_signals.append(f"LD_PRELOAD set in pid={p.get('pid')} ({p.get('comm')})")

    host_info = extra.get("host_info") or {}
    sb = host_info.get("sandbox_capabilities") or {}
    active_protections = [
        "st_dev same-device write refusal",
        "O_NOATIME + O_NOFOLLOW zero-mutation reads",
        "RFC 8785 deterministic manifest + SHA-256",
        "Ed25519 detached signature (manifest.sig)",
        "Hash-chained custody.jsonl",
    ]
    if sb.get("no_new_privs"):
        active_protections.insert(0, "PR_SET_NO_NEW_PRIVS")
    if sb.get("seccomp_enforced"):
        active_protections.insert(1, "seccomp-bpf read-only filter")
    if sb.get("landlock_enforced"):
        active_protections.insert(2, f"Landlock LSM ABI v{sb.get('landlock_abi', '?')}")

    bundle_tampered = bool(bundle_reasons)
    host_tampered = bool(host_signals)
    return {
        "status": "TAMPER_DETECTED" if (bundle_tampered or host_tampered) else "CLEAN",
        "bundle_tamper_detected": bundle_tampered,
        "bundle_tamper_reasons": bundle_reasons,
        "host_anti_forensics_detected": host_tampered,
        "host_anti_forensics_signals": host_signals,
        "active_protections": active_protections,
    }
