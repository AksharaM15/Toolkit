"""Cross-domain attack correlation, stealth aggregation, allowlist filtering, and Risk Score (0-100) ranker."""

from __future__ import annotations

import fnmatch
import json
import tarfile
from pathlib import Path
from typing import Any

from .ioc_matcher import _extract_ips, is_ip_ignored, match_case_iocs
from .reconstruct import assess_tampering, build_mitre_matrix, extract_technique_ids, reconstruct_attack

_SEVERITY_WEIGHT = {"CRITICAL": 42, "HIGH": 32, "MEDIUM": 20, "LOW": 10, "INFO": 4}
_CONFIDENCE_WEIGHT = {"HIGH": 33, "MEDIUM": 20, "LOW": 8}
_QUALITY_WEIGHT = {
    "OBSERVATION_TAMPERED": 25,
    "CONSISTENT": 25,
    "PARTIAL": 15,
    "RACED": 10,
    "UNVERIFIED": 6,
}
_SEVERITY_SCORE_CAP = {"CRITICAL": 100, "HIGH": 94, "MEDIUM": 64, "LOW": 34, "INFO": 19}


def load_allowlist(allowlist_path: str | Path | None) -> dict[str, set[str]]:
    data: dict[str, Any] = {}
    if allowlist_path and Path(allowlist_path).is_file():
        data = json.loads(Path(allowlist_path).read_text(encoding="utf-8"))
    return {
        "ignored_paths": set(data.get("ignored_paths") or []),
        "ignored_comms": set(data.get("ignored_comms") or []),
        "ignored_ips": set(data.get("ignored_ips") or []),
        "ignored_rule_ids": set(data.get("ignored_rule_ids") or []),
    }


def _read_case_artifacts(case_path: Path) -> dict[str, Any]:
    """Read crossview, sockets, ledger, persistence, logs, and stealth artifacts safely."""
    out: dict[str, Any] = {
        "sockets": [],
        "crossview": [],
        "impact_ledger": [],
        "persistence_items": [],
        "log_items": [],
        "auth_events": [],
        "audit_events": [],
        "stealth_items": [],
        "host_info": {},
    }

    def ingest_file(rel: str, raw: bytes) -> None:
        text = raw.decode("utf-8", errors="replace")
        if rel == "volatile/host_info.json":
            try:
                out["host_info"] = json.loads(text)
            except json.JSONDecodeError:
                pass
        elif rel == "volatile/sockets.jsonl":
            for ln in text.splitlines():
                if ln.strip():
                    try:
                        out["sockets"].append(json.loads(ln))
                    except json.JSONDecodeError:
                        pass
        elif rel == "crossview/checks.jsonl":
            for ln in text.splitlines():
                if ln.strip():
                    try:
                        out["crossview"].append(json.loads(ln))
                    except json.JSONDecodeError:
                        pass
        elif rel == "ledger/impact_ledger.jsonl":
            for ln in text.splitlines():
                if ln.strip():
                    try:
                        out["impact_ledger"].append(json.loads(ln))
                    except json.JSONDecodeError:
                        pass
        elif rel == "persistence/persistence.json":
            try:
                out["persistence_items"].extend(json.loads(text).get("items", []))
            except json.JSONDecodeError:
                pass
        elif rel == "logs/logs_and_files.json":
            try:
                ldata = json.loads(text)
                out["log_items"].extend(ldata.get("logs", []))
                out["auth_events"].extend(ldata.get("auth_events", []))
                out["audit_events"].extend(ldata.get("audit_events", []))
            except json.JSONDecodeError:
                pass
        elif rel == "stealth/stealth.json":
            try:
                out["stealth_items"].extend(json.loads(text).get("items", []))
            except json.JSONDecodeError:
                pass

    if case_path.is_dir():
        root = case_path
        if (case_path / "artifacts").is_dir():
            root = case_path / "artifacts"
        for rel in (
            "volatile/host_info.json",
            "volatile/sockets.jsonl",
            "crossview/checks.jsonl",
            "ledger/impact_ledger.jsonl",
            "persistence/persistence.json",
            "logs/logs_and_files.json",
            "stealth/stealth.json",
        ):
            p = root / rel
            if p.is_file():
                ingest_file(rel, p.read_bytes())
    elif case_path.is_file() and case_path.suffix.lower() in (".tar", ".gz", ".tgz"):
        try:
            with tarfile.open(case_path, "r:*") as tf:
                for m in tf.getmembers():
                    if m.isfile():
                        name = m.name.lstrip("./")
                        if name in {
                            "volatile/host_info.json",
                            "volatile/sockets.jsonl",
                            "crossview/checks.jsonl",
                            "ledger/impact_ledger.jsonl",
                            "persistence/persistence.json",
                            "logs/logs_and_files.json",
                            "stealth/stealth.json",
                        }:
                            f = tf.extractfile(m)
                            if f is not None:
                                ingest_file(name, f.read(8 * 1024 * 1024))
        except tarfile.TarError:
            pass
    return out


def compute_risk_score(severity: str, confidence: str, evidence_quality: str) -> int:
    normalized_severity = severity.upper()
    sev = _SEVERITY_WEIGHT.get(normalized_severity, 10)
    conf = _CONFIDENCE_WEIGHT.get(confidence.upper(), 15)
    qual = _QUALITY_WEIGHT.get(evidence_quality.upper(), 10)
    return max(1, min(_SEVERITY_SCORE_CAP.get(normalized_severity, 64), sev + conf + qual))


def _explain_finding(fid: str, item: dict[str, Any]) -> tuple[str, str]:
    low = fid.lower()
    if "chain-proc-sock-persist" in low:
        return (
            "Corroborated active suspicious process linked with network socket and persistence hook.",
            "Isolate host network, dump process memory/binary, and remove persistence entry.",
        )
    if "chain-evasion-implant" in low:
        return (
            "Independent evasion evidence and suspicious executable activity were found together.",
            "Review the named process and corroborating evidence before treating this as a compromise.",
        )
    if "chain-auth-privesc" in low:
        return (
            "Unusual authentication or SSH persistence coincides with privilege-escalation signals.",
            "Rotate SSH keys/credentials and audit sudoers, SUID binaries, and recent UID changes.",
        )
    if "volatile" in low:
        return (
            "Process executing from memory (memfd/deleted) or staging directory (/tmp or /dev/shm).",
            "Inspect recovered ELF in recovered/, check parent PPID, and trace network sockets.",
        )
    if "env-stealth" in low or "stealth" in low:
        return (
            "Process environment or shell history shows evasion (LD_PRELOAD, HISTFILE=/dev/null, DNS/webshell).",
            "Review /proc/<pid>/environ, preload libraries, DNS overrides, and web root files.",
        )
    if "crossview" in low:
        return (
            "Kernel/userland views disagree, indicating an active hiding hook or rootkit.",
            "Capture external physical RAM (AVML/LiME) before rebooting and treat host output as tampered.",
        )
    if "yara" in low:
        return (
            "Collected artifact matched high-signal malware or downloader signature text.",
            "Open the referenced artifact path and verify whether the binary/script is authorized.",
        )
    return (
        str(item.get("title") or "Forensic indicator detected across collected host artifacts."),
        "Validate artifact path, hash, and timestamp against known-good baseline.",
    )


def build_attack_chains(
    processes: list[dict[str, Any]],
    extra: dict[str, Any],
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    chains: list[dict[str, Any]] = []
    non_self = [p for p in processes if not (p.get("flags") or {}).get("collector_self")]
    high_sig_procs = [
        p for p in non_self
        if (p.get("flags") or {}).get("exe_deleted")
        or (p.get("flags") or {}).get("exe_memfd")
        or (p.get("flags") or {}).get("exec_from_tmp_or_shm")
        or (p.get("flags") or {}).get("env_ld_preload")
    ]
    susp_procs = high_sig_procs + [
        p for p in non_self
        if p not in high_sig_procs and int((p.get("flags") or {}).get("anon_rwx_count") or 0) > 0
    ]
    non_loop_socks = [
        s for s in extra.get("sockets", [])
        if s.get("local_addr") not in ("127.0.0.1", "::1")
        or s.get("remote_addr") not in ("0.0.0.0", "::", "127.0.0.1", "::1")
    ]
    pers_items = extra.get("persistence_items", [])
    susp_pers = [p for p in pers_items if p.get("suspicious") or p.get("forced_command")]

    # Chain 1: Process -> Socket -> Persistence
    if susp_procs and non_loop_socks and susp_pers:
        proc_paths = {
            str(p.get("exe_path") or "").replace(" (deleted)", "")
            for p in susp_procs
        } | {str(p.get("comm") or "") for p in susp_procs}
        matched_pers = [
            item for item in susp_pers
            if any(tok and tok in str(item.get("content", "")) for tok in proc_paths)
        ] or susp_pers[:1]
        chains.append({
            "id": "CHAIN-PROC-SOCK-PERSIST",
            "type": "ATTACK_CHAIN",
            "severity": "CRITICAL",
            "confidence": "HIGH",
            "evidence_quality": "CONSISTENT",
            "title": "Process-to-Socket-to-Persistence Kill Chain",
            "path": str(susp_procs[0].get("exe_path") or matched_pers[0].get("path") or "multi-artifact"),
            "tags": ["attack.execution", "attack.persistence", "attack.t1059.004", "attack.t1053.003", "attack.t1571"],
            "details": {
                "suspicious_pids": [p["pid"] for p in susp_procs[:5]],
                "active_sockets_count": len(non_loop_socks),
                "persistence_paths": [m.get("path") for m in matched_pers[:3]],
            },
        })

    # Chain 2: Auth / SSH persistence -> Privilege Escalation signals
    auth_susp = [p for p in susp_pers if p.get("forced_command") or "ssh" in str(p.get("kind", "")).lower()]
    priv_signals = [
        p for p in pers_items
        if p.get("permissive_mode") or "sudo" in str(p.get("path", "")).lower() or "suid" in str(p.get("kind", "")).lower()
    ]
    if auth_susp and priv_signals:
        chains.append({
            "id": "CHAIN-AUTH-PRIVESC",
            "type": "ATTACK_CHAIN",
            "severity": "HIGH",
            "confidence": "HIGH",
            "evidence_quality": "CONSISTENT",
            "title": "Auth-to-Privilege-Escalation Chain",
            "path": str(auth_susp[0].get("path") or priv_signals[0].get("path")),
            "tags": ["attack.persistence", "attack.privilege_escalation", "attack.t1098.004", "attack.t1548"],
            "details": {
                "auth_paths": [a.get("path") for a in auth_susp[:3]],
                "privesc_paths": [p.get("path") for p in priv_signals[:3]],
            },
        })

    # Chain 3 requires independent evasion and executable evidence. A zero-byte
    # log or an unrelated finding alone is too weak to establish an attack chain.
    tampered_cv = [c for c in extra.get("crossview", []) if c.get("status") == "OBSERVATION_TAMPERED"]
    evasive_procs = [
        p for p in non_self
        if (p.get("flags") or {}).get("env_hist_evasion") or (p.get("flags") or {}).get("env_ld_preload")
    ]
    zero_logs = [l for l in extra.get("log_items", []) if (l.get("meta") or {}).get("zero_byte_anomaly")]
    stealth_evasion = [s for s in extra.get("stealth_items", []) if s.get("category") in ("shell_history", "webshell", "dns_hijack")]
    implant_procs = sorted(
        (
            p for p in non_self
            if (p.get("flags") or {}).get("exe_deleted")
            or (p.get("flags") or {}).get("exe_memfd")
            or (p.get("flags") or {}).get("exec_from_tmp_or_shm")
            or int((p.get("flags") or {}).get("anon_rwx_count") or 0) > 0
        ),
        key=lambda p: (
            int(bool((p.get("flags") or {}).get("exe_deleted"))),
            int(bool((p.get("flags") or {}).get("exe_memfd"))),
            int(bool((p.get("flags") or {}).get("exec_from_tmp_or_shm"))),
            int(bool((p.get("flags") or {}).get("env_hist_evasion") or (p.get("flags") or {}).get("env_ld_preload"))),
            int((p.get("flags") or {}).get("anon_rwx_count") or 0),
        ),
        reverse=True,
    )
    implant_pids = {p.get("pid") for p in implant_procs}
    independent_evasive_procs = [p for p in evasive_procs if p.get("pid") not in implant_pids]
    malware_findings = [
        finding for finding in findings
        if str(finding.get("type", "")).upper() in {"YARA_DETECTION", "PACKAGE_HASH_MISMATCH"}
        or "YARA" in str(finding.get("id", "")).upper()
    ]
    corroborated_evasion = bool(
        tampered_cv or stealth_evasion or independent_evasive_procs or malware_findings
    )
    if implant_procs and corroborated_evasion:
        lead_proc = implant_procs[0]
        lead_target = (
            f"pid={lead_proc.get('pid')} ({lead_proc.get('exe_path') or lead_proc.get('comm')})"
            if lead_proc else (stealth_evasion[0].get("path") if stealth_evasion else "volatile/processes.jsonl")
        )
        chains.append({
            "id": "CHAIN-EVASION-IMPLANT",
            "type": "ATTACK_CHAIN",
            "severity": "CRITICAL" if tampered_cv else "HIGH",
            "confidence": "HIGH",
            "evidence_quality": "OBSERVATION_TAMPERED" if tampered_cv else "CONSISTENT",
            "title": "Anti-Forensics Evasion Corroborated with Implant Activity",
            "path": lead_target,
            "tags": (["attack.defense_evasion", "attack.t1014"] if tampered_cv else ["attack.defense_evasion"]) + ["attack.t1574.006", "attack.t1562.003", "attack.t1070.004"],
            "details": {
                "tampered_domains": [c.get("domain") for c in tampered_cv],
                "evasive_pids": [p["pid"] for p in (evasive_procs + independent_evasive_procs)[:5]],
                "zero_byte_logs": [l.get("path") for l in zero_logs[:3]],
                "stealth_hits": len(stealth_evasion),
            },
        })

    return chains


def enrich_and_rank_report(
    report: dict[str, Any],
    case_path: str | Path,
    allowlist_path: str | Path | None = None,
    ioc_feed_path: str | Path | None = None,
) -> dict[str, Any]:
    """Attach attack chains, stealth/IOC hits, Top-5 risk scores, and allowlist stats to a replay report."""
    cpath = Path(case_path)
    extra = _read_case_artifacts(cpath)
    allow = load_allowlist(allowlist_path)
    processes = report.get("processes", [])
    raw_findings = list(report.get("findings", []))

    ioc_summary: dict[str, Any] = {}
    if ioc_feed_path and Path(ioc_feed_path).is_file():
        ioc_res = match_case_iocs(cpath, ioc_feed_path, ignored_ips=allow["ignored_ips"])
        raw_findings.extend(ioc_res["matches"])
        ioc_summary = {
            "feed_count": ioc_res["feed_count"],
            "extracted": ioc_res["extracted"],
            "matched_count": len(ioc_res["matches"]),
            "muted_ips": ioc_res["muted_ips"],
        }

    _stealth_tags = {
        "shell_history": ["attack.defense_evasion", "attack.t1562.003"],
        "dns_hijack": ["attack.impact", "attack.t1565.001", "attack.t1584.002"],
        "webshell": ["attack.persistence", "attack.t1505.003"],
        "container_escape": ["attack.privilege_escalation", "attack.t1611"],
    }
    for st in extra.get("stealth_items", []):
        cat = str(st.get("category", "gen"))
        raw_findings.append({
            "id": f"STEALTH-{cat.upper()}",
            "type": "STEALTH_DETECTION",
            "severity": st.get("severity", "MEDIUM"),
            "title": f"Stealth anomaly ({st.get('category')}): {', '.join(st.get('anomalies', []))}",
            "path": st.get("path"),
            "tags": _stealth_tags.get(cat, ["attack.defense_evasion"]),
            "consistency": st.get("consistency", "CONSISTENT"),
            "details": st,
        })

    _lead_tags = {
        "PERSISTENCE_LEAD": ["attack.persistence", "attack.t1053.003", "attack.t1543.002"],
        "PACKAGE_HASH_MISMATCH": ["attack.persistence", "attack.t1554"],
        "CROSSVIEW_DISCREPANCY": ["attack.defense_evasion", "attack.t1014"],
        "TRUNCATED_OR_ZERO_BYTE_LOG": ["attack.defense_evasion", "attack.t1070.002"],
        "SUSPICIOUS_VOLATILE_PROCESS": ["attack.execution", "attack.t1059.004", "attack.t1620"],
        "FILE_METADATA_ANOMALY": ["attack.defense_evasion", "attack.t1070.006"],
    }

    proc_by_pid = {p.get("pid"): p for p in processes if isinstance(p.get("pid"), int)}
    _service_parents = {"nginx", "apache2", "httpd", "php-fpm", "sshd", "cron", "systemd"}
    chains = build_attack_chains(processes, extra, raw_findings)

    combined = chains + raw_findings
    ranked: list[dict[str, Any]] = []
    muted_count = len(ioc_summary.get("muted_ips", []))
    muted_by_ip = len(ioc_summary.get("muted_ips", []))

    for item in combined:
        fid = str(item.get("id") or item.get("type") or "FINDING")
        ev = item.get("evidence") or {}
        path_val = str(item.get("path") or ev.get("path") or item.get("artifact_path") or ev.get("artifact_path") or "")
        pid_val = ev.get("pid") or item.get("pid")
        proc = proc_by_pid.get(pid_val) if isinstance(pid_val, int) else None

        if proc and (proc.get("flags") or {}).get("collector_self"):
            muted_count += 1
            continue
        if fid in allow["ignored_rule_ids"] or any(fnmatch.fnmatchcase(path_val, pat) for pat in allow["ignored_paths"]):
            muted_count += 1
            continue
        if proc and (
            str(proc.get("comm", "")) in allow["ignored_comms"]
            or any(fnmatch.fnmatchcase(str(proc.get("exe_path", "")), pat) for pat in allow["ignored_paths"])
        ):
            muted_count += 1
            continue
        if allow["ignored_ips"]:
            cand_ips = set()
            if item.get("ip"):
                cand_ips.add(str(item["ip"]))
            cand_ips.update(_extract_ips(f"{item.get('title', '')} {path_val} {json.dumps(item.get('details') or {})}"))
            if cand_ips and all(is_ip_ignored(ip, allow["ignored_ips"]) for ip in cand_ips):
                muted_count += 1
                muted_by_ip += 1
                continue

        tags = sorted(set(item.get("tags") or []) | set(_lead_tags.get(str(item.get("type", "")), [])))
        parent_proc = proc_by_pid.get(proc.get("ppid")) if proc else None
        parent_comm = str(parent_proc.get("comm", "")) if parent_proc else ""
        parent_anomaly = bool(
            proc and parent_comm.lower() in _service_parents
            and (
                (proc.get("flags") or {}).get("exe_deleted")
                or (proc.get("flags") or {}).get("exec_from_tmp_or_shm")
                or (proc.get("flags") or {}).get("exe_memfd")
            )
        )
        corroborated = len(chains) > 0 or parent_anomaly or item.get("type") in ("ATTACK_CHAIN", "SIGMA_DETECTION", "PACKAGE_HASH_MISMATCH")

        sev = str(item.get("severity", "MEDIUM")).upper()
        conf = str(item.get("confidence") or ("HIGH" if corroborated else "MEDIUM")).upper()
        qual = str(item.get("evidence_quality") or item.get("consistency") or (proc.get("consistency") if proc else "CONSISTENT")).upper()
        score = compute_risk_score(sev, conf, qual)
        why, next_action = _explain_finding(fid, item)

        enriched = dict(item)
        display_target = path_val or "n/a"
        if proc and path_val in ("", "volatile/processes.jsonl"):
            display_target = f"pid={proc.get('pid')} ({proc.get('exe_path') or proc.get('comm')})"
        enriched.update({
            "tags": tags,
            "mitre_techniques": extract_technique_ids(tags),
            "risk_score": score,
            "confidence": conf,
            "evidence_quality": qual,
            "display_path": display_target,
            "why_it_matters": why,
            "recommended_action": next_action,
            "context": {
                "pid": proc.get("pid") if proc else None,
                "ppid": proc.get("ppid") if proc else None,
                "parent_comm": parent_comm or None,
                "uid": proc.get("uid") if proc else None,
                "parent_anomaly": parent_anomaly,
                "corroborated": corroborated,
            },
        })
        ranked.append(enriched)

    ranked.sort(key=lambda r: (-int(r["risk_score"]), str(r.get("id", ""))))
    overall_score = max((int(r["risk_score"]) for r in ranked), default=0)
    has_critical = any(str(r.get("severity", "")).upper() == "CRITICAL" for r in ranked)
    if has_critical or overall_score >= 95:
        verdict = "CRITICAL RISK"
    elif overall_score >= 65:
        verdict = "HIGH RISK"
    elif overall_score >= 35:
        verdict = "MEDIUM RISK"
    else:
        verdict = "CLEAN / LOW RISK"

    mitre_matrix = build_mitre_matrix(ranked)
    reconstructed = reconstruct_attack(processes, extra, ranked, report.get("timeline", []))
    tamper = assess_tampering(report.get("integrity") or {}, extra, processes)

    enriched_report = dict(report)
    enriched_report.update({
        "overall_risk_score": overall_score,
        "overall_verdict": verdict,
        "muted_by_allowlist": muted_count,
        "muted_ips_count": muted_by_ip,
        "ioc_summary": ioc_summary,
        "attack_chains": chains,
        "ranked_findings": ranked,
        "top_5": ranked[:5],
        "mitre_attack": mitre_matrix,
        "reconstructed_attack": reconstructed,
        "tamper_assessment": tamper,
        "host_info": extra.get("host_info", {}),
        "sockets_count": len(extra.get("sockets", [])),
        "crossview_checks": extra.get("crossview", []),
        "impact_ledger": extra.get("impact_ledger", []),
        "stealth_items": extra.get("stealth_items", []),
    })
    return enriched_report
