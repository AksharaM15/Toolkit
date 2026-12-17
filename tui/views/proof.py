"""Cryptographic proof, kernel sandbox, cross-view checks, and Forensic Impact Ledger view."""

from __future__ import annotations

from typing import Any


def render(report: dict[str, Any]) -> list[str]:
    integrity = report.get("integrity", {})
    lines: list[str] = ["CRYPTOGRAPHIC INTEGRITY, TAMPER PROTECTION & DETECTION", "-" * 72]

    tamper = report.get("tamper_assessment") or {}
    if tamper:
        t_st = tamper.get("status", "CLEAN")
        t_badge = "[!]" if t_st == "TAMPER_DETECTED" else "[OK]"
        lines.append(f"  {t_badge} Overall Tamper Status: {t_st}")
        lines.append(f"      Protections: {', '.join(tamper.get('active_protections', []))}")
        for reason in tamper.get("bundle_tamper_reasons", []):
            lines.append(f"      [!] Bundle Tamper: {reason}")
        for sig in tamper.get("host_anti_forensics_signals", [])[:5]:
            lines.append(f"      [!] Host Anti-Forensics: {sig}")
        lines.append("")

    for label in ("manifest", "custody"):
        result = integrity.get(label, {})
        state = "not present" if result.get("present") is False else "valid" if result.get("valid") is True else "invalid" if result.get("valid") is False else "not checked"
        badge = "[OK]" if state == "valid" else "[!]" if state == "invalid" else "[--]"
        lines.append(f"  {badge} {label.title()}: {state}")
        for error in result.get("errors", []):
            lines.append(f"      ERROR: {error}")
        if label == "manifest" and isinstance(result.get("signature"), dict):
            signature = result["signature"]
            s_state = "valid" if signature.get("valid") is True else "invalid" if signature.get("valid") is False else "not checked"
            s_badge = "[OK]" if s_state == "valid" else "[!]" if s_state == "invalid" else "[--]"
            lines.append(f"  {s_badge} Manifest Ed25519 signature: {s_state}")
            if signature.get("error"):
                lines.append(f"      ERROR: {signature['error']}")

    host_info = report.get("host_info") or {}
    if host_info:
        sb = host_info.get("sandbox_capabilities") or {}
        lines.extend([
            "",
            "HOST ACQUISITION & KERNEL SANDBOX",
            "-" * 72,
            f"  Host: {host_info.get('hostname')} | Boot ID: {host_info.get('boot_id')}",
            f"  Kernel: {host_info.get('kernel_release')} | Tainted: {host_info.get('kernel_tainted')} | hidepid: {host_info.get('proc_hidepid')}",
            f"  Sandbox: no_new_privs={sb.get('no_new_privs')} | seccomp={sb.get('seccomp_enforced')} | landlock={sb.get('landlock_enforced')} (abi={sb.get('landlock_abi')})",
            f"  Physical RAM imaging performed: {host_info.get('memory_imaging_performed')}",
        ])

    cv = report.get("crossview_checks") or []
    if cv:
        lines.extend(["", "CROSS-VIEW HIDDEN-ARTIFACT CHECKS", "-" * 72])
        for chk in cv:
            st = chk.get("status", "UNKNOWN")
            badge = "[!]" if st == "OBSERVATION_TAMPERED" else "[OK]" if st == "CONSISTENT" else "[--]"
            lines.append(
                f"  {badge} {chk.get('domain'):<20} {st:<20} "
                f"({chk.get('view_a_name')}={chk.get('view_a_count')} vs {chk.get('view_b_name')}={chk.get('view_b_count')})"
            )
            if chk.get("unavailable_reason"):
                lines.append(f"      Note: {chk['unavailable_reason']}")

    ledger = report.get("impact_ledger") or []
    if ledger:
        lines.extend(["", f"FORENSIC IMPACT LEDGER ({len(ledger)} operations)", "-" * 72])
        for row in ledger:
            act = row.get("collector_activity") or {}
            tag = f" | {act.get('tag')}" if act.get("tag") == "COLLECTOR_ACTIVITY" else ""
            lines.append(
                f"  #{row.get('seq')} [{row.get('impact_level')}] {row.get('collector_module')} -> {row.get('target')} "
                f"(atime_preserved={row.get('atime_preserved')}{tag})"
            )
            if row.get("fallback_reason"):
                lines.append(f"      Fallback: {row['fallback_reason']}")

    return lines
