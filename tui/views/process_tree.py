"""Process hierarchy and flagged-process inspection view."""

from __future__ import annotations

from typing import Any

_THREAT_FLAGS = ("exe_deleted", "exe_memfd", "exec_from_tmp_or_shm", "env_ld_preload", "env_hist_evasion")


def _active_marks(item: dict[str, Any]) -> list[str]:
    flags = item.get("flags") or {}
    marks = [name for name, enabled in flags.items() if enabled is True]
    rwx = int(flags.get("anon_rwx_count") or 0)
    if rwx > 0:
        marks.append(f"anon_rwx={rwx}")
    return marks


def _is_suspicious(item: dict[str, Any]) -> bool:
    flags = item.get("flags") or {}
    return any(bool(flags.get(k)) for k in _THREAT_FLAGS) or int(flags.get("anon_rwx_count") or 0) > 0


def render(report: dict[str, Any]) -> list[str]:
    processes = report.get("processes", [])
    if not processes:
        return ["No process observations were included in this replay report."]

    lines: list[str] = []
    flagged = [p for p in processes if _is_suspicious(p)]
    lines.append(f"[!] FLAGGED / SUSPICIOUS PROCESSES ({len(flagged)})")
    lines.append("-" * 72)
    if not flagged:
        lines.append("  [OK] None flagged by volatile heuristics.")
    else:
        for p in flagged:
            marks = _active_marks(p)
            lines.append(f"  [!] PID {p.get('pid')} (PPID {p.get('ppid')}) uid={p.get('uid')} {p.get('comm')} [{', '.join(marks)}]")
            if p.get("exe_path"):
                lines.append(f"      exe: {p['exe_path']}")
            if p.get("recovered_artifact_path"):
                lines.append(f"      recovered: {p['recovered_artifact_path']} (sha256={p.get('exe_sha256')})")
            if p.get("cmdline"):
                lines.append(f"      cmd: {str(p['cmdline'])[:120]}")

    lines.extend(["", f"FULL PROCESS TREE ({len(processes)} processes)", "-" * 72])
    by_pid = {item.get("pid"): item for item in processes if isinstance(item.get("pid"), int)}
    children: dict[int, list[int]] = {}
    for pid, item in by_pid.items():
        ppid = item.get("ppid")
        if isinstance(ppid, int) and ppid in by_pid and ppid != pid:
            children.setdefault(ppid, []).append(pid)
    for values in children.values():
        values.sort()
    roots = sorted(pid for pid, item in by_pid.items() if item.get("ppid") not in by_pid or item.get("ppid") == pid)
    visited: set[int] = set()

    def visit(pid: int, prefix: str, is_last: bool, is_root: bool) -> None:
        if pid in visited:
            return
        visited.add(pid)
        item = by_pid[pid]
        marks = _active_marks(item)
        comm = str(item.get("comm") or item.get("cmdline") or "unknown")
        branch = "" if is_root else ("└─ " if is_last else "├─ ")
        tag = f" [!] [{', '.join(marks)}]" if (_is_suspicious(item) and marks) else (f" [{', '.join(marks)}]" if marks else "")
        lines.append(f"{prefix}{branch}{pid} {comm} (uid={item.get('uid', '?')}){tag}")
        child_prefix = "" if is_root else (prefix + ("   " if is_last else "│  "))
        kids = children.get(pid, [])
        for idx, child in enumerate(kids):
            visit(child, child_prefix, idx == len(kids) - 1, False)

    for root in roots:
        visit(root, "", True, True)
    for pid in sorted(by_pid):
        if pid not in visited:
            visit(pid, "", True, True)
    return lines
