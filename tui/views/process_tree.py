"""Process hierarchy view from captured process observations."""

from __future__ import annotations

from typing import Any


def render(report: dict[str, Any]) -> list[str]:
    processes = report.get("processes", [])
    if not processes:
        return ["No process observations were included in this replay report."]
    by_pid = {item.get("pid"): item for item in processes if isinstance(item.get("pid"), int)}
    children: dict[int, list[int]] = {}
    for pid, item in by_pid.items():
        ppid = item.get("ppid")
        if isinstance(ppid, int) and ppid in by_pid and ppid != pid:
            children.setdefault(ppid, []).append(pid)
    for values in children.values():
        values.sort()
    roots = sorted(pid for pid, item in by_pid.items() if item.get("ppid") not in by_pid or item.get("ppid") == pid)
    lines: list[str] = []
    visited: set[int] = set()

    def visit(pid: int, depth: int) -> None:
        if pid in visited:
            return
        visited.add(pid)
        item = by_pid[pid]
        flags = item.get("flags") or {}
        marks = [name for name, enabled in flags.items() if enabled is True]
        comm = str(item.get("comm") or item.get("cmdline") or "unknown")
        lines.append(f"{'  ' * min(depth, 12)}{pid} {comm}" + (f" [{', '.join(marks)}]" if marks else ""))
        for child in children.get(pid, []):
            visit(child, depth + 1)

    for root in roots:
        visit(root, 0)
    for pid in sorted(by_pid):
        if pid not in visited:
            visit(pid, 0)
    return lines
