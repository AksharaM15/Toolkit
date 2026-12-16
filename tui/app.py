"""Curses TUI for offline case replay reports."""

from __future__ import annotations

import argparse
import curses
import json
import sys
from pathlib import Path
from typing import Any, Callable

from detection.replay import ReplayError, replay_case
from reporting.sanitize import terminal_safe
from .views import findings, process_tree, proof, triage

VIEWS: list[tuple[str, Callable[[dict[str, Any]], list[str]]]] = [
    ("Triage", triage.render),
    ("Findings", findings.render),
    ("Processes", process_tree.render),
    ("Proof", proof.render),
]


def _draw(stdscr: Any, report: dict[str, Any]) -> None:
    index = 0
    offset = 0
    while True:
        stdscr.erase()
        height, width = stdscr.getmaxyx()
        title = f"Toolkit | {report.get('case_id', 'case')} | {VIEWS[index][0]}"
        stdscr.addnstr(0, 0, title, max(0, width - 1), curses.A_BOLD)
        tabs = "  ".join(f"[{name}]" if position == index else name for position, (name, _render) in enumerate(VIEWS))
        if height > 1:
            stdscr.addnstr(1, 0, tabs, max(0, width - 1), curses.A_REVERSE)
        lines = VIEWS[index][1](report)
        visible = max(0, height - 4)
        offset = min(offset, max(0, len(lines) - visible))
        for row, line in enumerate(lines[offset:offset + visible], start=3):
            if row >= height - 1:
                break
            safe_line = terminal_safe(line).encode("utf-8", "replace").decode("utf-8")
            stdscr.addnstr(row, 0, safe_line, max(0, width - 1))
        if height > 2:
            stdscr.addnstr(height - 1, 0, "1-4: views | ↑/↓: scroll | q: quit", max(0, width - 1))
        stdscr.refresh()
        key = stdscr.getch()
        if key in (ord("q"), 27):
            return
        if ord("1") <= key <= ord("4"):
            index = key - ord("1")
            offset = 0
        elif key in (curses.KEY_DOWN, ord("j")):
            offset += 1
        elif key in (curses.KEY_UP, ord("k")):
            offset = max(0, offset - 1)
        elif key == curses.KEY_NPAGE:
            offset += max(1, height - 5)
        elif key == curses.KEY_PPAGE:
            offset = max(0, offset - max(1, height - 5))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="toolkit-tui", description="Inspect an evidence case in a terminal UI")
    parser.add_argument("case", type=Path, help="case directory, .tar bundle, or replay JSON report")
    parser.add_argument("--sigma-rules", type=Path)
    parser.add_argument("--yara-rules", type=Path)
    parser.add_argument("--public-key", type=Path, help="PEM Ed25519 public key for manifest signature verification")
    args = parser.parse_args(argv)
    try:
        report = None
        if args.case.is_file() and args.case.suffix.lower() == ".json":
            possible_report = json.loads(args.case.read_text(encoding="utf-8"))
            if isinstance(possible_report, dict) and isinstance(possible_report.get("findings"), list):
                report = possible_report
        if report is None:
            report = replay_case(args.case, args.sigma_rules, args.yara_rules, args.public_key)
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            print("\n".join(triage.render(report)))
            return 0
        curses.wrapper(_draw, report)
        return 0
    except (OSError, json.JSONDecodeError, ReplayError, ValueError) as exc:
        print(f"toolkit-tui: {terminal_safe(exc)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
