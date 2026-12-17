"""Colorized, keyboard-driven curses TUI with one-key web report & BSA certificate launch."""

from __future__ import annotations

import argparse
import curses
import json
import os
import subprocess
import sys
import webbrowser
from pathlib import Path
from typing import Any, Callable

from analysis.risk_and_chains import enrich_and_rank_report
from detection.replay import ReplayError, replay_case
from exports.bsa_s63 import render_bsa_s63_html
from reporting.report import render_html as render_visual_html
from reporting.sanitize import terminal_safe
from .views import findings, process_tree, proof, triage

VIEWS: list[tuple[str, Callable[[dict[str, Any]], list[str]]]] = [
    ("1:Triage", triage.render),
    ("2:Findings", findings.render),
    ("3:Processes", process_tree.render),
    ("4:Proof & CrossView", proof.render),
]


def _init_colors() -> dict[str, int]:
    pairs = {"normal": 0, "header": 0, "tab_active": 0, "crit": 0, "warn": 0, "ok": 0, "dim": 0}
    if os.environ.get("NO_COLOR") or not curses.has_colors():
        return pairs
    try:
        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_BLACK, curses.COLOR_CYAN)
        curses.init_pair(2, curses.COLOR_BLACK, curses.COLOR_WHITE)
        curses.init_pair(3, curses.COLOR_RED, -1)
        curses.init_pair(4, curses.COLOR_YELLOW, -1)
        curses.init_pair(5, curses.COLOR_GREEN, -1)
        curses.init_pair(6, curses.COLOR_CYAN, -1)
        pairs = {
            "normal": 0,
            "header": curses.color_pair(1) | curses.A_BOLD,
            "tab_active": curses.color_pair(2) | curses.A_BOLD,
            "crit": curses.color_pair(3) | curses.A_BOLD,
            "warn": curses.color_pair(4) | curses.A_BOLD,
            "ok": curses.color_pair(5) | curses.A_BOLD,
            "dim": curses.color_pair(6),
        }
    except curses.error:
        pass
    return pairs


def _line_attr(line: str, colors: dict[str, int]) -> int:
    up = line.upper()
    if any(tok in up for tok in ("[CRITICAL", "[HIGH", "[!]", "OBSERVATION_TAMPERED", "TAMPER_DETECTED", "ERROR:", "CRITICAL RISK", "HIGH RISK")):
        return colors["crit"]
    if any(tok in up for tok in ("[MEDIUM", "PARTIAL", "UNAVAILABLE", "DOCUMENTED_IMPACT", "MEDIUM RISK", "[--]")):
        return colors["warn"]
    if any(tok in up for tok in ("[OK]", "VALID", "CONSISTENT", "MINIMIZED_IMPACT", "CLEAN / LOW RISK")):
        return colors["ok"]
    if line.startswith(("TOP 5", "CORRELATED", "RECONSTRUCTED", "MITRE", "ALL FINDINGS", "FULL PROCESS", "CRYPTOGRAPHIC", "HOST ACQUISITION", "CROSS-VIEW", "FORENSIC IMPACT")):
        return colors["dim"] | curses.A_BOLD
    return colors["normal"]


def _open_in_browser(path: Path) -> str:
    uri = f"file://{path.resolve()}"
    try:
        if sys.platform.startswith("linux") and os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
            subprocess.Popen(
                ["xdg-open", uri],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            return f"Opened in browser: {uri}"
        webbrowser.open(uri, new=2)
    except Exception:
        pass
    return f"Saved offline web view: {uri}"


def _load_manifest_for_case(case_path: Path | None) -> tuple[dict[str, Any], bytes | None]:
    if not case_path:
        return {}, None
    for cand in (case_path / "manifest.json", case_path.parent / "manifest.json"):
        if cand.is_file():
            raw = cand.read_bytes()
            try:
                return json.loads(raw), raw
            except json.JSONDecodeError:
                return {}, raw
    return {}, None


def _draw(stdscr: Any, report: dict[str, Any], case_path: Path | None = None) -> None:
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    colors = _init_colors()
    index = 0
    offset = 0
    status_msg = ""

    while True:
        stdscr.erase()
        height, width = stdscr.getmaxyx()
        verdict = report.get("overall_verdict", "TRIAGE")
        score = report.get("overall_risk_score", 0)
        title = f" toolkit | case={report.get('case_id', 'case')} | {verdict} ({score}/100) "
        if height > 0:
            stdscr.addnstr(0, 0, title.ljust(max(0, width - 1)), max(0, width - 1), colors["header"])

        if height > 1:
            col = 0
            for pos, (name, _render) in enumerate(VIEWS):
                label = f" [{name}] " if pos == index else f"  {name}  "
                attr = colors["tab_active"] if pos == index else colors["dim"]
                if col < width - 1:
                    stdscr.addnstr(1, col, label, max(0, width - 1 - col), attr)
                col += len(label) + 1

        lines = VIEWS[index][1](report)
        footer_rows = 2 if status_msg and height > 5 else 1
        visible = max(1, height - 3 - footer_rows)
        max_off = max(0, len(lines) - visible)
        offset = min(offset, max_off)

        for row_idx, line in enumerate(lines[offset:offset + visible], start=3):
            if row_idx >= height - footer_rows:
                break
            safe_line = terminal_safe(line).encode("utf-8", "replace").decode("utf-8")
            stdscr.addnstr(row_idx, 0, safe_line, max(0, width - 1), _line_attr(safe_line, colors))

        if status_msg and height > 5:
            stdscr.addnstr(height - 2, 0, terminal_safe(status_msg).ljust(max(0, width - 1)), max(0, width - 1), colors["ok"])

        if height > 2:
            end_ln = min(len(lines), offset + visible)
            footer = f" 1-4/Tab: views | j/k: scroll | w: Web Report | c: BSA Cert | q: quit  [{offset + 1}-{end_ln}/{len(lines)}] "
            stdscr.addnstr(height - 1, 0, footer.ljust(max(0, width - 1)), max(0, width - 1), colors["header"])

        stdscr.refresh()
        key = stdscr.getch()
        if key in (ord("q"), ord("Q"), 27):
            return
        if ord("1") <= key <= ord("4"):
            index = key - ord("1")
            offset = 0
        elif key in (9, curses.KEY_RIGHT):
            index = (index + 1) % len(VIEWS)
            offset = 0
        elif key == curses.KEY_LEFT:
            index = (index - 1) % len(VIEWS)
            offset = 0
        elif key in (curses.KEY_DOWN, ord("j")):
            offset = min(max_off, offset + 1)
        elif key in (curses.KEY_UP, ord("k")):
            offset = max(0, offset - 1)
        elif key == curses.KEY_NPAGE:
            offset = min(max_off, offset + max(1, visible - 2))
        elif key == curses.KEY_PPAGE:
            offset = max(0, offset - max(1, visible - 2))
        elif key == ord("g"):
            offset = 0
        elif key == ord("G"):
            offset = max_off
        elif key in (ord("w"), ord("W")):
            cid = re_safe_name(str(report.get("case_id", "case")))
            out_file = Path(f"/tmp/toolkit_{cid}_report.html")
            out_file.write_text(render_visual_html(report), encoding="utf-8")
            status_msg = _open_in_browser(out_file)
        elif key in (ord("c"), ord("C")):
            cid = re_safe_name(str(report.get("case_id", "case")))
            manifest, m_bytes = _load_manifest_for_case(case_path)
            out_file = Path(f"/tmp/toolkit_{cid}_bsa_s63.html")
            out_file.write_text(render_bsa_s63_html(report, manifest=manifest, manifest_bytes=m_bytes), encoding="utf-8")
            status_msg = _open_in_browser(out_file)


def re_safe_name(val: str) -> str:
    return "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in val)[:48] or "case"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="toolkit-tui", description="Inspect an evidence case in a terminal UI")
    parser.add_argument("case", type=Path, help="case directory, .tar bundle, or replay JSON report")
    parser.add_argument("--sigma-rules", type=Path)
    parser.add_argument("--yara-rules", type=Path)
    parser.add_argument("--public-key", type=Path, help="PEM Ed25519 public key for manifest signature verification")
    parser.add_argument("--allowlist", type=Path, help="Optional allowlist YAML/JSON path")
    args = parser.parse_args(argv)
    try:
        report = None
        if args.case.is_file() and args.case.suffix.lower() == ".json":
            possible_report = json.loads(args.case.read_text(encoding="utf-8"))
            if isinstance(possible_report, dict) and isinstance(possible_report.get("findings"), list):
                report = possible_report
        if report is None:
            raw_report = replay_case(args.case, args.sigma_rules, args.yara_rules, args.public_key)
            report = enrich_and_rank_report(raw_report, args.case, args.allowlist)
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            print("\n".join(triage.render(report)))
            return 0
        curses.wrapper(_draw, report, args.case)
        return 0
    except (OSError, json.JSONDecodeError, ReplayError, ValueError) as exc:
        print(f"toolkit-tui: {terminal_safe(exc)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
