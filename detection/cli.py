"""Command line entry point for deterministic offline replay and triage."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .replay import ReplayError, replay_case
from exports.navigator_export import build_navigator_layer
from exports.plaso_export import export_jsonl as export_plaso_jsonl
from exports.stix_export import build_stix_bundle
from reporting.report import render_markdown
from reporting.sanitize import terminal_safe


def _render_triage(report: dict[str, Any]) -> str:
    integrity = report.get("integrity", {})
    lines = [
        f"Case: {terminal_safe(report.get('case_id'))}",
        f"Artifacts: {report.get('artifact_count', 0)}",
        f"Integrity: manifest={integrity.get('manifest', {}).get('valid', 'not present')}; custody={integrity.get('custody', {}).get('valid', 'not present')}",
        "Findings:",
    ]
    findings = report.get("findings", [])
    if not findings:
        lines.append("  none")
    for item in findings:
        severity = terminal_safe(item.get("severity", "INFO"))
        identity = terminal_safe(item.get("id", item.get("type", "FINDING")))
        title = terminal_safe(item.get("title", item.get("path", "evidence lead")))
        lines.append(f"  {severity:>6}  {identity}: {title}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="toolkit-member3", description="Offline evidence replay and triage")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("replay", "triage", "report", "export"):
        item = sub.add_parser(command)
        item.add_argument("case", type=Path)
        item.add_argument("--sigma-rules", type=Path)
        item.add_argument("--yara-rules", type=Path)
        item.add_argument("--public-key", type=Path, help="PEM Ed25519 public key for manifest signature verification")
        item.add_argument("--output", type=Path)
        if command == "export":
            item.add_argument("--format", choices=("stix", "navigator", "plaso"), required=True)
    args = parser.parse_args(argv)
    try:
        report = replay_case(args.case, args.sigma_rules, args.yara_rules, args.public_key)
    except (OSError, ReplayError, ValueError, json.JSONDecodeError) as exc:
        print(f"toolkit-member3: {terminal_safe(exc)}", file=sys.stderr)
        return 2
    if args.command == "triage":
        output = _render_triage(report)
    elif args.command == "report":
        output = render_markdown(report)
    elif args.command == "export" and args.format == "stix":
        output = json.dumps(build_stix_bundle(report), sort_keys=True, indent=2, ensure_ascii=False)
    elif args.command == "export" and args.format == "navigator":
        output = json.dumps(build_navigator_layer(report), sort_keys=True, indent=2, ensure_ascii=False)
    elif args.command == "export" and args.format == "plaso":
        output = export_plaso_jsonl(report).rstrip("\n")
    else:
        output = json.dumps(report, sort_keys=True, indent=2, ensure_ascii=False)
    if args.output:
        destination = args.output.resolve()
        source = args.case.resolve()
        if (args.case.is_dir() and destination.is_relative_to(source)) or (args.case.is_file() and destination == source):
            print("toolkit-member3: output must be outside the read-only evidence source", file=sys.stderr)
            return 2
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(output + "\n", encoding="utf-8")
    else:
        print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
