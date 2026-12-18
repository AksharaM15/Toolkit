"""Constrained, dependency-free scanner for the project's text YARA subset.

Supported constructs are quoted string literals with optional ``nocase`` and
conditions ``any of them``, ``all of them`` or a single ``$identifier``.
It does not execute rule code and does not claim compatibility with full YARA.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

from .sigma_engine import RuleFormatError

_RULE_RE = re.compile(r"\brule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{(.*?)\n\}", re.DOTALL)
_META_RE = re.compile(r"(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\"((?:\\.|[^\"\\])*)\"\s*$")
_STRING_RE = re.compile(
    r"(?m)^\s*(\$[A-Za-z_][A-Za-z0-9_]*)\s*=\s*((?:\"(?:\\.|[^\"\\])*\")|(?:'(?:\\.|[^'\\])*'))\s*(nocase)?\s*$"
)


def load_yara_rules(rule_dir: str | Path) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    root = Path(rule_dir)
    if not root.exists():
        return rules
    for path in sorted(root.glob("*.yar")) + sorted(root.glob("*.yara")):
        source = path.read_text(encoding="utf-8")
        for match in _RULE_RE.finditer(source):
            name, body = match.groups()
            meta_section = re.search(r"\bmeta\s*:(.*?)(?=\bstrings\s*:|\bcondition\s*:)", body, re.DOTALL)
            strings_section = re.search(r"\bstrings\s*:(.*?)(?=\bcondition\s*:)", body, re.DOTALL)
            condition_match = re.search(r"\bcondition\s*:(.*)", body, re.DOTALL)
            if not condition_match:
                raise RuleFormatError(f"{path}:{name}: missing condition")
            meta: dict[str, str] = {}
            if meta_section:
                for m_match in _META_RE.finditer(meta_section.group(1)):
                    meta[m_match.group(1).lower()] = m_match.group(2)
            tags = [t.strip() for t in meta.get("attack", "").split(",") if t.strip()]
            strings: dict[str, tuple[str, bool]] = {}
            if strings_section:
                for string_match in _STRING_RE.finditer(strings_section.group(1)):
                    key, literal, nocase = string_match.groups()
                    strings[key[1:]] = (ast.literal_eval(literal), bool(nocase))
            condition = " ".join(condition_match.group(1).strip().split())
            if not strings:
                raise RuleFormatError(f"{path}:{name}: no supported string definitions")
            if condition not in ("any of them", "all of them") and not re.fullmatch(r"\$[A-Za-z_][A-Za-z0-9_]*", condition):
                raise RuleFormatError(f"{path}:{name}: unsupported condition {condition!r}")
            rules.append({
                "id": name,
                "title": meta.get("description") or name,
                "severity": meta.get("severity", "HIGH").upper(),
                "tags": sorted(set(tags)),
                "source": path.name,
                "scope": meta.get("scope", "field").lower(),
                "strings": strings,
                "condition": condition,
            })
    return rules


def _text_values(value: Any) -> list[str]:
    output: list[str] = []
    if isinstance(value, str):
        output.append(value)
    elif isinstance(value, dict):
        for child in value.values():
            output.extend(_text_values(child))
    elif isinstance(value, list):
        for child in value:
            output.extend(_text_values(child))
    return output


def scan_text(text: str, rule: dict[str, Any], source: str | None = None) -> dict[str, Any] | None:
    found: list[str] = []
    for identifier, (literal, nocase) in rule["strings"].items():
        haystack, needle = (text.casefold(), literal.casefold()) if nocase else (text, literal)
        if needle in haystack:
            found.append(identifier)
    condition = rule["condition"]
    if condition == "any of them":
        matched = bool(found)
    elif condition == "all of them":
        matched = len(found) == len(rule["strings"])
    else:
        matched = condition[1:] in found
    if not matched:
        return None
    finding: dict[str, Any] = {
        "id": rule["id"],
        "title": rule.get("title") or rule["id"],
        "severity": rule.get("severity", "HIGH"),
        "type": "YARA_DETECTION",
        "source": rule["source"],
        "matched_strings": sorted(found),
        "artifact_path": source,
    }
    if rule.get("tags"):
        finding["tags"] = rule["tags"]
    return finding


def scan_records(records: list[dict[str, Any]], rule_dir: str | Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for rule in load_yara_rules(rule_dir):
        for record in records:
            source = record.get("_artifact_path") or record.get("path")
            for text in _text_values(record):
                # scope = "line" keeps every string of a rule inside one line (one command).
                parts = text.splitlines() or [text] if rule.get("scope") == "line" else [text]
                finding = next(
                    (f for part in parts if (f := scan_text(part, rule, str(source) if source else None))),
                    None,
                )
                if finding:
                    findings.append(finding)
                    break
    findings.sort(key=lambda item: (item["id"], item.get("artifact_path") or ""))
    return findings
