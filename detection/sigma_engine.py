"""Small, dependency-free evaluator for the Sigma rule subset used by this project.

Rule files are JSON documents, which are valid YAML 1.2 documents. This keeps the
checked-in rules readable by Sigma-compatible YAML tooling without requiring a
third-party YAML parser at runtime. The evaluator supports field selections,
the ``contains``, ``startswith``, ``endswith``, ``equals``, and ``re`` modifiers,
and boolean conditions over selection names.
"""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any


class RuleFormatError(ValueError):
    """Raised when a rule uses unsupported or malformed syntax."""


def _get_field(event: dict[str, Any], dotted_path: str) -> Any:
    current: Any = event
    for part in dotted_path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _value_matches(actual: Any, expected: Any, modifier: str) -> bool:
    actual_values = actual if isinstance(actual, list) else [actual]
    expected_values = expected if isinstance(expected, list) else [expected]
    for value in actual_values:
        if value is None:
            continue
        for candidate in expected_values:
            left = str(value)
            right = str(candidate)
            if modifier == "contains" and right.casefold() in left.casefold():
                return True
            if modifier == "startswith" and left.casefold().startswith(right.casefold()):
                return True
            if modifier == "endswith" and left.casefold().endswith(right.casefold()):
                return True
            if modifier == "equals" and left.casefold() == right.casefold():
                return True
            if modifier == "re":
                try:
                    if re.search(right, left, re.IGNORECASE):
                        return True
                except re.error as exc:
                    raise RuleFormatError(f"invalid regex {right!r}: {exc}") from exc
    return False


def _selection_matches(event: dict[str, Any], selection: dict[str, Any]) -> bool:
    for key, expected in selection.items():
        if key == "|all" or "|" not in key:
            field, modifier = key, "equals"
        else:
            field, modifier = key.rsplit("|", 1)
        if modifier not in {"equals", "contains", "startswith", "endswith", "re"}:
            raise RuleFormatError(f"unsupported field modifier {modifier!r}")
        actual = _get_field(event, field)
        if not _value_matches(actual, expected, modifier):
            return False
    return True


def _condition_matches(condition: str, matched: dict[str, bool]) -> bool:
    # Parse a safe boolean expression; no calls, attributes, or arbitrary eval.
    normalized = re.sub(r"\bAND\b", "and", condition, flags=re.IGNORECASE)
    normalized = re.sub(r"\bOR\b", "or", normalized, flags=re.IGNORECASE)
    normalized = re.sub(r"\bNOT\b", "not", normalized, flags=re.IGNORECASE)
    try:
        tree = ast.parse(normalized, mode="eval")
    except SyntaxError as exc:
        raise RuleFormatError(f"invalid condition {condition!r}") from exc

    def visit(node: ast.AST) -> bool:
        if isinstance(node, ast.Expression):
            return visit(node.body)
        if isinstance(node, ast.Name) and node.id in matched:
            return matched[node.id]
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return not visit(node.operand)
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
            return all(visit(value) for value in node.values)
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
            return any(visit(value) for value in node.values)
        raise RuleFormatError("conditions may use only selection names and and/or/not")

    return visit(tree)


def load_rules(rule_dir: str | Path) -> list[dict[str, Any]]:
    """Load sorted JSON-form Sigma rules from a directory."""
    root = Path(rule_dir)
    rules: list[dict[str, Any]] = []
    if not root.exists():
        return rules
    for path in sorted(root.glob("*.y*ml")) + sorted(root.glob("*.json")):
        try:
            rule = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuleFormatError(f"{path}: expected a JSON-form YAML rule: {exc}") from exc
        if not isinstance(rule, dict) or not isinstance(rule.get("detection"), dict):
            raise RuleFormatError(f"{path}: rule and detection must be objects")
        rule.setdefault("id", path.stem)
        rule["_source"] = path.name
        rules.append(rule)
    return rules


def evaluate_event(event: dict[str, Any], rule: dict[str, Any]) -> dict[str, Any] | None:
    """Return a normalized finding when one event matches a rule."""
    detections = rule.get("detection") or {}
    condition = detections.get("condition")
    if not isinstance(condition, str):
        raise RuleFormatError(f"{rule.get('id')}: detection.condition must be a string")
    selections = {key: value for key, value in detections.items() if key != "condition"}
    for name, selection in selections.items():
        if not isinstance(selection, dict):
            raise RuleFormatError(f"{rule.get('id')}: selection {name!r} must be an object")
    matched = {name: _selection_matches(event, selection) for name, selection in selections.items()}
    if not _condition_matches(condition, matched):
        return None
    evidence: dict[str, Any] = {"artifact_path": event.get("_artifact_path")}
    for field in ("path", "sha256", "pid", "start_time_ticks"):
        value = event.get(field)
        if isinstance(value, (str, int)) and value:
            evidence[field] = value
    return {
        "id": str(rule["id"]),
        "title": str(rule.get("title") or rule["id"]),
        "severity": str(rule.get("level") or "medium").upper(),
        "type": "SIGMA_DETECTION",
        "source": rule.get("_source"),
        "tags": sorted(rule.get("tags") or []),
        "evidence": evidence,
    }


def scan_events(events: list[dict[str, Any]], rule_dir: str | Path) -> list[dict[str, Any]]:
    """Evaluate all events and rules, returning stable, sorted findings."""
    findings: list[dict[str, Any]] = []
    for rule in load_rules(rule_dir):
        for event in events:
            finding = evaluate_event(event, rule)
            if finding:
                findings.append(finding)
    findings.sort(key=lambda item: (item["id"], json.dumps(item["evidence"], sort_keys=True)))
    return findings
