"""Sigma rule evaluator supporting toolkit JSON-YAML rules and community YAML Linux rules.

Maintains strict AST boolean condition parsing and explicitly surfaces unsupported
community Sigma constructs rather than silently mis-evaluating them.
"""

from __future__ import annotations

import ast
import base64
import fnmatch
import ipaddress
import json
import re
from pathlib import Path
from typing import Any

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover
    yaml = None

SUPPORTED_SIGMA_FEATURES = [
    "YAML and JSON-form YAML rule loading (via PyYAML when installed, stdlib JSON fallback)",
    "Selection dictionaries and list-of-dictionaries OR groups",
    "Field modifiers: equals (default), contains, startswith, endswith, re, base64, base64offset, cidr",
    "Multi-value conjunction modifier |all (e.g. CommandLine|contains|all)",
    "Boolean condition expressions: and, or, not, parentheses",
    "Quantified conditions: '1 of them', 'all of them', '1 of <prefix>*', 'all of <prefix>*'",
    "Linux logsource field normalization (Image, CommandLine, ParentImage, TargetFilename, User, DestinationIp, SourceIp)",
]

UNSUPPORTED_SIGMA_FEATURES = [
    "Aggregation pipes and correlation (| count() >, | min, | max, timeframe, near)",
    "Windows dash normalization (|windash) and dynamic expand modifiers (|expand)",
    "Environment variables (%EnvironmentVar% placeholders)",
    "Windows/cloud-specific logsource schemas (powershell, registry_*, sysmon windows EventID)",
    "Multi-document YAML correlation files containing 'action: global' or 'action: repeat'",
]

_LINUX_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "Image": ("exe_path", "exe", "path", "comm", "_EXE", "_COMM"),
    "OriginalFileName": ("comm", "_COMM"),
    "CommandLine": ("cmdline", "content", "line", "MESSAGE", "message", "summary", "title"),
    "ParentImage": ("parent_exe", "parent_comm"),
    "ParentCommandLine": ("parent_cmdline",),
    "TargetFilename": ("path", "artifact_path"),
    "TargetObject": ("path",),
    "User": ("user", "uid", "_UID"),
    "Details": ("content", "detail", "summary", "MESSAGE", "line"),
    "DestinationIp": ("remote_addr", "dest_ip", "dst_ip"),
    "SourceIp": ("local_addr", "src_ip"),
    "DestinationPort": ("remote_port", "dest_port"),
    "SourcePort": ("local_port", "src_port"),
    "key": ("key", "audit_key"),
    "type": ("event_type", "type"),
    "name": ("file_path", "name"),
}


class RuleFormatError(ValueError):
    """Raised when a rule uses malformed or unsupported syntax."""


class RuleUnsupportedError(RuleFormatError):
    """Raised when a valid community Sigma rule uses features outside the Linux subset."""


def _parse_rule_file(path: Path) -> dict[str, Any]:
    raw_text = path.read_text(encoding="utf-8")
    try:
        loaded = yaml.safe_load(raw_text) if yaml is not None else json.loads(raw_text)
    except Exception as exc:
        raise RuleFormatError(f"{path}: parse failed: {exc}") from exc
    if not isinstance(loaded, dict):
        if raw_text.count("\n---\n") >= 1 or "---" in raw_text[:10]:
            raise RuleUnsupportedError("multi-document YAML Sigma correlation rules are unsupported")
        raise RuleFormatError(f"{path}: rule must be an object")
    if loaded.get("action") in ("global", "repeat"):
        raise RuleUnsupportedError(f"Sigma action={loaded.get('action')!r} is unsupported")
    if not isinstance(loaded.get("detection"), dict):
        raise RuleFormatError(f"{path}: rule.detection must be an object")
    loaded.setdefault("id", path.stem)
    loaded["_source"] = path.name
    return loaded


def _get_field(event: dict[str, Any], dotted_path: str) -> Any:
    current: Any = event
    ok = True
    for part in dotted_path.split("."):
        if not isinstance(current, dict) or part not in current:
            ok = False
            break
        current = current[part]
    if ok and current is not None:
        return current
    for alias in _LINUX_FIELD_ALIASES.get(dotted_path, ()):
        val = event.get(alias)
        if val is not None and val != "":
            return val
    if dotted_path == "Initiated":
        st = str(event.get("state") or "").upper()
        raddr = str(event.get("remote_addr") or "")
        if st in {"ESTABLISHED", "SYN_SENT", "SYN_RECV"} and raddr not in {"", "0.0.0.0", "::"}:
            return "true"
        if st == "LISTEN":
            return "false"
    return None


def _expand_base64(candidate: str, offset: bool = False) -> list[str]:
    if not offset:
        return [base64.b64encode(candidate.encode("utf-8")).decode("ascii")]
    variants: list[str] = []
    for pad in (0, 1, 2):
        prefixed = (" " * pad) + candidate
        encoded = base64.b64encode(prefixed.encode("utf-8")).decode("ascii")
        cut = (4 - ((pad * 4) // 3)) % 4
        if cut:
            encoded = encoded[cut:]
        variants.append(encoded.rstrip("="))
    return variants


def _single_match(actual: Any, expected_val: Any, modifier: str) -> bool:
    actual_values = actual if isinstance(actual, list) else [actual]
    for value in actual_values:
        if value is None:
            continue
        left = str(value)
        right = str(expected_val)
        if modifier == "contains" and right.casefold() in left.casefold():
            return True
        if modifier == "startswith" and left.casefold().startswith(right.casefold()):
            return True
        if modifier == "endswith" and left.casefold().endswith(right.casefold()):
            return True
        if modifier == "equals" and left.casefold() == right.casefold():
            return True
        if modifier == "base64":
            for b64 in _expand_base64(right, offset=False):
                if b64 in left:
                    return True
        if modifier == "base64offset":
            for b64 in _expand_base64(right, offset=True):
                if b64 in left:
                    return True
        if modifier == "cidr":
            try:
                net = ipaddress.ip_network(right, strict=False)
            except ValueError as exc:
                raise RuleFormatError(f"invalid CIDR {right!r}: {exc}") from exc
            try:
                if ipaddress.ip_address(left.strip()) in net:
                    return True
            except ValueError:
                return False
        if modifier == "re":
            try:
                if re.search(right, left, re.IGNORECASE):
                    return True
            except re.error as exc:
                raise RuleFormatError(f"invalid regex {right!r}: {exc}") from exc
    return False


def _value_matches(actual: Any, expected: Any, modifiers: list[str]) -> bool:
    require_all = "all" in modifiers
    core = [m for m in modifiers if m != "all"] or ["equals"]
    if len(core) > 1 and not set(core).issubset({"contains", "base64", "base64offset"}):
        raise RuleUnsupportedError(f"unsupported chained modifier combination {modifiers!r}")
    op = core[0]
    if op in {"windash", "expand"}:
        raise RuleUnsupportedError(f"modifier |{op} is unsupported")
    if op not in {"equals", "contains", "startswith", "endswith", "re", "base64", "base64offset", "cidr"}:
        raise RuleUnsupportedError(f"unsupported field modifier {op!r}")

    expected_values = expected if isinstance(expected, list) else [expected]
    if require_all:
        return all(_single_match(actual, cand, op) for cand in expected_values)
    return any(_single_match(actual, cand, op) for cand in expected_values)


def _selection_matches(event: dict[str, Any], selection: Any) -> bool:
    if isinstance(selection, list):
        # In Sigma, a list of dicts is OR across elements (or plain string/number keyword search).
        haystack = " ".join(
            str(event.get(k) or "")
            for k in ("cmdline", "content", "line", "MESSAGE", "message", "summary", "path", "exe_path")
        )
        for elem in selection:
            if isinstance(elem, dict) and _selection_matches(event, elem):
                return True
            if isinstance(elem, (str, int, float)) and _value_matches(haystack, str(elem), ["contains"]):
                return True
        return False
    if not isinstance(selection, dict):
        raise RuleUnsupportedError(f"selection must be dict or list, got {type(selection).__name__}")

    for key, expected in selection.items():
        if "|" in key:
            parts = key.split("|")
            field, modifiers = parts[0], [p.lower() for p in parts[1:] if p]
        else:
            field, modifiers = key, ["equals"]
        if any(isinstance(v, str) and "%" in v and v.startswith("%") for v in (expected if isinstance(expected, list) else [expected])):
            raise RuleUnsupportedError(f"environment placeholder in {key!r} is unsupported")
        actual = _get_field(event, field)
        if not _value_matches(actual, expected, modifiers):
            return False
    return True


def _expand_quantifiers(condition: str, selection_names: list[str]) -> str:
    if "|" in condition or re.search(r"\bnear\b", condition, re.IGNORECASE):
        raise RuleUnsupportedError(f"aggregation / pipe condition {condition!r} is unsupported")

    def repl(match: re.Match[str]) -> str:
        quant = match.group(1).lower()
        target = match.group(2)
        if target == "them":
            names = [n for n in selection_names if not n.startswith("filter")]
        else:
            names = [n for n in selection_names if fnmatch.fnmatchcase(n, target)]
        if not names:
            return "False"
        joiner = " or " if quant == "1" else " and "
        return "(" + joiner.join(names) + ")"

    return re.sub(
        r"\b(1|all)\s+of\s+([A-Za-z0-9_*]+)(?![A-Za-z0-9_*])",
        repl,
        condition,
        flags=re.IGNORECASE,
    )


def _condition_matches(condition: str, matched: dict[str, bool]) -> bool:
    expanded = _expand_quantifiers(condition, list(matched.keys()))
    normalized = re.sub(r"\bAND\b", "and", expanded, flags=re.IGNORECASE)
    normalized = re.sub(r"\bOR\b", "or", normalized, flags=re.IGNORECASE)
    normalized = re.sub(r"\bNOT\b", "not", normalized, flags=re.IGNORECASE)
    # Rename selection tokens so Sigma names matching Python keywords (e.g. `import`) parse safely.
    safe_map = {name: f"__sig_sel_{idx}__" for idx, name in enumerate(matched.keys())}
    safe_matched = {safe_map[name]: val for name, val in matched.items()}

    def _alias_token(match: re.Match[str]) -> str:
        tok = match.group(0)
        if tok in safe_map:
            return safe_map[tok]
        return tok

    ast_expr = re.sub(r"\b[A-Za-z_][A-Za-z0-9_]*\b", _alias_token, normalized)
    try:
        tree = ast.parse(ast_expr, mode="eval")
    except SyntaxError as exc:
        raise RuleFormatError(f"invalid condition {condition!r}") from exc

    def visit(node: ast.AST) -> bool:
        if isinstance(node, ast.Expression):
            return visit(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, bool):
            return node.value
        if isinstance(node, ast.Name) and node.id in safe_matched:
            return safe_matched[node.id]
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return not visit(node.operand)
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
            return all(visit(value) for value in node.values)
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
            return any(visit(value) for value in node.values)
        raise RuleUnsupportedError(f"unsupported condition AST token in {condition!r}")

    return visit(tree)


def validate_rule_support(rule: dict[str, Any]) -> None:
    """Validate that a parsed Sigma dict only uses supported Linux constructs."""
    detections = rule.get("detection") or {}
    if "timeframe" in detections or "timeframe" in rule:
        raise RuleUnsupportedError("detection.timeframe correlation is unsupported")
    condition = detections.get("condition")
    if not isinstance(condition, str):
        raise RuleUnsupportedError("detection.condition must be a string")
    if "|" in condition or re.search(r"\bnear\b", condition, re.IGNORECASE):
        raise RuleUnsupportedError(f"condition aggregation/pipe {condition!r} is unsupported")
    selections = {k: v for k, v in detections.items() if k != "condition"}
    # Validate selections & condition explicitly across every field/modifier
    _condition_matches(condition, {k: False for k in selections})

    def check_sel(sel: Any) -> None:
        if isinstance(sel, list):
            for elem in sel:
                if isinstance(elem, dict):
                    check_sel(elem)
                elif not isinstance(elem, (str, int, float)):
                    raise RuleUnsupportedError(f"selection list element {type(elem).__name__} is unsupported")
            return
        if not isinstance(sel, dict):
            raise RuleUnsupportedError(f"selection type {type(sel).__name__} is unsupported")
        for key, expected in sel.items():
            modifiers = [p.lower() for p in key.split("|")[1:] if p] if "|" in key else ["equals"]
            if any(isinstance(v, str) and "%" in v and v.startswith("%") for v in (expected if isinstance(expected, list) else [expected])):
                raise RuleUnsupportedError(f"environment placeholder in {key!r} is unsupported")
            _value_matches("", expected, modifiers)

    for name, sel in selections.items():
        if not isinstance(sel, (dict, list)):
            raise RuleUnsupportedError(f"selection {name!r} type {type(sel).__name__} is unsupported")
        check_sel(sel)


def load_rules(rule_dir: str | Path) -> list[dict[str, Any]]:
    """Load all valid & supported Sigma rules from a directory (JSON or YAML)."""
    root = Path(rule_dir)
    rules: list[dict[str, Any]] = []
    if not root.exists():
        return rules
    for path in sorted(root.glob("*.y*ml")) + sorted(root.glob("*.json")):
        rule = _parse_rule_file(path)
        validate_rule_support(rule)
        rules.append(rule)
    return rules


def evaluate_event(event: dict[str, Any], rule: dict[str, Any]) -> dict[str, Any] | None:
    """Return a normalized finding when one event matches a rule."""
    logsource = rule.get("logsource") or {}
    if isinstance(logsource, dict) and str(logsource.get("category") or "").lower() == "network_connection":
        art_path = str(event.get("_artifact_path") or "")
        has_net_fields = any(
            event.get(k) not in (None, "")
            for k in (
                "remote_addr", "dest_ip", "dst_ip", "DestinationIp",
                "local_addr", "src_ip", "SourceIp",
                "remote_port", "dest_port", "DestinationPort",
                "local_port", "SourcePort",
            )
        )
        # Skip plain process/persistence snapshots lacking any network fields when scanning a full case.
        if art_path and art_path != "volatile/sockets.jsonl" and not has_net_fields:
            return None
    detections = rule.get("detection") or {}
    condition = detections.get("condition")
    if not isinstance(condition, str):
        raise RuleFormatError(f"{rule.get('id')}: detection.condition must be a string")
    selections = {key: value for key, value in detections.items() if key != "condition"}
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


def evaluate_community_rules(events: list[dict[str, Any]], rule_dir: str | Path) -> dict[str, Any]:
    """Evaluate a directory of unmodified community Sigma rules with explicit per-rule results."""
    root = Path(rule_dir)
    loaded_rules: list[dict[str, str]] = []
    unsupported_rules: list[dict[str, str]] = []
    per_rule_results: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    for path in sorted(root.rglob("*.yml")) + sorted(root.rglob("*.yaml")):
        rel_name = str(path.relative_to(root))
        try:
            rule = _parse_rule_file(path)
            validate_rule_support(rule)
            meta = {
                "id": str(rule.get("id")),
                "title": str(rule.get("title") or path.stem),
                "file": rel_name,
            }
            loaded_rules.append(meta)
            rule_hits: list[dict[str, Any]] = []
            for ev in events:
                hit = evaluate_event(ev, rule)
                if hit:
                    findings.append(hit)
                    rule_hits.append(hit)
            per_rule_results.append({
                **meta,
                "level": str(rule.get("level") or "medium").lower(),
                "status": "matched" if rule_hits else "evaluated_no_match",
                "match_count": len(rule_hits),
                "sample_evidence": rule_hits[0]["evidence"] if rule_hits else None,
            })
        except RuleFormatError as exc:
            unsupported_rules.append({"file": rel_name, "reason": str(exc)})
            per_rule_results.append({
                "file": rel_name,
                "id": path.stem,
                "title": path.stem,
                "level": "unknown",
                "status": "unsupported",
                "match_count": 0,
                "reason": str(exc),
            })

    return {
        "total_rules": len(loaded_rules) + len(unsupported_rules),
        "supported_loaded": len(loaded_rules),
        "matched_rules_count": sum(1 for r in per_rule_results if r["status"] == "matched"),
        "unsupported_count": len(unsupported_rules),
        "loaded_rules": loaded_rules,
        "unsupported_rules": unsupported_rules,
        "per_rule_results": per_rule_results,
        "findings": findings,
        "supported_features": SUPPORTED_SIGMA_FEATURES,
        "unsupported_features": UNSUPPORTED_SIGMA_FEATURES,
    }
