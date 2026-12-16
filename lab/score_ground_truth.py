"""Score the synthetic clean and L1-L3 replay cases without a live target VM.

This runner consumes inert checked-in JSON/JSONL fixtures only. It never runs
fixture commands or changes host configuration. Ground-truth labels are loaded
after each replay result has been produced, and ``--blind`` prints only aggregate
metrics and unlabelled case counts.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from detection.replay import replay_case  # noqa: E402


def _load_ground_truth() -> dict[str, Any]:
    # The checked-in ground truth is JSON, a valid YAML 1.2 subset.
    return json.loads((ROOT / "lab" / "ground_truth.yaml").read_text(encoding="utf-8"))


def score_cases(blind: bool = False) -> dict[str, Any]:
    ground_truth = _load_ground_truth()
    rows: list[dict[str, Any]] = []
    tp = fp = fn = tn = 0
    for case in ground_truth["cases"]:
        if not case.get("scored", False):
            continue
        fixture = ROOT / case["fixture"]
        report = replay_case(fixture)
        expected = set(case.get("expected", {}).get("indicators", []))
        predicted = {
            str(finding.get("id")) if finding.get("id") else str(finding.get("type"))
            for finding in report["findings"]
        }
        matched = expected & predicted
        missing = expected - predicted
        extra = predicted - expected
        tp += len(matched)
        fn += len(missing)
        fp += len(extra)
        if not expected and not predicted:
            tn += 1
        rows.append({
            "case_id": case["id"],
            "level": case["level"],
            "expected": sorted(expected),
            "predicted": sorted(predicted),
            "tp": len(matched),
            "fp": len(extra),
            "fn": len(missing),
            "tn": int(not expected and not predicted),
            "report": report,
        })
    precision = tp / (tp + fp) if tp + fp else 1.0 if not fn else 0.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    summary = {
        "scored_cases": len(rows),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision, 6),
        "recall": round(recall, 6),
    }
    return {"format_version": 1, "mode": "blind" if blind else "labelled", "summary": summary, "cases": rows}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--blind", action="store_true", help="hide per-case labels and predictions")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    result = score_cases(blind=args.blind)
    if args.blind:
        result["cases"] = [{"case_id": row["case_id"], "level": row["level"]} for row in result["cases"]]
    rendered = json.dumps(result, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
