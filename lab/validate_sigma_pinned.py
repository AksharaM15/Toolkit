#!/usr/bin/env python3
"""Evaluate the complete pinned SigmaHQ Linux rule catalog against real collected telemetry + pySigma reference."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from detection.replay import replay_case  # noqa: E402
from detection.sigma_engine import (  # noqa: E402
    RuleFormatError,
    RuleUnsupportedError,
    _parse_rule_file,
    evaluate_event,
    validate_rule_support,
)

PINNED_SIGMAHQ_COMMIT = "7e5653f48a85fd2e12f79f2ead7451776e49dce0"
SIGMA_TARBALL_URL = f"https://github.com/SigmaHQ/sigma/archive/{PINNED_SIGMAHQ_COMMIT}.tar.gz"
PYSIGMA_VENV_PY = Path("/tmp/toolkit-pysigma-venv/bin/python")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def ensure_pinned_sigma_linux_dir(downloads_dir: Path, offline: bool) -> tuple[Path, str]:
    downloads_dir.mkdir(parents=True, exist_ok=True)
    tgz = downloads_dir / f"sigma-{PINNED_SIGMAHQ_COMMIT[:12]}.tar.gz"
    extracted = downloads_dir / f"sigma-linux-{PINNED_SIGMAHQ_COMMIT[:12]}"
    if not tgz.is_file() or tgz.stat().st_size == 0:
        if offline:
            raise FileNotFoundError(f"--offline specified and missing SigmaHQ tarball: {tgz}")
        p = subprocess.run(
            ["curl", "-fsSL", "--ipv4", "--retry", "3", "-o", str(tgz), SIGMA_TARBALL_URL],
            capture_output=True, text=True, check=False,
        )
        if p.returncode != 0:
            raise RuntimeError(f"Failed downloading pinned SigmaHQ tarball: {p.stderr}")
    tgz_sha = sha256_file(tgz)

    if not extracted.is_dir() or not any(extracted.rglob("*.yml")):
        extracted.mkdir(parents=True, exist_ok=True)
        prefix = f"sigma-{PINNED_SIGMAHQ_COMMIT}/rules/linux/"
        with tarfile.open(tgz, "r:gz") as tf:
            for member in tf.getmembers():
                if member.isfile() and member.name.startswith(prefix) and member.name.endswith(".yml"):
                    rel = member.name[len(prefix):]
                    dest = extracted / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    src_f = tf.extractfile(member)
                    if src_f is not None:
                        dest.write_bytes(src_f.read())
    return extracted, tgz_sha


def check_pysigma_reference(rule_paths: list[Path]) -> dict[str, dict[str, Any]]:
    """Run official pySigma `SigmaRule.from_yaml()` across all rules if isolated venv exists."""
    if not PYSIGMA_VENV_PY.is_file():
        return {}
    script = (
        "import json, sys\n"
        "from pathlib import Path\n"
        "from sigma.rule import SigmaRule\n"
        "out = {}\n"
        "for raw_p in sys.stdin.read().splitlines():\n"
        "    if not raw_p: continue\n"
        "    try:\n"
        "        r = SigmaRule.from_yaml(Path(raw_p).read_text(encoding='utf-8'))\n"
        "        out[raw_p] = {'pysigma_ok': True, 'title': str(r.title)}\n"
        "    except Exception as exc:\n"
        "        out[raw_p] = {'pysigma_ok': False, 'error': str(exc)[:180]}\n"
        "print(json.dumps(out))\n"
    )
    proc = subprocess.run(
        [str(PYSIGMA_VENV_PY), "-c", script],
        input="\n".join(str(p) for p in rule_paths),
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return {}
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {}


def collect_real_telemetry(work_dir: Path) -> list[dict[str, Any]]:
    """Gather genuine telemetry from existing collected bundles and local host quick snapshot."""
    events: list[dict[str, Any]] = []
    # 1. Include genuine Area 1 isolated VM bundle if already collected in /tmp/toolkit-eval
    area1_case = Path("/tmp/toolkit-eval/area1_attack_vm/case")
    if area1_case.is_dir():
        rep = replay_case(area1_case)
        events.extend(rep.get("processes", []))
        events.extend(rep.get("timeline", []))
        for rel in ("volatile/sockets.jsonl",):
            sp = area1_case / "artifacts" / rel
            if sp.is_file():
                events.extend(json.loads(ln) for ln in sp.read_text(encoding="utf-8").splitlines() if ln.strip())

    # 2. Collect fresh live quick snapshot of this running host via static C binary
    collector = REPO_ROOT / "collector-c" / "bin" / "toolkit-collect-static"
    if collector.is_file():
        snap_dir = work_dir / "live_host_snap"
        snap_dir.mkdir(parents=True, exist_ok=True)
        tar_p = snap_dir / "live.tar"
        res = subprocess.run([str(collector), "--profile", "quick", "--stdout"], capture_output=True, check=False)
        if res.returncode == 0 and res.stdout:
            tar_p.write_bytes(res.stdout)
            with tarfile.open(tar_p, "r:*") as tf:
                tf.extractall(snap_dir / "arts")
            rep_live = replay_case(snap_dir / "arts")
            events.extend(rep_live.get("processes", []))
            events.extend(rep_live.get("timeline", []))
    return events


def main() -> int:
    ap = argparse.ArgumentParser(description="Validate full pinned SigmaHQ Linux rule tree + pySigma reference")
    ap.add_argument("--work-dir", default="/tmp/toolkit-phase2/sigma_pinned")
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--write-docs", action="store_true", help="Write docs/sigma-pinned-validation.md")
    args = ap.parse_args()

    out_dir = Path(args.work_dir).resolve()
    downloads = out_dir.parent / "_downloads"
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    rules_root, tgz_sha = ensure_pinned_sigma_linux_dir(downloads, args.offline)
    rule_paths = sorted(rules_root.rglob("*.yml"))
    telemetry = collect_real_telemetry(out_dir)
    pysigma_ref = check_pysigma_reference(rule_paths)

    counts = {"detected": 0, "not_detected": 0, "unsupported": 0, "failed": 0}
    disagreements: list[dict[str, Any]] = []
    inventory: list[dict[str, Any]] = []

    for rpath in rule_paths:
        rel = rpath.relative_to(rules_root).as_posix()
        ref_info = pysigma_ref.get(str(rpath), {})
        try:
            rule = _parse_rule_file(rpath)
            validate_rule_support(rule)
            hits = []
            for ev in telemetry:
                h = evaluate_event(ev, rule)
                if h:
                    hits.append(h)
            status = "detected" if hits else "not_detected"
            counts[status] += 1
            inventory.append({
                "file": rel,
                "id": str(rule.get("id")),
                "title": str(rule.get("title") or rpath.stem),
                "level": str(rule.get("level") or "unknown"),
                "status": status,
                "hits": len(hits),
                "pysigma_ok": ref_info.get("pysigma_ok"),
            })
        except RuleUnsupportedError as exc:
            counts["unsupported"] += 1
            inventory.append({
                "file": rel,
                "id": rpath.stem,
                "status": "unsupported",
                "reason": str(exc),
                "pysigma_ok": ref_info.get("pysigma_ok"),
            })
            if ref_info.get("pysigma_ok") is True:
                disagreements.append({"file": rel, "pysigma": "valid_rule", "toolkit": f"unsupported: {exc}"})
        except (RuleFormatError, Exception) as exc:
            counts["failed"] += 1
            inventory.append({
                "file": rel,
                "id": rpath.stem,
                "status": "failed",
                "reason": str(exc),
                "pysigma_ok": ref_info.get("pysigma_ok"),
            })
            if ref_info.get("pysigma_ok") is True:
                disagreements.append({"file": rel, "pysigma": "valid_rule", "toolkit": f"failed: {exc}"})

    summary = {
        "pinned_sigmahq_commit": PINNED_SIGMAHQ_COMMIT,
        "sigma_tarball_sha256": tgz_sha,
        "total_linux_rules": len(rule_paths),
        "telemetry_events_evaluated": len(telemetry),
        "pysigma_reference_checked": bool(pysigma_ref),
        "counts": counts,
        "disagreements_with_pysigma_count": len(disagreements),
        "disagreements_sample": disagreements[:25],
        "inventory": inventory,
    }
    (out_dir / "sigma_full_inventory.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    md_lines = [
        "# Full Pinned SigmaHQ Linux Validation & `pySigma` Comparison",
        "",
        f"- **Pinned `SigmaHQ/sigma` commit:** `{PINNED_SIGMAHQ_COMMIT}`",
        f"- **Source tarball SHA-256:** `{tgz_sha}`",
        f"- **Total Linux YAML rules evaluated:** `{len(rule_paths)}` against `{len(telemetry)}` real telemetry records",
        f"- **Reference engine (`pySigma` `SigmaRule.from_yaml`):** `{bool(pysigma_ref)}`",
        "",
        "## Per-Status Totals",
        "",
        f"- `detected`: **{counts['detected']}**",
        f"- `not_detected` (compiled & ran cleanly, 0 matches on clean/current telemetry): **{counts['not_detected']}**",
        f"- `unsupported` (`RuleUnsupportedError` — explicit feature guardrail): **{counts['unsupported']}**",
        f"- `failed` (parse/runtime error): **{counts['failed']}**",
        f"- Reference disagreements (`pySigma` accepted, `toolkit` rejected/unsupported): **{len(disagreements)}**",
        "",
        "## Reference Disagreements Sample (Unsupported in `toolkit`)",
        "",
    ]
    for d in disagreements[:15]:
        md_lines.append(f"- `{d['file']}` -> `{d['toolkit']}`")
    md_text = "\n".join(md_lines) + "\n"
    (out_dir / "sigma_validation_report.md").write_text(md_text, encoding="utf-8")
    if args.write_docs:
        (REPO_ROOT / "docs" / "sigma-pinned-validation.md").write_text(md_text, encoding="utf-8")

    sha_lines = []
    for p in sorted(out_dir.rglob("*")):
        if p.is_file() and p.name != "SHA256SUMS":
            sha_lines.append(f"{sha256_file(p)}  {p.relative_to(out_dir).as_posix()}")
    (out_dir / "SHA256SUMS").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
    print(f"[+] Sigma validation done: {counts} | disagreements={len(disagreements)} -> {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
