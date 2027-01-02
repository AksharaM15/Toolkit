#!/usr/bin/env python3
"""Unified CLI for the Linux Host Forensics & Triage Toolkit (`toolkit`)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import PurePosixPath
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from analysis.derive import derive_host_records  # noqa: E402
from analysis.timeline import analyze_timeline_gaps, build_timeline, parse_journald_export  # noqa: E402
from analysis.diff import diff_snapshots  # noqa: E402
from collectors.journal import collect_journal  # noqa: E402
from analysis.ioc_matcher import extract_case_iocs, match_case_iocs  # noqa: E402
from analysis.risk_and_chains import enrich_and_rank_report, load_allowlist  # noqa: E402
from collectors import (  # noqa: E402
    collect_logs_and_files,
    collect_packages,
    collect_persistence,
    collect_stealth_indicators,
)
from analysis.reconstruct import load_attack_stix  # noqa: E402
from detection.replay import DEFAULT_SIGMA_RULES, DEFAULT_YARA_RULES, ReplayError, replay_case  # noqa: E402
from detection.sigma_engine import (  # noqa: E402
    SUPPORTED_SIGMA_FEATURES,
    UNSUPPORTED_SIGMA_FEATURES,
    evaluate_community_rules,
)
from evidence import (  # noqa: E402
    append_custody_event_jsonl,
    build_deterministic_tar,
    build_manifest,
    generate_ed25519_keypair,
    sign_custody_jsonl,
    sign_manifest,
    verify_custody_chain_jsonl,
    verify_tar_against_manifest,
    write_manifest,
)
from exports.bsa_s63 import render_bsa_s63_certificate, render_bsa_s63_html  # noqa: E402
from exports.navigator_export import build_navigator_layer  # noqa: E402
from exports.plaso_export import export_jsonl as export_plaso_jsonl  # noqa: E402
from exports.stix_export import build_stix_bundle  # noqa: E402
from reporting.report import render_html as render_visual_html  # noqa: E402
from reporting.report import render_markdown  # noqa: E402
from reporting.sanitize import terminal_safe  # noqa: E402
from store.sqlite_store import EvidenceStore  # noqa: E402
from transport.ssh_stream import build_remote_collector_command, stream_remote_collector  # noqa: E402
from tui import app as tui_app  # noqa: E402
from tui.views import findings as findings_view  # noqa: E402
from tui.views import process_tree as process_tree_view  # noqa: E402
from tui.views import triage as triage_view  # noqa: E402

TOOLKIT_VERSION = "0.2.0"
KEY_DIR = Path.home() / ".config" / "toolkit" / "keys"
COLLECTOR_BIN = REPO_ROOT / "collector-c" / "bin" / "toolkit-collect-static"
PROFILES_DIR = REPO_ROOT / "profiles"
LAB_DIR = REPO_ROOT / "lab"
DEFAULT_ALLOWLIST = PROFILES_DIR / "allowlist.yaml"

_SECRET_RE = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|authorization)\s*[:=]\s*\S+"
)
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----.*?-----END [A-Z0-9 ]+PRIVATE KEY-----",
    re.DOTALL,
)


def _use_color() -> bool:
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _c(code: str, text: str) -> str:
    if not _use_color():
        return text
    return f"\033[{code}m{text}\033[0m"


def _print_clean_help() -> None:
    print(f"{_c('1;36', 'toolkit')} v{TOOLKIT_VERSION} — Read-Only Linux Host Forensics & Offline Triage\n")
    groups = [
        ("Setup & Health", [
            ("toolkit doctor", "Verify workstation dependencies, static C binary & rules"),
            ("toolkit profiles list", "List acquisition profiles (quick, standard, full, targeted)"),
            ("toolkit version", "Show installed toolkit version"),
        ]),
        ("Acquisition (Target / Local)", [
            ("toolkit collect --dry-run", "Check kernel sandbox & read-only guardrails without collecting"),
            ("toolkit collect --output DIR", "Collect local volatile/cross-view + signed bundle"),
            ("toolkit remote collect HOST --output DIR", "Stream static collector over hardened SSH into bundle.tar"),
        ]),
        ("Verification & Triage (Offline)", [
            ("toolkit verify CASE", "Verify SHA-256 manifest, Ed25519 sig & custody tamper check"),
            ("toolkit triage CASE", "60-second verdict, Risk Score & Top 5 ranked threats"),
            ("toolkit reconstruct CASE", "Reconstruct kill-chain stages, causal graph & MITRE map"),
            ("toolkit tui CASE", "Launch 4-screen TUI (w: Web Report, c: BSA Cert)"),
            ("toolkit findings CASE", "List all context-aware Sigma, YARA & chain findings"),
            ("toolkit process-tree CASE", "Inspect flagged processes & full parent-child tree"),
            ("toolkit timeline CASE", "Show chronological UTC timeline across all streams"),
        ]),
        ("Analysis, Reports & Exports", [
            ("toolkit diff BASELINE CURRENT", "Compare baseline vs current persistence, procs, sockets & stealth"),
            ("toolkit replay CASE", "Deterministic offline rule replay (JSON)"),
            ("toolkit report CASE --format html --output r.html", "Save crisp white HTML/MD/JSON report (--open launches browser)"),
            ("toolkit export CASE --format stix|navigator|plaso", "Export findings to STIX 2.1, ATT&CK Navigator or Plaso"),
            ("toolkit certificate CASE --format html --output c.html", "Generate BSA Section 63 draft certificate (--open launches browser)"),
        ]),
        ("Pre-Incident Lab & Demo", [
            ("toolkit demo [--keep]", "Run safe zero-mutation live demo (kept at /tmp/toolkit-demo)"),
            ("toolkit benchmark", "Measure syscall speed, ptrace 0-write audit & blind score"),
            ("toolkit lab status | run-tier <1-4>", "Manage disposable VM attack fixtures (--confirm-lab-vm)"),
        ]),
    ]
    for title, rows in groups:
        print(_c("1;33", title))
        for cmd, desc in rows:
            print(f"  {_c('36', f'{cmd:<54}')} {desc}")
        print()
    print("Run `toolkit <command> --help` for full flags on any subcommand.")


def _redact_text(text: str) -> str:
    text = _PEM_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    return _SECRET_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", text)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _extract_tar_safely(
    tf: tarfile.TarFile,
    destination: Path,
    max_total_bytes: int = 512 * 1024 * 1024,
) -> None:
    """Extract regular files without relying on Python 3.12's tar filter API."""
    max_members = 20_000
    max_file_bytes = 32 * 1024 * 1024
    destination.mkdir(parents=True, exist_ok=True)
    root = destination.resolve()
    seen: set[str] = set()
    total_bytes = 0

    for index, member in enumerate(tf, start=1):
        if index > max_members:
            raise ValueError(f"Archive exceeds member limit ({max_members})")
        name = member.name
        path = PurePosixPath(name)
        if (
            not name
            or "\\" in name
            or path.is_absolute()
            or (len(path.parts) > 0 and path.parts[0].endswith(":"))
            or any(part == ".." for part in path.parts)
        ):
            raise ValueError(f"Unsafe archive member path: {name!r}")
        parts = tuple(part for part in path.parts if part not in ("", "."))
        if not parts:
            raise ValueError(f"Invalid archive member path: {name!r}")
        normalized = "/".join(parts)
        if normalized in seen:
            raise ValueError(f"Duplicate archive member path: {normalized!r}")
        seen.add(normalized)

        if member.isdir():
            continue
        if not member.isfile():
            raise ValueError(f"Unsupported archive member type: {name!r}")
        if member.size < 0 or member.size > max_file_bytes:
            raise ValueError(f"Archive member exceeds size limit: {name!r}")
        total_bytes += member.size
        if total_bytes > max_total_bytes:
            raise ValueError(f"Archive exceeds total size limit ({max_total_bytes})")

        parent = root
        for part in parts[:-1]:
            parent = parent / part
            if parent.is_symlink() or (parent.exists() and not parent.is_dir()):
                raise ValueError(f"Unsafe archive parent path: {parent}")
            parent.mkdir(exist_ok=True)
        target = parent / parts[-1]
        if target.exists() or target.is_symlink():
            raise FileExistsError(f"Archive extraction would overwrite: {target}")

        source = tf.extractfile(member)
        if source is None:
            raise ValueError(f"Unable to read archive member: {name!r}")
        written = 0
        try:
            with source, target.open("xb") as output:
                while chunk := source.read(65536):
                    written += len(chunk)
                    if written > member.size or written > max_file_bytes:
                        raise ValueError(f"Archive member exceeded declared size: {name!r}")
                    output.write(chunk)
            if written != member.size:
                raise ValueError(f"Archive member size mismatch: {name!r}")
        except Exception:
            target.unlink(missing_ok=True)
            raise


def _load_profile(name: str) -> dict[str, Any]:
    path = PROFILES_DIR / f"{name}.yaml"
    if not path.is_file():
        raise FileNotFoundError(f"Profile not found: {name} ({path})")
    return json.loads(path.read_text(encoding="utf-8"))


def _cmd_version(_args: argparse.Namespace) -> int:
    print(f"toolkit {TOOLKIT_VERSION}")
    return 0


def _cmd_doctor(_args: argparse.Namespace) -> int:
    checks = {
        "repo_root": str(REPO_ROOT),
        "python_version": sys.version.split()[0],
        "cryptography_available": True,
        "collector_c_static_exists": COLLECTOR_BIN.is_file(),
        "gcc_available": shutil.which("gcc") is not None,
        "ssh_available": shutil.which("ssh") is not None,
        "toolkit_on_path": shutil.which("toolkit") is not None,
        "sigma_rules_count": len(list(DEFAULT_SIGMA_RULES.glob("*.yml"))),
        "yara_rules_count": len(list(DEFAULT_YARA_RULES.glob("*.yar"))),
        "profiles_count": len([p for p in PROFILES_DIR.glob("*.yaml") if p.name != "allowlist.yaml"]),
    }
    print(json.dumps(checks, indent=2, sort_keys=True))
    return 0 if checks["collector_c_static_exists"] else 1


def _cmd_profiles_list(_args: argparse.Namespace) -> int:
    for p in sorted(PROFILES_DIR.glob("*.yaml")):
        if p.name == "allowlist.yaml":
            continue
        data = json.loads(p.read_text(encoding="utf-8"))
        pname = f"{data.get('name', p.stem):<12}"
        print(f"{_c('36', pname)} {data.get('description', '')}")
    return 0


def _cmd_local_collect(args: argparse.Namespace) -> int:
    if not COLLECTOR_BIN.is_file():
        print(
            f"[!] Missing {COLLECTOR_BIN}. Build first via: ./install.sh",
            file=sys.stderr,
        )
        return 1

    if args.dry_run:
        return subprocess.run([str(COLLECTOR_BIN), "--dry-run"]).returncode

    if not args.output:
        print("[!] --output <case_dir> is required unless --dry-run is set.", file=sys.stderr)
        return 2

    prof = _load_profile(args.profile)
    out_dir = Path(args.output).resolve()
    # Never merge a new acquisition into an old or partially collected case.
    if out_dir.exists() and any(out_dir.iterdir()):
        print(f"[!] Output directory must be empty: {out_dir}", file=sys.stderr)
        return 2
    out_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir = out_dir / "artifacts"
    artifacts_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    custody_path = out_dir / "custody.jsonl"
    raw_tar = out_dir / "volatile_raw.tar"

    append_custody_event_jsonl(
        custody_path,
        actor="toolkit-cli",
        event="COLLECTION_STARTED",
        target_host="localhost",
        details={"profile": args.profile, "examiner": args.examiner},
    )

    cmd = [
        str(COLLECTOR_BIN),
        "--profile",
        str(prof.get("collector_c_profile", "standard")),
        "--case-id",
        args.case_id,
        "--examiner",
        args.examiner,
        "--authority",
        args.authority,
        "--tlp",
        args.tlp,
        "--max-bytes",
        str(prof.get("max_bytes", 134217728)),
        "--stdout",
        "--manifest-out",
        str(out_dir / "collector_manifest.json"),
    ]
    if args.seccomp_only:
        cmd.append("--seccomp-only")
    if args.allow_same_dev:
        cmd.append("--allow-same-dev")

    with open(raw_tar, "wb") as tf_out:
        res = subprocess.run(cmd, stdout=tf_out)
    if res.returncode != 0:
        print(f"[!] toolkit-collect-static exited with {res.returncode}", file=sys.stderr)
        return res.returncode

    with tarfile.open(raw_tar, "r:*") as tf:
        _extract_tar_safely(tf, artifacts_dir)

    host_info = json.loads((artifacts_dir / "volatile" / "host_info.json").read_text(encoding="utf-8"))
    c_manifest = json.loads((out_dir / "collector_manifest.json").read_text(encoding="utf-8"))

    if args.include_host_collectors:
        if prof.get("collect_persistence", True):
            pers = collect_persistence("/")
            p_path = artifacts_dir / "persistence" / "persistence.json"
            p_path.parent.mkdir(parents=True, exist_ok=True)
            p_path.write_text(json.dumps(pers, indent=2), encoding="utf-8")
        if prof.get("collect_logs", True):
            logs = collect_logs_and_files("/")
            l_path = artifacts_dir / "logs" / "logs_and_files.json"
            l_path.parent.mkdir(parents=True, exist_ok=True)
            l_path.write_text(json.dumps(logs, indent=2), encoding="utf-8")
            journal_meta = collect_journal(artifacts_dir)
            print(f"[+] journald export: {journal_meta['status']} ({journal_meta['records']} records)")
        if prof.get("collect_packages", True):
            pkgs = collect_packages("/", verify_dpkg_hashes=bool(prof.get("verify_dpkg_hashes", False)))
            k_path = artifacts_dir / "packages" / "pkg_integrity.json"
            k_path.parent.mkdir(parents=True, exist_ok=True)
            k_path.write_text(json.dumps(pkgs, indent=2), encoding="utf-8")
        stealth = collect_stealth_indicators("/")
        s_path = artifacts_dir / "stealth" / "stealth.json"
        s_path.parent.mkdir(parents=True, exist_ok=True)
        s_path.write_text(json.dumps(stealth, indent=2), encoding="utf-8")

    derive_host_records(artifacts_dir, time.time())

    collector_info = c_manifest["collector"]
    collector_info["sha256"] = _sha256_file(COLLECTOR_BIN)
    manifest = build_manifest(
        source_dir=artifacts_dir,
        case_id=args.case_id,
        bundle_id=c_manifest["bundle_id"],
        host_info={
            "hostname": host_info["hostname"],
            "boot_id": host_info["boot_id"],
            "kernel_release": host_info["kernel_release"],
            "os_id": c_manifest["host"]["os_id"],
            "os_version": c_manifest["host"]["os_version"],
            "arch": host_info["arch"],
        },
        collector_info=collector_info,
        provenance_info={"examiner": args.examiner, "legal_authority": args.authority, "tlp": args.tlp},
    )

    bundle_tar = out_dir / "bundle.tar"
    build_deterministic_tar(artifacts_dir, bundle_tar)
    manifest_path = out_dir / "manifest.json"
    write_manifest(manifest, manifest_path)

    priv_key = Path(args.sign_key) if args.sign_key else None
    pub_key: Path | None = None
    if priv_key is None:
        priv_key, pub_key = _analyst_keypair(out_dir)

    sig_path = out_dir / "manifest.sig"
    sign_manifest(manifest, priv_key, sig_path)
    (artifacts_dir / "manifest.json").write_bytes(manifest_path.read_bytes())
    (artifacts_dir / "manifest.sig").write_bytes(sig_path.read_bytes())

    append_custody_event_jsonl(
        custody_path,
        actor="toolkit-collect",
        event="COLLECTION_COMPLETED",
        target_host=host_info["hostname"],
        details={"artifact_count": len(manifest["artifacts"]), "bundle_tar": str(bundle_tar)},
    )
    cust_sig_path = out_dir / "custody.sig"
    sign_custody_jsonl(custody_path, priv_key, cust_sig_path)
    (artifacts_dir / "custody.jsonl").write_bytes(custody_path.read_bytes())
    (artifacts_dir / "custody.sig").write_bytes(cust_sig_path.read_bytes())

    store = EvidenceStore(out_dir / "case.sqlite3")
    for rel in ("persistence/persistence.json", "logs/logs_and_files.json", "packages/pkg_integrity.json"):
        p = artifacts_dir / rel
        if p.is_file():
            store.ingest_collector_output(json.loads(p.read_text(encoding="utf-8")))

    print(f"{_c('1;32', '[+] Case bundle ready:')} {out_dir}")
    print(f"    Verify:  toolkit verify {out_dir}")
    print(f"    Triage:  toolkit triage {out_dir}")
    print(f"    TUI:     toolkit tui {out_dir}")
    if pub_key:
        print(f"    PubKey:  {pub_key}")
    return 0


def _cmd_remote_collect(args: argparse.Namespace) -> int:
    prof = _load_profile(args.profile)
    out_dir = Path(args.output).resolve()
    if out_dir.exists() and (not out_dir.is_dir() or any(out_dir.iterdir())):
        raise ValueError(f"Remote case output must be a new or empty directory: {out_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    artifacts_dir = out_dir / "artifacts"
    artifacts_dir.mkdir(mode=0o700)
    bundle_tar = out_dir / "bundle.tar"
    custody_path = out_dir / "custody.jsonl"
    raw_tar = out_dir / "volatile_raw.tar"

    append_custody_event_jsonl(
        custody_path,
        actor="ssh_stream",
        event="TRANSPORT_STARTED",
        target_host=args.target,
        details={"profile": args.profile},
    )

    max_bytes = int(prof.get("max_bytes", 536870912))
    remote_cmd = build_remote_collector_command(
        remote_bin=args.remote_bin,
        profile=str(prof.get("collector_c_profile", "quick")),
        case_id=args.case_id,
        examiner=args.examiner,
        authority=args.authority,
        tlp=args.tlp,
        max_bytes=max_bytes,
    )
    nbytes = stream_remote_collector(
        target=args.target,
        remote_command=remote_cmd,
        output_tar_path=raw_tar,
        max_bytes=max_bytes,
        known_hosts_file=Path(args.known_hosts) if args.known_hosts else None,
        identity_file=Path(args.identity) if args.identity else None,
    )
    append_custody_event_jsonl(
        custody_path,
        actor="ssh_stream",
        event="TRANSPORT_COMPLETED",
        target_host=args.target,
        details={"bytes_written": nbytes, "bundle_tar": str(bundle_tar)},
    )
    with tarfile.open(raw_tar, "r:*") as tf:
        _extract_tar_safely(tf, artifacts_dir, max_total_bytes=max_bytes)

    host_info = json.loads((artifacts_dir / "volatile" / "host_info.json").read_text(encoding="utf-8"))
    collector_info = {
        "name": "toolkit-collect-static",
        "remote_path": args.remote_bin,
        "collection_profile": args.profile,
        "binary_sha256": None,
        "binary_hash_status": "NOT_ATTESTED_BY_REMOTE_HOST",
    }
    derive_host_records(artifacts_dir, time.time())
    bundle_id = f"remote-{args.case_id}-{str(host_info.get('boot_id', 'unknown'))[:8]}"
    manifest = build_manifest(
        source_dir=artifacts_dir,
        case_id=args.case_id,
        bundle_id=bundle_id,
        host_info=host_info,
        collector_info=collector_info,
        provenance_info={
            "examiner": args.examiner,
            "legal_authority": args.authority,
            "tlp": args.tlp,
            "collection_mode": "remote-ssh",
            "remote_target": args.target,
            "remote_binary_hash": "NOT_VERIFIED",
        },
    )
    build_deterministic_tar(artifacts_dir, bundle_tar)
    manifest_path = out_dir / "manifest.json"
    write_manifest(manifest, manifest_path)

    priv_key, pub_key = _analyst_keypair(out_dir)
    sig_path = out_dir / "manifest.sig"
    signature = sign_manifest(manifest, priv_key, sig_path)
    (artifacts_dir / "manifest.json").write_bytes(manifest_path.read_bytes())
    (artifacts_dir / "manifest.sig").write_bytes(signature)

    append_custody_event_jsonl(
        custody_path,
        actor="toolkit-cli",
        event="REMOTE_CASE_PACKAGED",
        target_host=host_info.get("hostname", args.target),
        details={"artifact_count": len(manifest["artifacts"]), "remote_binary_hash_verified": False},
    )
    cust_sig_path = out_dir / "custody.sig"
    sign_custody_jsonl(custody_path, priv_key, cust_sig_path)
    (artifacts_dir / "custody.jsonl").write_bytes(custody_path.read_bytes())
    (artifacts_dir / "custody.sig").write_bytes(cust_sig_path.read_bytes())
    print(f"{_c('1;32', '[+] Remote case bundle ready:')} {out_dir} ({nbytes} streamed bytes)")
    print(f"    Verify:  toolkit verify {out_dir}")
    print(f"    Triage:  toolkit triage {out_dir}")
    print(f"    Report:  toolkit report {out_dir} --format html --redact-secrets --output {out_dir / 'report.html'}")
    print(f"    PubKey:  {pub_key}")
    return 0


def _resolve_case_source(case_path: Path) -> Path:
    if not case_path.exists():
        raise FileNotFoundError(f"Case path does not exist: {case_path}")
    if case_path.is_dir() and (case_path / "artifacts").is_dir() and not (case_path / "manifest.json").exists():
        return case_path / "artifacts"
    if case_path.is_dir() and (case_path / "artifacts" / "manifest.json").is_file():
        return case_path / "artifacts"
    return case_path


def _analyst_keypair(case_dir: Path) -> tuple[Path, Path]:
    """Reuse one analyst key kept outside every case folder."""
    priv, pub = KEY_DIR / "ed25519_priv.pem", KEY_DIR / "ed25519_pub.pem"
    KEY_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not priv.is_file():
        generate_ed25519_keypair(priv, pub)
    else:
        # Recover a missing public key from the private key, and reject a mismatch.
        from cryptography.hazmat.primitives import serialization
        from evidence.signing import load_private_key, load_public_key

        private_key = load_private_key(priv)
        derived_public = private_key.public_key()
        if pub.is_file():
            existing_public = load_public_key(pub)
            derived_bytes = derived_public.public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            existing_bytes = existing_public.public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            if derived_bytes != existing_bytes:
                raise ValueError("Analyst public key does not match the private key")
        else:
            pub.write_bytes(derived_public.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ))
    # Public copy for sharing; verify never trusts it.
    (case_dir / "keys").mkdir(exist_ok=True)
    (case_dir / "keys" / "ed25519_pub.pem").write_bytes(pub.read_bytes())
    return priv, pub


def _resolve_public_key(case_path: Path, explicit_key: str | None) -> Path | None:
    """Trust only a key the analyst holds, never one shipped inside the case."""
    if explicit_key:
        return Path(explicit_key)
    trusted = KEY_DIR / "ed25519_pub.pem"
    return trusted if trusted.is_file() else None


def _verification_state(hashes_valid: bool | None, signature_valid: bool | None, custody_valid: bool | None) -> str:
    """Only call a case verified when every integrity layer was checked and passed."""
    checks = (hashes_valid, signature_valid, custody_valid)
    if any(check is False for check in checks):
        return "FAILED"
    if all(check is True for check in checks):
        return "VERIFIED"
    return "INCOMPLETE"


def _cmd_evidence_verify(args: argparse.Namespace) -> int:
    case_path = Path(args.case)
    if not case_path.exists():
        raise FileNotFoundError(f"Case path does not exist: {case_path}")
    manifest_path = case_path / "manifest.json"
    bundle_tar = case_path / "bundle.tar"
    sig_path = case_path / "manifest.sig"
    custody_path = case_path / "custody.jsonl"
    pub_key = _resolve_public_key(case_path, args.public_key)

    if manifest_path.is_file() and bundle_tar.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        sig_bytes = sig_path.read_bytes() if sig_path.is_file() else None
        tar_res = verify_tar_against_manifest(bundle_tar, manifest, sig_bytes, pub_key)
        cust_sig = case_path / "custody.sig"
        cust_valid, cust_err = (
            verify_custody_chain_jsonl(
                custody_path, sig_path=cust_sig, pub_key_path=pub_key,
                require_signature=pub_key is not None,
            )
            if custody_path.is_file()
            else (None, [])
        )
        state = _verification_state(
            bool(tar_res["all_hashes_match"]), tar_res["signature_valid"], cust_valid
        )
        if getattr(args, "json", False):
            out = {
                "verification_state": state,
                "tar_verification": tar_res,
                "custody_valid": cust_valid,
                "custody_errors": cust_err,
            }
            print(json.dumps(out, indent=2, sort_keys=True))
        else:
            badge = _c("1;32", "[VERIFIED]") if state == "VERIFIED" else _c("1;33", "[INCOMPLETE]") if state == "INCOMPLETE" else _c("1;31", "[FAILED]")
            print(f"{badge} Bundle: {bundle_tar.name} ({len(manifest.get('artifacts', []))} artifacts)")
            print(f"  SHA-256 Hashes : {'PASS' if tar_res['all_hashes_match'] else 'FAIL'} (mismatches={len(tar_res['mismatches'])}, missing={len(tar_res['missing_in_tar'])}, extra={len(tar_res['extra_in_tar'])})")
            print(f"  Ed25519 Sig    : {'PASS' if tar_res['signature_valid'] is True else 'NOT CHECKED' if tar_res['signature_valid'] is None else 'FAIL'}")
            print(f"  Custody Chain  : {'PASS' if cust_valid is True else 'ABSENT' if cust_valid is None else 'FAIL'}")
        return 0 if state == "VERIFIED" else 1

    src = _resolve_case_source(case_path)
    report = replay_case(src, public_key_path=pub_key)
    manifest_integrity = report["integrity"]["manifest"]
    signature_integrity = manifest_integrity.get("signature") or {}
    custody_integrity = report["integrity"]["custody"]
    state = _verification_state(
        manifest_integrity.get("valid"),
        signature_integrity.get("valid"),
        custody_integrity.get("valid"),
    )
    if getattr(args, "json", False):
        print(json.dumps({"verification_state": state, **report["integrity"]}, indent=2, sort_keys=True))
    else:
        badge = _c("1;32", "[VERIFIED]") if state == "VERIFIED" else _c("1;33", "[INCOMPLETE]") if state == "INCOMPLETE" else _c("1;31", "[FAILED]")
        print(f"{badge} Case: {case_path}")
        print(f"  Manifest : {report['integrity']['manifest'].get('valid')}")
        print(f"  Signature: {signature_integrity.get('valid')}")
        print(f"  Custody  : {report['integrity']['custody'].get('valid')}")
    return 0 if state == "VERIFIED" else 1


def _load_replay(args: argparse.Namespace) -> dict[str, Any]:
    case_path = Path(args.case)
    src = _resolve_case_source(case_path)
    pub = _resolve_public_key(case_path, getattr(args, "public_key", None))
    if getattr(args, "attack_stix", None):
        load_attack_stix(args.attack_stix)
    raw = replay_case(
        src,
        sigma_rule_dir=getattr(args, "sigma_rules", None),
        yara_rule_dir=getattr(args, "yara_rules", None),
        public_key_path=pub,
    )
    allow_path = getattr(args, "allowlist", None) or (DEFAULT_ALLOWLIST if DEFAULT_ALLOWLIST.is_file() else None)
    return enrich_and_rank_report(
        raw,
        src,
        allow_path,
        ioc_feed_path=getattr(args, "ioc_feed", None),
    )


def _print_styled_lines(lines: list[str]) -> None:
    for line in lines:
        safe = terminal_safe(line)
        up = safe.upper()
        if any(tok in up for tok in ("[CRITICAL", "[HIGH", "[!]", "CRITICAL RISK", "HIGH RISK")):
            print(_c("1;31", safe))
        elif any(tok in up for tok in ("[MEDIUM", "PARTIAL", "UNAVAILABLE", "MEDIUM RISK", "[--]")):
            print(_c("1;33", safe))
        elif any(tok in up for tok in ("[OK]", "CONSISTENT", "CLEAN / LOW RISK")):
            print(_c("1;32", safe))
        elif safe.startswith(("VERDICT:", "TOP 5", "CORRELATED", "RECONSTRUCTED", "MITRE", "ALL FINDINGS", "FULL PROCESS", "CRYPTOGRAPHIC")):
            print(_c("1;36", safe))
        else:
            print(safe)


def _cmd_triage(args: argparse.Namespace) -> int:
    report = _load_replay(args)
    _print_styled_lines(triage_view.render(report))
    return 0


def _cmd_findings(args: argparse.Namespace) -> int:
    report = _load_replay(args)
    _print_styled_lines(findings_view.render(report))
    return 0


def _cmd_sigma_features(_args: argparse.Namespace) -> int:
    print(json.dumps({
        "supported_features": SUPPORTED_SIGMA_FEATURES,
        "unsupported_features": UNSUPPORTED_SIGMA_FEATURES,
    }, indent=2))
    return 0


def _cmd_sigma_test(args: argparse.Namespace) -> int:
    events: list[dict[str, Any]] = []
    if args.case:
        cpath = Path(args.case)
        src = _resolve_case_source(cpath)
        rep = replay_case(src)
        snap = _load_snapshot_dir(cpath)
        procs = [dict(p) for p in rep.get("processes", [])]
        p_map = {p.get("pid"): p for p in procs if isinstance(p.get("pid"), int)}
        for p in procs:
            p.setdefault("_artifact_path", "volatile/processes.jsonl")
            par = p_map.get(p.get("ppid"))
            if par:
                p.setdefault("parent_comm", par.get("comm"))
                p.setdefault("parent_exe", par.get("exe_path") or par.get("comm"))
                p.setdefault("parent_cmdline", par.get("cmdline"))
        events.extend(procs)
        for s in snap.get("sockets") or []:
            sev = {**s, "_artifact_path": "volatile/sockets.jsonl"}
            proc = p_map.get(s.get("pid"))
            if proc:
                sev.setdefault("exe_path", proc.get("exe_path") or proc.get("comm"))
                sev.setdefault("comm", proc.get("comm"))
                sev.setdefault("cmdline", proc.get("cmdline"))
            events.append(sev)
        for pitem in (snap.get("persistence") or {}).get("items", []):
            events.append({**pitem, "_artifact_path": "persistence/persistence.json"})
        lf = snap.get("logs_and_files") or {}
        for ev in lf.get("audit_events", []):
            events.append({**ev, "_artifact_path": "logs/audit_events"})
        for ev in lf.get("auth_events", []):
            events.append({**ev, "_artifact_path": "logs/auth_events"})
        for t in rep.get("timeline", []):
            if t.get("source") not in ("persistence", "process", "socket"):
                events.append(t)
    elif args.events:
        raw = Path(args.events).read_text(encoding="utf-8")
        events = [json.loads(ln) for ln in raw.splitlines() if ln.strip()]
    res = evaluate_community_rules(events, args.rules)
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


def _cmd_attack_load_stix(args: argparse.Namespace) -> int:
    summary = load_attack_stix(args.stix_path)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _cmd_reconstruct(args: argparse.Namespace) -> int:
    report = _load_replay(args)
    recon = report.get("reconstructed_attack") or {}
    mitre = report.get("mitre_attack") or []
    tamper = report.get("tamper_assessment") or {}
    if getattr(args, "json", False):
        print(json.dumps({
            "case_id": report.get("case_id"),
            "overall_verdict": report.get("overall_verdict"),
            "overall_risk_score": report.get("overall_risk_score"),
            "reconstructed_attack": recon,
            "mitre_attack": mitre,
            "tamper_assessment": tamper,
        }, indent=2, sort_keys=True))
        return 0

    lines: list[str] = [
        f"VERDICT: {report.get('overall_verdict')} (Risk Score: {report.get('overall_risk_score')}/100)",
        f"Tamper Status: {tamper.get('status', 'CLEAN')}",
        "-" * 72,
        "RECONSTRUCTED ATTACK SEQUENCE",
        "-" * 72,
        f"Summary: {recon.get('summary', 'No attack sequence reconstructed.')}",
    ]
    for st in recon.get("stages") or []:
        ts = f"[{st['timestamp_utc']}] " if st.get("timestamp_utc") else ""
        lines.append(f"  Stage {st['stage_order']} ({st['tactic']}): {ts}{st['title']}")
        lines.append(f"    Evidence : {st.get('evidence_summary')}")
        if st.get("artifacts"):
            lines.append(f"    Artifacts: {', '.join(st['artifacts'])}")
        if st.get("mitre_techniques"):
            lines.append(f"    ATT&CK   : {', '.join(st['mitre_techniques'])}")
    auditd_activity = recon.get("auditd_activity") or {}
    auditd_observations = auditd_activity.get("observations") or []
    if auditd_observations:
        lines.extend([
            "",
            "AUDITD OBSERVED ACTIVITY",
            "-" * 72,
            f"Events: {auditd_activity.get('event_count', len(auditd_observations))} "
            f"(suspicious indicators: {auditd_activity.get('suspicious_indicator_count', 0)}; "
            f"unclassified observations: {auditd_activity.get('unclassified_observation_count', 0)})",
        ])
        for ev in auditd_observations[:20]:
            subject = ev.get("file_path") or ev.get("exe_path") or ev.get("comm") or "unknown subject"
            lines.append(
                f"  [{ev.get('timestamp_utc')}] serial={ev.get('audit_serial')} "
                f"type={ev.get('event_type')} pid={ev.get('pid', '?')} {subject} "
                f"({ev.get('classification')})"
            )
    if recon.get("causal_links"):
        lines.extend(["", "CAUSAL ARTIFACT GRAPH", "-" * 72])
        for lk in recon["causal_links"]:
            lines.append(f"  {lk['from']} --[{lk['relation']}]--> {lk['to']}")
    if mitre:
        lines.extend(["", f"MITRE ATT&CK MAPPING ({len(mitre)} techniques)", "-" * 72])
        for row in mitre:
            lines.append(f"  [{row['max_severity']}] {row['technique_id']:<10} {row['tactic']:<20} {row['name']} ({', '.join(row['sources'])})")
    _print_styled_lines(lines)
    return 0


def _cmd_ioc_extract(args: argparse.Namespace) -> int:
    src = _resolve_case_source(Path(args.case))
    print(json.dumps(extract_case_iocs(src), indent=2, sort_keys=True))
    return 0


def _cmd_ioc_match(args: argparse.Namespace) -> int:
    src = _resolve_case_source(Path(args.case))
    allow_path = getattr(args, "allowlist", None) or (DEFAULT_ALLOWLIST if DEFAULT_ALLOWLIST.is_file() else None)
    allow = load_allowlist(allow_path)
    res = match_case_iocs(src, args.feed, ignored_ips=allow["ignored_ips"])
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


def _cmd_process_tree(args: argparse.Namespace) -> int:
    report = _load_replay(args)
    _print_styled_lines(process_tree_view.render(report))
    return 0


def _cmd_timeline(args: argparse.Namespace) -> int:
    report = _load_replay(args)
    tl = list(report.get("timeline", []))
    gaps = list(report.get("timeline_gaps", []))

    if getattr(args, "journal", None):
        j_recs = parse_journald_export(Path(args.journal).read_bytes())
        j_entries = build_timeline(host_info=report.get("host_info"), journal_events=j_recs)
        tl.extend(e for e in j_entries if e.get("source") == "journald")
        tl.sort(key=lambda r: (str(r.get("timestamp_utc", "")), str(r.get("source", ""))))
        gaps = analyze_timeline_gaps(tl)

    if getattr(args, "min_gap", None):
        gaps = analyze_timeline_gaps(tl, min_quiet_gap_seconds=args.min_gap)

    if getattr(args, "json", False):
        print(json.dumps({"timeline": tl, "timeline_gaps": gaps}, indent=2, sort_keys=True))
        return 0

    for row in tl:
        prov = row.get("timestamp_provenance") or "unknown"
        print(f"{_c('36', str(row.get('timestamp_utc')))}  [{row.get('source')}|{prov}]  {terminal_safe(row.get('summary'))}")
    if gaps and getattr(args, "gaps", True):
        print(_c("1;33", f"\nMISSING-EVENT & PROVENANCE GAP ANALYSIS ({len(gaps)} findings)"))
        for g in gaps:
            print(_c("1;33", f"  [!] {g['gap_type']} ({g['severity']}): {g['reason']}"))
    if not tl:
        print("No timeline events recorded in this bundle.")
    return 0


def _parse_passwd_users(raw_text: str) -> list[dict[str, Any]]:
    users: list[dict[str, Any]] = []
    for ln in raw_text.splitlines():
        if not ln or ln.startswith("#"):
            continue
        parts = ln.split(":")
        if len(parts) >= 7:
            users.append({
                "username": parts[0],
                "uid": parts[2],
                "gid": parts[3],
                "home": parts[5],
                "shell": parts[6],
            })
    return users


def _load_snapshot_dir(case_path: Path) -> dict[str, Any]:
    src = _resolve_case_source(case_path)
    snap: dict[str, Any] = {}
    json_rels = [
        ("persistence", "persistence/persistence.json"),
        ("logs_and_files", "logs/logs_and_files.json"),
        ("packages", "packages/pkg_integrity.json"),
        ("stealth", "stealth/stealth.json"),
    ]
    jsonl_rels = [
        ("processes", "volatile/processes.jsonl"),
        ("sockets", "volatile/sockets.jsonl"),
        ("crossview", "crossview/checks.jsonl"),
    ]

    if src.is_dir():
        root_dir = (src / "artifacts") if (src / "artifacts").is_dir() and not (src / "volatile").is_dir() else src
        for key, rel in json_rels:
            p = root_dir / rel
            if p.is_file():
                snap[key] = json.loads(p.read_text(encoding="utf-8"))
        for key, rel in jsonl_rels:
            p = root_dir / rel
            if p.is_file():
                snap[key] = [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]
        passwd_p = root_dir / "host" / "etc" / "passwd"
        if passwd_p.is_file():
            snap["users"] = _parse_passwd_users(passwd_p.read_text(encoding="utf-8", errors="replace"))
        if not snap and (src / "bundle.tar").is_file():
            src = src / "bundle.tar"
    if src.is_file() and src.suffix.lower() in (".tar", ".gz", ".tgz"):
        rel_lookup = {rel: (key, False) for key, rel in json_rels}
        rel_lookup.update({rel: (key, True) for key, rel in jsonl_rels})
        with tarfile.open(src, "r:*") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                name = member.name.lstrip("./")
                if name == "host/etc/passwd":
                    raw_f = tf.extractfile(member)
                    if raw_f is not None:
                        snap["users"] = _parse_passwd_users(raw_f.read(2 * 1024 * 1024).decode("utf-8", errors="replace"))
                elif name in rel_lookup:
                    key, is_jsonl = rel_lookup[name]
                    raw_f = tf.extractfile(member)
                    if raw_f is None:
                        continue
                    text = raw_f.read(32 * 1024 * 1024).decode("utf-8", errors="replace")
                    if is_jsonl:
                        snap[key] = [json.loads(ln) for ln in text.splitlines() if ln.strip()]
                    else:
                        snap[key] = json.loads(text)
    return snap


def _cmd_baseline_record(args: argparse.Namespace) -> int:
    import resource
    t0 = time.monotonic()
    case_path = Path(args.case)
    report = _load_replay(args)
    snap = _load_snapshot_dir(case_path)
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    rss_kb = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    bundle_tar = case_path / "bundle.tar"
    bundle_bytes = bundle_tar.stat().st_size if bundle_tar.is_file() else 0
    store = EvidenceStore(args.db)
    try:
        cid = store.record_collection_snapshot(
            case_id=str(report.get("case_id") or case_path.name),
            snapshot=snap,
            report=report,
            elapsed_ms=elapsed_ms,
            rss_kb=rss_kb,
            bundle_bytes=bundle_bytes,
        )
    finally:
        store.close()
    print(json.dumps({
        "recorded_collection_id": cid,
        "case_id": report.get("case_id"),
        "db": str(args.db),
        "elapsed_ms": elapsed_ms,
        "rss_kb": rss_kb,
        "bundle_bytes": bundle_bytes,
    }, indent=2))
    return 0


def _cmd_baseline_record_failure(args: argparse.Namespace) -> int:
    store = EvidenceStore(args.db)
    try:
        fid = store.record_collection_failure(
            case_id=args.case_id,
            hostname=args.hostname,
            exit_code=args.exit_code,
            error_message=args.error,
            collector_mode=args.mode,
        )
    finally:
        store.close()
    print(json.dumps({"recorded_failure_id": fid, "hostname": args.hostname, "exit_code": args.exit_code}, indent=2))
    return 0


def _cmd_baseline_report(args: argparse.Namespace) -> int:
    store = EvidenceStore(args.db)
    try:
        trend = store.generate_baseline_trend_report(hostname=getattr(args, "host", None))
    finally:
        store.close()
    if args.format == "json":
        print(json.dumps(trend, indent=2, sort_keys=True))
    else:
        ts_chk = trend.get("timestamp_integrity_check") or {}
        lines = [
            "# Longitudinal Historical Baseline & Trend Report",
            "",
            f"- Collections recorded: {trend['collections_count']} across {trend.get('distinct_hosts_count', 1)} host(s)",
            f"- Reboots detected (`boot_id` shifts): {trend.get('reboots_detected', 0)}",
            f"- Missed scheduled intervals: {trend.get('missed_collections_total', 0)}",
            f"- Collection failures logged: {trend.get('failures_count', 0)}",
            f"- Timestamp monotonicity check: {'PASS (strictly chronological, non-backdated)' if ts_chk.get('all_monotonic_non_backdated') else 'ANOMALY DETECTED'}",
            f"- Pre-existing compromise in initial baseline: {trend['pre_existing_compromise_in_baseline']}",
            "",
            "## Per-Host Summary & Resource Usage",
            "",
            "| Hostname | Runs | Span (hrs) | Reboots | Missed | Failures | Avg Elapsed ms | Max RSS KB | Avg Bundle B |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
        for hname, hmeta in sorted((trend.get("hosts_summary") or {}).items()):
            lines.append(
                f"| `{hname}` | {hmeta['collections']} | {hmeta['span_hours']} | "
                f"{hmeta['reboots_detected']} | {hmeta['missed_intervals']} | {hmeta['failures_count']} | "
                f"{hmeta['avg_elapsed_ms']} | {hmeta['max_rss_kb']} | {hmeta['avg_bundle_bytes']} |"
            )
        lines.extend([
            "",
            "## Collection Runs",
            "",
            "| Run | Host | Case ID | Collected (UTC) | Verdict | Risk Score | Procs | Sockets | Persistence | Findings | RSS KB | Elapsed ms |",
            "|---|---|---|---|---|---|---|---|---|---|---|---|",
        ])
        for r in trend["runs"]:
            res = r.get("resources") or {}
            lines.append(
                f"| #{r['run_index']} | `{r['hostname']}` | `{r['case_id']}` | `{r['collected_at_utc']}` | "
                f"{r['overall_verdict']} | {r['overall_risk_score']}/100 | {r['processes_count']} | "
                f"{r['sockets_count']} | {r['persistence_count']} | {r['findings_count']} | "
                f"{res.get('rss_kb', 0)} | {res.get('elapsed_ms', 0)} |"
            )
        if trend.get("collection_failures"):
            lines.extend(["", "## Recorded Collection Failures", ""])
            for fl in trend["collection_failures"]:
                lines.append(f"- `[{fl['occurred_at_utc']}]` host=`{fl['hostname']}` case=`{fl['case_id']}` exit={fl['exit_code']}: `{fl['error_message']}`")
        if trend["pre_existing_compromise_in_baseline"]:
            lines.extend(["", "## Pre-Existing Baseline Alerts (Present in Run #1)", ""])
            for f in trend["pre_existing_baseline_findings"]:
                lines.append(f"- **[{f['severity']}] {f['id']}** on `{f['target']}`")
        lines.extend([
            "",
            "## Normal vs Suspicious Change Classification Methodology",
            "",
        ])
        for cls, desc in (trend.get("drift_methodology") or {}).items():
            lines.append(f"- **`{cls}`:** {desc}")
        lines.extend(["", "## Sequential Drift Across Collections", ""])
        for tr in trend["transitions"]:
            lines.append(
                f"### [{tr.get('hostname', 'host')}] `{tr['from_case']}` -> `{tr['to_case']}` "
                f"[{tr.get('classification', 'UNKNOWN')}] (Risk Delta: `{tr['risk_score_delta']:+d}`, "
                f"Reboot: `{tr.get('reboot_detected', False)}`, Missed Intervals: `{tr.get('missed_intervals', 0)}`)"
            )
            if tr.get("triage_rationale"):
                lines.append(f"- Rationale: {tr['triage_rationale']}")
            for k, v in sorted(tr["diff_summary"].items()):
                lines.append(f"- `{k}`: {v}")
            for nf in tr["new_findings"]:
                lines.append(f"- **NEW FINDING:** `{nf['id']}` (`{nf['target']}`)")
            lines.append("")
        text = "\n".join(lines)
        if getattr(args, "output", None):
            out_p = Path(args.output).resolve()
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(text + "\n", encoding="utf-8")
            print(f"[+] Baseline trend report saved: file://{out_p}")
        else:
            print(text)
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    base = _load_snapshot_dir(Path(args.baseline))
    curr = _load_snapshot_dir(Path(args.current))
    diff_res = diff_snapshots(base, curr)
    if getattr(args, "format", "json") == "text":
        sm = diff_res["summary"]
        lines = [
            "HISTORICAL BASELINE COMPARISON",
            "-" * 72,
            f"Persistence changes : {sm['persistence_changes']}",
            f"Package changes     : {sm['package_changes']}",
            f"Metadata changes    : {sm['metadata_changes']}",
            f"Process changes     : {sm['process_changes']}",
            f"Socket changes      : {sm['socket_changes']}",
            f"Cross-view changes  : {sm['crossview_changes']}",
            f"Stealth/DNS changes : {sm['stealth_changes']}",
        ]
        for ch in diff_res["persistence_changes"]:
            context = ch.get("current_context") or ch.get("baseline_context") or {}
            kind = context.get("kind") or ch.get("kind") or "persistence artifact"
            tag = "[CHANGE]"
            lines.append(f"  {tag} Persistence {ch['change']} ({kind}): {ch['path']}")
            for unit_path in context.get("referenced_by") or ch.get("referenced_by") or []:
                lines.append(f"           Referenced by systemd unit: {unit_path}")
            if ch.get("changed_fields"):
                lines.append(f"           Changed fields: {', '.join(ch['changed_fields'])}")
        for ch in diff_res["process_changes"]:
            if ch.get("suspicious") or ch["change"] == "NEW_PROCESS":
                tag = "[HIGH]" if ch.get("suspicious") else "[INFO]"
                lines.append(f"  {tag} Process {ch['change']}: {ch['signature']} (pid={ch.get('pid')})")
        for ch in diff_res["socket_changes"][:20]:
            lines.append(f"  [MEDIUM] Socket {ch['change']}: {ch['protocol']} {ch['local']} -> {ch['remote']} ({ch['state']})")
        for ch in diff_res["stealth_changes"]:
            lines.append(f"  [HIGH] Stealth/DNS {ch['change']}: {ch['path']}")
        for ch in diff_res["crossview_changes"]:
            lines.append(f"  [CRITICAL] Cross-view {ch['domain']}: {ch['baseline_status']} -> {ch['current_status']}")
        _print_styled_lines(lines)
    else:
        print(json.dumps(diff_res, indent=2, sort_keys=True))
    return 0


def _cmd_replay(args: argparse.Namespace) -> int:
    report = _load_replay(args)
    rendered = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False)
    if args.output:
        out_p = Path(args.output).resolve()
        out_p.write_text(rendered + "\n", encoding="utf-8")
        print(f"[+] Wrote replay JSON -> file://{out_p}")
    else:
        print(rendered)
    return 0


def _cmd_tui(args: argparse.Namespace) -> int:
    case_path = Path(args.case)
    src = _resolve_case_source(case_path)
    pub = _resolve_public_key(case_path, args.public_key)
    tui_args = [str(src)]
    if pub:
        tui_args.extend(["--public-key", str(pub)])
    if getattr(args, "allowlist", None):
        tui_args.extend(["--allowlist", str(args.allowlist)])
    return tui_app.main(tui_args)


def _cmd_report(args: argparse.Namespace) -> int:
    report = _load_replay(args)
    redact_fn = _redact_text if args.redact_secrets else None
    if args.format == "json":
        out = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False)
        if redact_fn:
            out = redact_fn(out)
    elif args.format == "html":
        out = render_visual_html(report, redact_fn=redact_fn)
    elif args.format == "text":
        out = "\n".join(terminal_safe(line) for line in triage_view.render(report))
        if redact_fn:
            out = redact_fn(out)
    else:
        out = render_markdown(report)
        if redact_fn:
            out = redact_fn(out)

    if args.output:
        out_p = Path(args.output).resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(out + "\n", encoding="utf-8")
        uri = f"file://{out_p}"
        print(f"{_c('1;32', '[+] Report saved:')} {uri}")
        if getattr(args, "open_browser", False) and args.format == "html":
            subprocess.Popen(["xdg-open", uri], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    else:
        print(out)
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    report = _load_replay(args)
    if args.format == "stix":
        out = json.dumps(build_stix_bundle(report), indent=2, sort_keys=True, ensure_ascii=False)
    elif args.format == "navigator":
        out = json.dumps(build_navigator_layer(report), indent=2, sort_keys=True, ensure_ascii=False)
    else:
        out = export_plaso_jsonl(report).rstrip("\n")
    if args.output:
        out_p = Path(args.output).resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(out + "\n", encoding="utf-8")
        print(f"{_c('1;32', '[+] Export saved:')} file://{out_p}")
    else:
        print(out)
    return 0


def _cmd_certificate(args: argparse.Namespace) -> int:
    case_path = Path(args.case)
    src = _resolve_case_source(case_path)
    report = _load_replay(args)
    manifest_path = (src / "manifest.json") if (src / "manifest.json").is_file() else (case_path / "manifest.json")
    manifest_bytes = manifest_path.read_bytes() if manifest_path.is_file() else None
    manifest = json.loads(manifest_bytes) if manifest_bytes else {}
    if args.format == "html":
        cert = render_bsa_s63_html(report, manifest=manifest, manifest_bytes=manifest_bytes)
    else:
        cert = render_bsa_s63_certificate(report, manifest=manifest, manifest_bytes=manifest_bytes)

    if args.output:
        out_p = Path(args.output).resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(cert, encoding="utf-8")
        uri = f"file://{out_p}"
        print(f"{_c('1;32', '[+] BSA Section 63 certificate saved:')} {uri}")
        if getattr(args, "open_browser", False) and args.format == "html":
            subprocess.Popen(["xdg-open", uri], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    else:
        print(cert)
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    cmd = [str(LAB_DIR / "run_safe_local_demo.sh")]
    if args.keep:
        cmd.append("--keep")
    if args.output:
        cmd.extend(["--output", args.output])
    return subprocess.run(cmd).returncode


def _cmd_benchmark(args: argparse.Namespace) -> int:
    cmd = [str(LAB_DIR / "benchmark.sh")]
    if getattr(args, "json", False):
        cmd.append("--json")
    return subprocess.run(cmd).returncode


def _cmd_lab_status(_args: argparse.Namespace) -> int:
    status = {
        "safe_demo": str(LAB_DIR / "run_safe_local_demo.sh"),
        "benchmark": str(LAB_DIR / "benchmark.sh"),
        "ground_truth": str(LAB_DIR / "ground_truth.yaml"),
        "tier_scripts": [
            str(LAB_DIR / "setup_tier1_ctf.sh"),
            str(LAB_DIR / "setup_tier2_evasion.sh"),
            str(LAB_DIR / "setup_tier3_preload.sh"),
            str(LAB_DIR / "setup_tier4_kernel.sh"),
        ],
    }
    print(json.dumps(status, indent=2))
    return 0


def _cmd_lab_tier(args: argparse.Namespace) -> int:
    mapping = {
        "1": "setup_tier1_ctf.sh",
        "2": "setup_tier2_evasion.sh",
        "3": "setup_tier3_preload.sh",
        "4": "setup_tier4_kernel.sh",
    }
    cmd = [str(LAB_DIR / mapping[args.tier])]
    if args.confirm_lab_vm:
        cmd.append("--confirm-lab-vm")
    if args.cleanup:
        cmd.append("--cleanup")
    return subprocess.run(cmd).returncode


def _add_collect_args(sp: argparse.ArgumentParser) -> None:
    sp.add_argument("--dry-run", action="store_true", help="Probe kernel sandbox & host capabilities without collecting")
    sp.add_argument("--output", help="Case output directory (on workstation or external media)")
    sp.add_argument("--profile", default="standard", choices=["quick", "standard", "full", "targeted"])
    sp.add_argument("--case-id", default="case-001")
    sp.add_argument("--examiner", default="Lead Responder")
    sp.add_argument("--authority", default="IR-2026-000")
    sp.add_argument("--tlp", default="AMBER", choices=["WHITE", "GREEN", "AMBER", "RED"])
    sp.add_argument("--seccomp-only", action="store_true", help="Fallback for unprivileged runs to read /proc/<pid>/exe")
    sp.add_argument("--allow-same-dev", action="store_true", help="Allow collector metadata on the same filesystem as the host root (for controlled local testing)")
    sp.add_argument("--include-host-collectors", action="store_true", help="Also run persistence, logs, packages & stealth checks")
    sp.add_argument("--sign-key", help="PEM Ed25519 private key path (auto-generated if omitted)")
    sp.set_defaults(func=_cmd_local_collect)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="toolkit", add_help=False)
    parser.add_argument("-h", "--help", action="store_true", dest="root_help")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("version").set_defaults(func=_cmd_version)
    sub.add_parser("doctor").set_defaults(func=_cmd_doctor)

    prof = sub.add_parser("profiles")
    prof_sub = prof.add_subparsers(dest="profiles_cmd", required=True)
    prof_sub.add_parser("list").set_defaults(func=_cmd_profiles_list)

    _add_collect_args(sub.add_parser("collect"))

    loc = sub.add_parser("local")
    loc_sub = loc.add_subparsers(dest="local_cmd", required=True)
    _add_collect_args(loc_sub.add_parser("collect"))

    rem = sub.add_parser("remote")
    rem_sub = rem.add_subparsers(dest="remote_cmd", required=True)
    rc = rem_sub.add_parser("collect")
    rc.add_argument("target", help="SSH destination [user@]host")
    rc.add_argument("--output", required=True, help="Local workstation case output directory")
    rc.add_argument("--profile", default="standard", choices=["quick", "standard", "full", "targeted"])
    rc.add_argument("--case-id", default="case-001")
    rc.add_argument("--examiner", default="Lead Responder")
    rc.add_argument("--authority", default="IR-2026-000")
    rc.add_argument("--tlp", default="AMBER", choices=["WHITE", "GREEN", "AMBER", "RED"])
    rc.add_argument("--known-hosts")
    rc.add_argument("--identity")
    rc.add_argument("--remote-bin", default="toolkit-collect-static")
    rc.set_defaults(func=_cmd_remote_collect)

    v_sp = sub.add_parser("verify")
    v_sp.add_argument("case")
    v_sp.add_argument("--public-key")
    v_sp.add_argument("--json", action="store_true")
    v_sp.set_defaults(func=_cmd_evidence_verify)

    ev = sub.add_parser("evidence")
    ev_sub = ev.add_subparsers(dest="evidence_cmd", required=True)
    ev_v = ev_sub.add_parser("verify")
    ev_v.add_argument("case")
    ev_v.add_argument("--public-key")
    ev_v.add_argument("--json", action="store_true")
    ev_v.set_defaults(func=_cmd_evidence_verify)

    for cmd_name, fn in [
        ("triage", _cmd_triage),
        ("findings", _cmd_findings),
        ("process-tree", _cmd_process_tree),
        ("timeline", _cmd_timeline),
    ]:
        sp = sub.add_parser(cmd_name)
        sp.add_argument("case")
        sp.add_argument("--public-key")
        sp.add_argument("--allowlist")
        sp.add_argument("--ioc-feed", help="Optional MISP JSON or abuse.ch CSV/JSON IOC feed")
        if cmd_name == "timeline":
            sp.add_argument("--journal", help="Optional raw `journalctl -o json` export file")
            sp.add_argument("--gaps", action="store_true", default=True, help="Show missing-event and provenance gap analysis")
            sp.add_argument("--json", action="store_true", help="Emit timeline + provenance + gaps as JSON")
            sp.add_argument("--min-gap", type=int, help="Quiet-window threshold in seconds (default 900)")
        sp.set_defaults(func=fn)

    rc_sp = sub.add_parser("reconstruct")
    rc_sp.add_argument("case")
    rc_sp.add_argument("--public-key")
    rc_sp.add_argument("--allowlist")
    rc_sp.add_argument("--ioc-feed", help="Optional MISP JSON or abuse.ch CSV/JSON IOC feed")
    rc_sp.add_argument("--attack-stix", help="Optional MITRE ATT&CK STIX enterprise-attack.json path")
    rc_sp.add_argument("--json", action="store_true")
    rc_sp.set_defaults(func=_cmd_reconstruct)

    sig_p = sub.add_parser("sigma")
    sig_sub = sig_p.add_subparsers(dest="sigma_cmd", required=True)
    sig_sub.add_parser("features").set_defaults(func=_cmd_sigma_features)
    sig_t = sig_sub.add_parser("run")
    sig_t.add_argument("--rules", required=True, help="Directory of Sigma YAML/JSON rules")
    sig_t.add_argument("--case", help="Optional collected case to scan")
    sig_t.add_argument("--events", help="Optional JSONL event file to scan")
    sig_t.set_defaults(func=_cmd_sigma_test)

    atk_p = sub.add_parser("attack")
    atk_sub = atk_p.add_subparsers(dest="attack_cmd", required=True)
    atk_stix = atk_sub.add_parser("load-stix")
    atk_stix.add_argument("stix_path", help="Path to enterprise-attack.json STIX bundle")
    atk_stix.set_defaults(func=_cmd_attack_load_stix)

    ioc_p = sub.add_parser("ioc")
    ioc_sub = ioc_p.add_subparsers(dest="ioc_cmd", required=True)
    ioc_ext = ioc_sub.add_parser("extract")
    ioc_ext.add_argument("case")
    ioc_ext.set_defaults(func=_cmd_ioc_extract)
    ioc_m = ioc_sub.add_parser("match")
    ioc_m.add_argument("case")
    ioc_m.add_argument("--feed", required=True, help="MISP JSON or abuse.ch CSV/JSON feed path")
    ioc_m.add_argument("--allowlist")
    ioc_m.set_defaults(func=_cmd_ioc_match)

    df = sub.add_parser("diff")
    df.add_argument("baseline")
    df.add_argument("current")
    df.add_argument("--format", default="json", choices=["json", "text"])
    df.set_defaults(func=_cmd_diff)

    bl_p = sub.add_parser("baseline")
    bl_sub = bl_p.add_subparsers(dest="baseline_cmd", required=True)
    bl_rec = bl_sub.add_parser("record")
    bl_rec.add_argument("case")
    bl_rec.add_argument("--db", required=True, help="Longitudinal SQLite database path")
    bl_rec.add_argument("--allowlist")
    bl_rec.add_argument("--ioc-feed")
    bl_rec.set_defaults(func=_cmd_baseline_record)
    bl_rep = bl_sub.add_parser("report")
    bl_rep.add_argument("--db", required=True)
    bl_rep.add_argument("--host")
    bl_rep.add_argument("--format", default="markdown", choices=["markdown", "text", "json"])
    bl_rep.add_argument("--output")
    bl_rep.set_defaults(func=_cmd_baseline_report)
    bl_fail = bl_sub.add_parser("record-failure")
    bl_fail.add_argument("--db", required=True, help="Longitudinal SQLite database path")
    bl_fail.add_argument("--hostname", required=True)
    bl_fail.add_argument("--case-id", required=True)
    bl_fail.add_argument("--exit-code", type=int, required=True)
    bl_fail.add_argument("--error", required=True)
    bl_fail.add_argument("--mode", default="scheduled")
    bl_fail.set_defaults(func=_cmd_baseline_record_failure)

    rp = sub.add_parser("replay")
    rp.add_argument("case")
    rp.add_argument("--sigma-rules")
    rp.add_argument("--yara-rules")
    rp.add_argument("--public-key")
    rp.add_argument("--allowlist")
    rp.add_argument("--output")
    rp.set_defaults(func=_cmd_replay)

    tu = sub.add_parser("tui")
    tu.add_argument("case")
    tu.add_argument("--public-key")
    tu.add_argument("--allowlist")
    tu.set_defaults(func=_cmd_tui)

    rep = sub.add_parser("report")
    rep.add_argument("case")
    rep.add_argument("--format", default="markdown", choices=["text", "json", "markdown", "html"])
    rep.add_argument("--redact-secrets", action="store_true")
    rep.add_argument("--open", action="store_true", dest="open_browser", help="Open saved HTML report in browser")
    rep.add_argument("--public-key")
    rep.add_argument("--allowlist")
    rep.add_argument("--output")
    rep.set_defaults(func=_cmd_report)

    ex = sub.add_parser("export")
    ex.add_argument("case")
    ex.add_argument("--format", required=True, choices=["stix", "navigator", "plaso"])
    ex.add_argument("--public-key")
    ex.add_argument("--allowlist")
    ex.add_argument("--output")
    ex.set_defaults(func=_cmd_export)

    ct = sub.add_parser("certificate")
    ct.add_argument("case")
    ct.add_argument("--template", default="bsa-s63", choices=["bsa-s63"])
    ct.add_argument("--format", default="markdown", choices=["markdown", "html"])
    ct.add_argument("--open", action="store_true", dest="open_browser", help="Open saved HTML certificate in browser")
    ct.add_argument("--public-key")
    ct.add_argument("--allowlist")
    ct.add_argument("--output")
    ct.set_defaults(func=_cmd_certificate)

    dm = sub.add_parser("demo")
    dm.add_argument("--keep", action="store_true")
    dm.add_argument("--output")
    dm.set_defaults(func=_cmd_demo)

    bm = sub.add_parser("benchmark")
    bm.add_argument("--json", action="store_true")
    bm.set_defaults(func=_cmd_benchmark)

    lb = sub.add_parser("lab")
    lb_sub = lb.add_subparsers(dest="lab_cmd", required=True)
    lb_sub.add_parser("status").set_defaults(func=_cmd_lab_status)
    lb_sub.add_parser("benchmark").set_defaults(func=_cmd_benchmark)
    lt = lb_sub.add_parser("run-tier")
    lt.add_argument("tier", choices=["1", "2", "3", "4"])
    lt.add_argument("--confirm-lab-vm", action="store_true")
    lt.add_argument("--cleanup", action="store_true")
    lt.set_defaults(func=_cmd_lab_tier)

    return parser


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not raw_argv or raw_argv[0] in ("-h", "--help"):
        _print_clean_help()
        return 0
    parser = build_parser()
    args = parser.parse_args(raw_argv)
    if not getattr(args, "command", None) or getattr(args, "root_help", False):
        _print_clean_help()
        return 0
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("\ntoolkit: interrupted", file=sys.stderr)
        return 130
    except BrokenPipeError:
        # Output was piped to something like `head`; exit quietly without a traceback.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    except (FileNotFoundError, ValueError, ReplayError, json.JSONDecodeError) as exc:
        print(f"toolkit: error: {terminal_safe(exc)}", file=sys.stderr)
        return 2
    except (RuntimeError, OSError) as exc:  # e.g. SSH connection or host-key failures
        print(f"toolkit: error: {terminal_safe(exc)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
