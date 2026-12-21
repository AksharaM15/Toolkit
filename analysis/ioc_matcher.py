"""IOC extraction, MISP / abuse.ch feed loading, and CIDR-aware IP allowlist matching."""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import tarfile
from pathlib import Path
from typing import Any

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
_URL_RE = re.compile(r"\bhttps?://([A-Za-z0-9.-]+)(?::\d+)?(?:/[^\s\"'<>]*)?", re.IGNORECASE)
_HOST_FROM_URL = re.compile(r"https?://([^/:]+)", re.IGNORECASE)


def _extract_ips(text: str) -> set[str]:
    found: set[str] = set()
    for match in _IPV4_RE.findall(text):
        try:
            ip = str(ipaddress.ip_address(match))
            found.add(ip)
        except ValueError:
            pass
    return found


def is_ip_ignored(ip_str: str, ignored_ips: set[str] | list[str]) -> bool:
    """Check exact IP or CIDR subnet membership safely via stdlib ipaddress."""
    if not ignored_ips or not ip_str:
        return False
    try:
        target = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return ip_str.strip() in ignored_ips
    for rule in ignored_ips:
        r = rule.strip()
        if not r:
            continue
        if "/" in r:
            try:
                if target in ipaddress.ip_network(r, strict=False):
                    return True
            except ValueError:
                continue
        else:
            try:
                if target == ipaddress.ip_address(r):
                    return True
            except ValueError:
                if ip_str.strip() == r:
                    return True
    return False


def _normalize_ioc_record(itype: str, value: str, source: str, desc: str = "") -> dict[str, str] | None:
    val = value.strip()
    if not val:
        return None
    if ":" in val and itype in ("ip-dst|port", "ip-src|port", "ip:port"):
        val = val.split(":", 1)[0].strip()
    elif "|" in val and itype in ("ip-dst|port", "ip-src|port"):
        val = val.split("|", 1)[0].strip()
    low_t = itype.lower()
    if any(k in low_t for k in ("ip", "ipv4", "ipv6")) and "url" not in low_t:
        kind = "ip"
        try:
            val = str(ipaddress.ip_address(val))
        except ValueError:
            return None
    elif "sha256" in low_t:
        kind = "sha256"
        val = val.lower()
    elif "md5" in low_t:
        kind = "md5"
        val = val.lower()
    elif "url" in low_t:
        kind = "url"
    elif any(k in low_t for k in ("domain", "hostname")):
        kind = "domain"
        val = val.lower()
    else:
        if _IPV4_RE.fullmatch(val):
            kind = "ip"
        elif val.startswith(("http://", "https://")):
            kind = "url"
        elif len(val) == 64 and all(c in "0123456789abcdefABCDEF" for c in val):
            kind = "sha256"
            val = val.lower()
        else:
            kind = "domain"
            val = val.lower()
    return {"type": kind, "value": val, "source": source, "description": desc[:160]}


def load_ioc_feed(feed_path: str | Path) -> list[dict[str, str]]:
    """Parse MISP JSON, abuse.ch Feodo/URLhaus CSV, ThreatFox JSON, or flat IOC JSON/CSV."""
    path = Path(feed_path)
    text = path.read_text(encoding="utf-8", errors="replace").strip()
    items: list[dict[str, str]] = []
    if not text:
        return items

    if text.startswith("{") or text.startswith("["):
        data = json.loads(text)
        # 1. MISP Event JSON: {"Event": {"Attribute": [...]}}
        if isinstance(data, dict) and isinstance(data.get("Event"), dict):
            ev = data["Event"]
            ev_info = str(ev.get("info") or "MISP Event")
            for attr in ev.get("Attribute") or []:
                rec = _normalize_ioc_record(
                    str(attr.get("type") or ""),
                    str(attr.get("value") or ""),
                    f"MISP:{ev_info}",
                    str(attr.get("comment") or ev_info),
                )
                if rec:
                    items.append(rec)
            return items
        # 2. MISP attribute response list / ThreatFox JSON / generic list
        rows: list[Any] = []
        if isinstance(data, list):
            rows = data
        elif isinstance(data, dict):
            for key in ("data", "response", "indicators", "Attribute"):
                if isinstance(data.get(key), list):
                    rows = data[key]
                    break
                if isinstance(data.get(key), dict) and isinstance(data[key].get("Attribute"), list):
                    rows = data[key]["Attribute"]
                    break
            if not rows and "1" in data:  # ThreatFox export keyed by numeric IDs
                for k, v in data.items():
                    if isinstance(v, list):
                        rows.extend(v)
        for row in rows:
            if not isinstance(row, dict):
                continue
            itype = str(row.get("type") or row.get("ioc_type") or "")
            val = str(row.get("value") or row.get("ioc") or row.get("ioc_value") or row.get("ip") or row.get("url") or "")
            src = str(row.get("source") or row.get("threat_type") or row.get("malware_printable") or "IOC_FEED")
            desc = str(row.get("comment") or row.get("malware") or row.get("reference") or "")
            rec = _normalize_ioc_record(itype, val, src, desc)
            if rec:
                items.append(rec)
        return items

    # CSV parsing (e.g., abuse.ch Feodo Tracker ipblocklist.csv or URLhaus csv)
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if not lines:
        return items
    first = lines[0]
    if "," not in first and _IPV4_RE.fullmatch(first.strip()):
        for ln in lines:
            rec = _normalize_ioc_record("ip", ln.strip(), f"feed:{path.name}", "Plain IP list")
            if rec:
                items.append(rec)
        return items

    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    if reader.fieldnames and any(fn in (reader.fieldnames or []) for fn in ("dst_ip", "ip", "ioc_value", "url", "sha256", "value")):
        for row in reader:
            val = (
                row.get("dst_ip") or row.get("ip") or row.get("url")
                or row.get("ioc_value") or row.get("sha256") or row.get("value") or ""
            )
            itype = row.get("ioc_type") or row.get("type") or ("url" if row.get("url") else "ip")
            desc = row.get("malware") or row.get("threat") or row.get("url_status") or row.get("status") or ""
            rec = _normalize_ioc_record(str(itype), str(val), f"abuse.ch:{path.name}", str(desc))
            if rec:
                items.append(rec)
    else:
        for row_list in csv.reader(io.StringIO("\n".join(lines))):
            if row_list:
                # URLhaus CSV format without header comments or Feodo positional CSV
                val = row_list[1] if len(row_list) > 1 and _IPV4_RE.fullmatch(row_list[1].strip()) else row_list[0]
                if len(row_list) > 2 and row_list[2].startswith(("http://", "https://")):
                    val = row_list[2]
                rec = _normalize_ioc_record("auto", val, f"abuse.ch:{path.name}", row_list[-1] if len(row_list) > 1 else "")
                if rec:
                    items.append(rec)
    return items


def extract_case_iocs(case_path: str | Path) -> dict[str, Any]:
    """Extract IPs, URLs, domains, and SHA-256 digests from a case bundle or tar."""
    cpath = Path(case_path)
    ips: dict[str, list[str]] = {}
    urls: dict[str, list[str]] = {}
    domains: dict[str, list[str]] = {}
    hashes: dict[str, list[str]] = {}

    def record(bucket: dict[str, list[str]], val: str, src: str) -> None:
        if val:
            srcs = bucket.setdefault(val, [])
            if src not in srcs:
                srcs.append(src)

    def inspect_text(rel: str, text: str) -> None:
        for ip in _extract_ips(text):
            if ip not in ("0.0.0.0", "127.0.0.1", "255.255.255.255"):
                record(ips, ip, rel)
        for m in _URL_RE.finditer(text):
            full_u = m.group(0)
            host = m.group(1).lower()
            record(urls, full_u, rel)
            if not _IPV4_RE.fullmatch(host):
                record(domains, host, rel)

    def ingest(rel: str, raw: bytes) -> None:
        if raw.startswith(b"\x7fELF"):
            return
        text = raw.decode("utf-8", errors="replace")
        if rel == "volatile/sockets.jsonl":
            for ln in text.splitlines():
                if not ln.strip():
                    continue
                try:
                    s = json.loads(ln)
                except json.JSONDecodeError:
                    continue
                for key in ("local_addr", "remote_addr"):
                    ip = str(s.get(key) or "")
                    if ip and ip not in ("0.0.0.0", "::", "127.0.0.1", "::1"):
                        record(ips, ip, rel)
        elif rel == "volatile/processes.jsonl":
            for ln in text.splitlines():
                if not ln.strip():
                    continue
                try:
                    p = json.loads(ln)
                except json.JSONDecodeError:
                    continue
                if p.get("exe_sha256"):
                    record(hashes, str(p["exe_sha256"]).lower(), f"{rel}:pid={p.get('pid')}")
                inspect_text(f"{rel}:pid={p.get('pid')}", str(p.get("cmdline") or ""))
        elif rel in ("persistence/persistence.json", "logs/logs_and_files.json", "stealth/stealth.json", "packages/pkg_integrity.json") or rel.startswith("host/"):
            inspect_text(rel, text)

    if cpath.is_dir():
        root = (cpath / "artifacts") if (cpath / "artifacts").is_dir() else cpath
        for p in sorted(root.rglob("*")):
            if p.is_file() and not p.is_symlink():
                rel = p.relative_to(root).as_posix()
                if rel.startswith(("volatile/", "persistence/", "logs/", "stealth/", "packages/", "host/")):
                    ingest(rel, p.read_bytes()[:4 * 1024 * 1024])
    elif cpath.is_file() and cpath.suffix.lower() in (".tar", ".gz", ".tgz"):
        with tarfile.open(cpath, "r:*") as tf:
            for m in tf.getmembers():
                if m.isfile():
                    rel = m.name.lstrip("./")
                    if rel.startswith(("volatile/", "persistence/", "logs/", "stealth/", "packages/", "host/")):
                        f = tf.extractfile(m)
                        if f is not None:
                            ingest(rel, f.read(4 * 1024 * 1024))

    return {
        "ips": {k: ips[k] for k in sorted(ips)},
        "urls": {k: urls[k] for k in sorted(urls)},
        "domains": {k: domains[k] for k in sorted(domains)},
        "hashes": {k: hashes[k] for k in sorted(hashes)},
    }


def match_case_iocs(
    case_path: str | Path,
    feed_path: str | Path,
    ignored_ips: set[str] | list[str] | None = None,
) -> dict[str, Any]:
    """Match extracted case observables against MISP / abuse.ch IOCs while applying ignored_ips."""
    extracted = extract_case_iocs(case_path)
    feed = load_ioc_feed(feed_path)
    ignored = set(ignored_ips or [])

    feed_by_type: dict[str, dict[str, dict[str, str]]] = {"ip": {}, "url": {}, "domain": {}, "sha256": {}}
    for item in feed:
        if item["type"] in feed_by_type:
            feed_by_type[item["type"]][item["value"]] = item

    matches: list[dict[str, Any]] = []
    muted_ips: list[dict[str, Any]] = []

    for ip, sources in extracted["ips"].items():
        if ip in feed_by_type["ip"]:
            meta = feed_by_type["ip"][ip]
            if is_ip_ignored(ip, ignored):
                muted_ips.append({"ip": ip, "sources": sources, "feed_source": meta["source"]})
                continue
            matches.append({
                "id": "IOC-THREAT-INTEL-IP",
                "type": "IOC_MATCH",
                "severity": "HIGH",
                "title": f"Matched threat-intel IP {ip} ({meta['source']})",
                "path": sources[0],
                "ip": ip,
                "tags": ["attack.command_and_control", "attack.t1071"],
                "details": {"indicator": ip, "feed": meta, "evidence_sources": sources},
            })

    for url, sources in extracted["urls"].items():
        if url in feed_by_type["url"]:
            meta = feed_by_type["url"][url]
            matches.append({
                "id": "IOC-THREAT-INTEL-URL",
                "type": "IOC_MATCH",
                "severity": "HIGH",
                "title": f"Matched threat-intel URL {url} ({meta['source']})",
                "path": sources[0],
                "tags": ["attack.command_and_control", "attack.t1105"],
                "details": {"indicator": url, "feed": meta, "evidence_sources": sources},
            })
        m = _HOST_FROM_URL.match(url)
        if m:
            h = m.group(1).lower()
            if h in feed_by_type["domain"]:
                meta = feed_by_type["domain"][h]
                matches.append({
                    "id": "IOC-THREAT-INTEL-DOMAIN",
                    "type": "IOC_MATCH",
                    "severity": "HIGH",
                    "title": f"Matched threat-intel domain {h} ({meta['source']})",
                    "path": sources[0],
                    "tags": ["attack.command_and_control", "attack.t1071"],
                    "details": {"indicator": h, "feed": meta, "evidence_sources": sources},
                })

    for dom, sources in extracted["domains"].items():
        if dom in feed_by_type["domain"]:
            meta = feed_by_type["domain"][dom]
            matches.append({
                "id": "IOC-THREAT-INTEL-DOMAIN",
                "type": "IOC_MATCH",
                "severity": "HIGH",
                "title": f"Matched threat-intel domain {dom} ({meta['source']})",
                "path": sources[0],
                "tags": ["attack.command_and_control", "attack.t1071"],
                "details": {"indicator": dom, "feed": meta, "evidence_sources": sources},
            })

    for digest, sources in extracted["hashes"].items():
        if digest in feed_by_type["sha256"]:
            meta = feed_by_type["sha256"][digest]
            matches.append({
                "id": "IOC-THREAT-INTEL-HASH",
                "type": "IOC_MATCH",
                "severity": "CRITICAL",
                "title": f"Matched malware SHA-256 {digest[:16]}... ({meta['source']})",
                "path": sources[0],
                "tags": ["attack.execution", "attack.t1204"],
                "details": {"indicator": digest, "feed": meta, "evidence_sources": sources},
            })

    return {
        "feed_count": len(feed),
        "extracted": {
            "ips_count": len(extracted["ips"]),
            "urls_count": len(extracted["urls"]),
            "domains_count": len(extracted["domains"]),
            "hashes_count": len(extracted["hashes"]),
        },
        "matches": matches,
        "muted_ips": muted_ips,
    }
