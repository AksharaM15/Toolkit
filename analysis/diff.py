"""Baseline vs. current snapshot comparison across persistence, packages, file metadata, volatile state, cross-view, and stealth."""

from __future__ import annotations

from typing import Any


def _index_by_path(items: list[dict[str, Any]], key: str = "path") -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for item in items:
        ident = item.get(key)
        if isinstance(ident, str) and ident:
            indexed[ident] = item
    return indexed


def _proc_signature(proc: dict[str, Any]) -> str:
    exe = str(proc.get("exe_path") or "").replace(" (deleted)", "").strip()
    comm = str(proc.get("comm") or "").strip()
    return f"{comm}:{exe or 'no-exe'}"


def _socket_signature(sock: dict[str, Any]) -> tuple[str, str, int, str, int, str]:
    return (
        str(sock.get("protocol") or ""),
        str(sock.get("local_addr") or ""),
        int(sock.get("local_port") or 0),
        str(sock.get("remote_addr") or ""),
        int(sock.get("remote_port") or 0),
        str(sock.get("state") or ""),
    )


def diff_snapshots(
    baseline: dict[str, Any],
    current: dict[str, Any],
) -> dict[str, Any]:
    """
    Compare a baseline collection snapshot against a current snapshot across:
    persistence, dpkg packages, file metadata, volatile processes, sockets,
    cross-view tamper checks, and stealth/DNS config baselines.
    """
    base_pers = _index_by_path((baseline.get("persistence") or {}).get("items", []))
    curr_pers = _index_by_path((current.get("persistence") or {}).get("items", []))

    persistence_changes: list[dict[str, Any]] = []

    def persistence_context(item: dict[str, Any]) -> dict[str, Any]:
        context: dict[str, Any] = {}
        for field in ("kind", "reference_type", "referenced_by", "directives", "hash_scope", "status"):
            if field in item:
                context[field] = item.get(field)
        return context

    for path in sorted(set(base_pers) | set(curr_pers)):
        b_item = base_pers.get(path)
        c_item = curr_pers.get(path)
        if b_item is None and c_item is not None:
            persistence_changes.append({
                "path": path,
                "change": "ADDED",
                "current_sha256": c_item.get("sha256"),
                "current_context": persistence_context(c_item),
                "change_reason": "PERSISTENCE_ARTIFACT_ADDED",
            })
        elif c_item is None and b_item is not None:
            persistence_changes.append({
                "path": path,
                "change": "REMOVED",
                "baseline_sha256": b_item.get("sha256"),
                "baseline_context": persistence_context(b_item),
                "change_reason": "PERSISTENCE_ARTIFACT_REMOVED",
            })
        elif b_item is not None and c_item is not None:
            hash_changed = b_item.get("sha256") != c_item.get("sha256")
            stat_changed = b_item.get("stat") != c_item.get("stat")
            if hash_changed or stat_changed:
                changed_fields: list[str] = []
                if hash_changed:
                    changed_fields.append("sha256")
                if stat_changed:
                    before_stat = b_item.get("stat") or {}
                    after_stat = c_item.get("stat") or {}
                    changed_fields.extend(
                        f"stat.{field}"
                        for field in sorted(set(before_stat) | set(after_stat))
                        if before_stat.get(field) != after_stat.get(field)
                    )
                context = persistence_context(c_item) or persistence_context(b_item)
                is_exec_reference = (
                    c_item.get("reference_type") == "systemd_exec"
                    or b_item.get("reference_type") == "systemd_exec"
                )
                persistence_changes.append({
                    "path": path,
                    "change": "MODIFIED",
                    "baseline_sha256": b_item.get("sha256"),
                    "current_sha256": c_item.get("sha256"),
                    "changed_fields": changed_fields,
                    "baseline_context": persistence_context(b_item),
                    "current_context": persistence_context(c_item),
                    "kind": context.get("kind"),
                    "referenced_by": context.get("referenced_by", []),
                    "change_reason": (
                        "SYSTEMD_EXEC_REFERENCED_FILE_INTEGRITY_CHANGED"
                        if is_exec_reference and hash_changed
                        else "PERSISTENCE_ARTIFACT_METADATA_OR_CONTENT_CHANGED"
                    ),
                })

    services_changes = [
        pc for pc in persistence_changes
        if "/systemd/" in str(pc.get("path", "")) or str(pc.get("path", "")).endswith(".service")
    ]

    def _collect_all_pkgs(snap: dict[str, Any]) -> dict[str, dict[str, Any]]:
        pkgs = snap.get("packages") or {}
        combined: dict[str, dict[str, Any]] = {}
        for field in ("dpkg_packages", "rpm_packages", "apk_packages", "pacman_packages"):
            for p in pkgs.get(field, []):
                if p.get("package"):
                    combined[f"{p.get('format', field)}:{p['package']}"] = p
        return combined

    base_pkgs = _collect_all_pkgs(baseline)
    curr_pkgs = _collect_all_pkgs(current)

    base_users = {u["username"]: u for u in (baseline.get("users") or []) if u.get("username")}
    curr_users = {u["username"]: u for u in (current.get("users") or []) if u.get("username")}
    users_changes: list[dict[str, Any]] = []
    for uname in sorted(set(base_users) | set(curr_users)):
        bu = base_users.get(uname)
        cu = curr_users.get(uname)
        if bu is None and cu is not None:
            users_changes.append({"username": uname, "change": "ADDED", "uid": cu.get("uid"), "shell": cu.get("shell")})
        elif cu is None and bu is not None:
            users_changes.append({"username": uname, "change": "REMOVED", "uid": bu.get("uid")})
        elif bu != cu:
            users_changes.append({"username": uname, "change": "MODIFIED", "baseline": bu, "current": cu})

    package_changes: list[dict[str, Any]] = []
    for pkg in sorted(set(base_pkgs) | set(curr_pkgs)):
        bp = base_pkgs.get(pkg)
        cp = curr_pkgs.get(pkg)
        if bp is None and cp is not None:
            package_changes.append({"package": pkg, "change": "INSTALLED", "version": cp.get("version")})
        elif cp is None and bp is not None:
            package_changes.append({"package": pkg, "change": "REMOVED", "version": bp.get("version")})
        elif bp is not None and cp is not None:
            if bp.get("version") != cp.get("version") or bp.get("status") != cp.get("status"):
                package_changes.append({
                    "package": pkg,
                    "change": "UPDATED",
                    "baseline_version": bp.get("version"),
                    "current_version": cp.get("version"),
                    "baseline_status": bp.get("status"),
                    "current_status": cp.get("status"),
                })

    base_meta = _index_by_path((baseline.get("logs_and_files") or {}).get("file_metadata_checks", []))
    curr_meta = _index_by_path((current.get("logs_and_files") or {}).get("file_metadata_checks", []))

    metadata_changes: list[dict[str, Any]] = []
    for path in sorted(set(base_meta) & set(curr_meta)):
        bm = base_meta[path]
        cm = curr_meta[path]
        if bm.get("status") != "OK" or cm.get("status") != "OK":
            continue
        diffs = {}
        for field in ("mode", "uid", "gid", "size_bytes", "mtime_utc", "ctime_utc", "anomalies"):
            if bm.get(field) != cm.get(field):
                diffs[field] = {"baseline": bm.get(field), "current": cm.get(field)}
        if diffs:
            metadata_changes.append({"path": path, "diffs": diffs})

    # Volatile executable baselines (keyed by comm:exe to avoid transient PID churn)
    base_procs = {
        _proc_signature(p): p
        for p in (baseline.get("processes") or [])
        if not (p.get("flags") or {}).get("collector_self")
    }
    curr_procs = {
        _proc_signature(p): p
        for p in (current.get("processes") or [])
        if not (p.get("flags") or {}).get("collector_self")
    }
    process_changes: list[dict[str, Any]] = []
    for sig in sorted(set(base_procs) | set(curr_procs)):
        bp = base_procs.get(sig)
        cp = curr_procs.get(sig)
        if bp is None and cp is not None:
            flags = cp.get("flags") or {}
            flagged = any([
                flags.get("exe_deleted"),
                flags.get("exe_memfd"),
                flags.get("exec_from_tmp_or_shm"),
                flags.get("env_ld_preload"),
                flags.get("env_hist_evasion"),
                int(flags.get("anon_rwx_count") or 0) > 0,
            ])
            process_changes.append({
                "signature": sig,
                "change": "NEW_PROCESS",
                "pid": cp.get("pid"),
                "exe_path": cp.get("exe_path"),
                "suspicious": flagged,
            })
        elif cp is None and bp is not None:
            process_changes.append({
                "signature": sig,
                "change": "EXITED_PROCESS",
                "pid": bp.get("pid"),
                "exe_path": bp.get("exe_path"),
            })

    # Network sockets baseline comparison (listening & established endpoints)
    base_socks = {_socket_signature(s) for s in (baseline.get("sockets") or [])}
    curr_socks = {_socket_signature(s) for s in (current.get("sockets") or [])}
    socket_changes: list[dict[str, Any]] = []
    for tup in sorted(curr_socks - base_socks):
        socket_changes.append({
            "change": "NEW_SOCKET",
            "protocol": tup[0],
            "local": f"{tup[1]}:{tup[2]}",
            "remote": f"{tup[3]}:{tup[4]}",
            "state": tup[5],
        })
    for tup in sorted(base_socks - curr_socks):
        socket_changes.append({
            "change": "CLOSED_SOCKET",
            "protocol": tup[0],
            "local": f"{tup[1]}:{tup[2]}",
            "remote": f"{tup[3]}:{tup[4]}",
            "state": tup[5],
        })

    # Cross-view state drift
    base_cv = {c.get("domain"): c for c in (baseline.get("crossview") or []) if c.get("domain")}
    curr_cv = {c.get("domain"): c for c in (current.get("crossview") or []) if c.get("domain")}
    crossview_changes: list[dict[str, Any]] = []
    for dom in sorted(set(base_cv) | set(curr_cv)):
        bc = base_cv.get(dom, {})
        cc = curr_cv.get(dom, {})
        if bc.get("status") != cc.get("status"):
            crossview_changes.append({
                "domain": dom,
                "baseline_status": bc.get("status"),
                "current_status": cc.get("status"),
            })

    # Stealth/DNS snapshot hash comparison
    base_snaps = _index_by_path((baseline.get("stealth") or {}).get("snapshots", []))
    curr_snaps = _index_by_path((current.get("stealth") or {}).get("snapshots", []))
    stealth_changes: list[dict[str, Any]] = []
    for path in sorted(set(base_snaps) | set(curr_snaps)):
        bs = base_snaps.get(path, {})
        cs = curr_snaps.get(path, {})
        if bs.get("sha256") != cs.get("sha256"):
            stealth_changes.append({
                "path": path,
                "change": "MODIFIED" if (bs and cs) else ("ADDED" if cs else "REMOVED"),
                "baseline_sha256": bs.get("sha256"),
                "current_sha256": cs.get("sha256"),
            })

    return {
        "summary": {
            "persistence_changes": len(persistence_changes),
            "services_changes": len(services_changes),
            "users_changes": len(users_changes),
            "systemd_exec_reference_changes": sum(
                1
                for change in persistence_changes
                if change.get("kind") == "systemd_exec_reference"
                or change.get("current_context", {}).get("kind") == "systemd_exec_reference"
                or change.get("baseline_context", {}).get("kind") == "systemd_exec_reference"
            ),
            "package_changes": len(package_changes),
            "metadata_changes": len(metadata_changes),
            "process_changes": len(process_changes),
            "socket_changes": len(socket_changes),
            "crossview_changes": len(crossview_changes),
            "stealth_changes": len(stealth_changes),
        },
        "persistence_changes": persistence_changes,
        "services_changes": services_changes,
        "users_changes": users_changes,
        "package_changes": package_changes,
        "metadata_changes": metadata_changes,
        "process_changes": process_changes,
        "socket_changes": socket_changes,
        "crossview_changes": crossview_changes,
        "stealth_changes": stealth_changes,
    }
