# Evidence Format, Locked JSON Schemas & Archive Layout

**Schema Version:** `1.0.0` (Frozen Day 1 Contract across Member 1, Member 2, and Member 3)

This document locks the deterministic `.tar` bundle layout and collector-produced JSON/JSONL schemas so `toolkit-collect` (C), cryptographic packaging/transport (Member 2), and `toolkit` offline analysis/rules (Member 3) build in parallel without schema drift.

---

## 1. Canonical Bundle & Archive Layout

Every collection produces a deterministic, sorted `.tar` stream (either over `stdout` for SSH RAM-streaming or written to verified external media via `--output`):

```text
<case_id>_<bundle_id>.tar
├── manifest.json                 # RFC 8785 (JCS) canonical manifest (Member 2)
├── manifest.sig                  # Detached Ed25519 signature over manifest.json (Member 2)
├── custody.jsonl                 # Hash-linked chain-of-custody log (Member 2)
├── ledger/
│   └── impact_ledger.jsonl       # Forensic Impact Ledger + COLLECTOR_ACTIVITY tags (Member 1)
├── volatile/
│   ├── host_info.json            # Kernel, boot_id, /proc/mounts, taint, hidepid, clock state (Member 1)
│   ├── processes.jsonl           # Volatile process observations (Member 1)
│   └── sockets.jsonl             # /proc/net + AF_NETLINK SOCK_DIAG socket records (Member 1)
├── crossview/
│   └── checks.jsonl              # 5 cross-view consistency checks & tamper states (Member 1)
├── persistence/
│   ├── cron_all.jsonl            # Cron, anacron, at jobs (Member 2)
│   ├── systemd_units.jsonl       # Systemd units, timers, generators, drop-ins (Member 2)
│   ├── ssh_artifacts.jsonl       # authorized_keys, sshd_config, sshrc (Member 2)
│   └── host_hooks.jsonl          # ld.so.preload, modprobe.d, sudoers, SUID/caps, containers (Member 2)
├── logs/
│   ├── auth_events.jsonl         # auth.log/secure, journald, wtmp/btmp/lastlog (Member 2)
│   └── recent_changes.jsonl      # statx timestamps & timestomp anomaly flags (Member 2)
├── packages/
│   └── pkg_integrity.jsonl       # dpkg .md5sums / rpm DB verification results (Member 2)
└── recovered/
    └── <artifact_id>_<pid>_exe   # Safely extracted (deleted) / memfd executables (Member 1)
```

### Archive Packing Rules (Shared Contract)
- All member paths in `.tar` are relative, normalized, sorted lexicographically, and contain **zero** `..` segments, absolute leading `/`, or symlink escapes.
- Every collected file listed in `manifest.json` (`artifacts[]`) includes `artifact_id`, `path`, `category`, `size_bytes`, `sha256`, optional `sha512`, `consistency`, and `impact_level`.

---

## 2. Shared Enums (Must Match Across All Tracks)

### `impact_level`
- `MINIMIZED_IMPACT`: Kernel read-only sandbox (`no_new_privs` + `Landlock` + `seccomp`), `O_NOATIME`, `POSIX_FADV_DONTNEED`, external/streamed output.
- `DOCUMENTED_IMPACT`: Expected or necessary footprint documented transparently (e.g., SSH session `COLLECTOR_ACTIVITY`, `O_NOATIME` fallback to standard `O_RDONLY`, Landlock unavailable -> `seccomp`-only fallback, `/dev/shm` staging, or `hidepid=2` partial visibility).
- `UNSUPPORTED`: Required forensic guarantee could not be satisfied on the target kernel/filesystem and the operation was skipped or blocked.

### `consistency`
- `CONSISTENT`: Pre- and post-read metadata (`statx` inode/size/mtime) matched and full view was accessible.
- `PARTIAL`: Partial visibility (e.g., `hidepid=2` active under non-root UID, or `CAP_BPF` missing for eBPF IDs).
- `RACED`: File or `/proc/<pid>` entry mutated or disappeared mid-read (`start_time`/inode mismatch).
- `UNVERIFIED`: Pre/post check could not be completed.

### `crossview_status`
- `CONSISTENT`: View A and View B agree within normal volatile churn rules.
- `OBSERVATION_TAMPERED`: Reproducible mismatch between independent views (e.g., socket present in `AF_NETLINK` `SOCK_DIAG` absent from `/proc/net/tcp`, or PID present in `statx` brute-force absent from `readdir(/proc)`).
- `UNAVAILABLE`: One or both views could not be queried (e.g., insufficient privileges or `hidepid=2` without root).

---

## 3. Collector JSON Schemas (`schemas/`)

Machine-readable JSON Schemas (Draft 2020-12) are frozen in:

- [`schemas/impact_ledger.schema.json`](../schemas/impact_ledger.schema.json) — Every collector step, syscall flags used, `atime_preserved`, `impact_level`, fallback reason, and `COLLECTOR_ACTIVITY` self-noise identifiers (collector PID, PPID, TTY, SSH source IP/port).
- [`schemas/volatile_process.schema.json`](../schemas/volatile_process.schema.json) — Process identity keyed by `(pid, start_time_ticks, mnt_ns, pid_ns, net_ns)`, `uid`/`euid`, `exe_path`, `exe_deleted`, `exe_memfd`, `in_tmp_or_dev_shm`, `anon_rwx_count`, `consistency`.
- [`schemas/volatile_socket.schema.json`](../schemas/volatile_socket.schema.json) — Normalized IPv4/IPv6/UNIX/RAW socket entries tagged by `source_view` (`proc_net` vs `netlink_sock_diag`), `inode`, `pid`, `start_time_ticks`, `state`.
- [`schemas/crossview_check.schema.json`](../schemas/crossview_check.schema.json) — Structured mismatch records across the 5 cross-view domains (`processes`, `network_sockets`, `kernel_modules`, `filesystem_entries`, `ebpf_programs`).
