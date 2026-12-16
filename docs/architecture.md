# System Architecture

`toolkit` uses a **two-part decoupled design** that keeps acquisition strictly isolated from offline analysis across a verified `.tar` + `manifest.json` + `custody.jsonl` boundary.

---

## 1. End-to-End Data Flow

```text
┌──────────────────────────────────────────────────────────┐
│ Target Linux Host (Compromised or Suspect Server)        │
│                                                          │
│  toolkit-collect-static (Static C, Raw Syscalls)         │
│   1. Probe host (/proc/mounts hidepid, st_dev, boot_id)  │
│   2. Validate output (--stdout or external st_dev != /)  │
│   3. Lock kernel sandbox:                                │
│      - ioprio_set(IOPRIO_CLASS_IDLE)                     │
│      - prctl(PR_SET_NO_NEW_PRIVS, 1)                     │
│      - Landlock read-only ruleset (ABI-masked)           │
│      - seccomp-bpf allowlist (write only to out_fd/err)  │
│   4. Collect volatile state (processes, namespaces,      │
│      deleted/memfd/tmp executables, RWX maps, sockets)   │
│   5. Run 5 cross-view hidden-artifact checks             │
│   6. Emit Forensic Impact Ledger + sorted ustar stream   │
└───────────────────────────┬──────────────────────────────┘
                            │  Deterministic .tar stream (stdout / USB)
                            ▼
┌──────────────────────────────────────────────────────────┐
│ Clean Analyst Workstation (Offline Investigation)        │
│                                                          │
│  evidence/ & transport/ (Member 2)                       │
│   - ssh_stream.py (ssh -a -T --, max_bytes cap)          │
│   - manifest.py (RFC 8785 JCS) + signing.py (Ed25519)    │
│   - custody.py (hash-chained custody.jsonl)              │
│   - collectors/ + sqlite_store.py + timeline/diff/corr.  │
│                                                          │
│  detection/, tui/, exports/, reporting/ (Member 3)       │
│   - replay.py (safe tar member checks, zero extraction)  │
│   - sigma_engine.py + yara_scanner.py                    │
│   - tui/app.py (Triage, Findings, Process Tree, Proof)   │
│   - STIX 2.1, ATT&CK Navigator, Plaso, Markdown reports  │
└──────────────────────────────────────────────────────────┘
```

---

## 2. Collector Internal Architecture (`collector-c/`)

| Module | Responsibility |
| :--- | :--- |
| `src/main.c` | CLI flag parsing (`--dry-run`, `--profile`, `--stdout`, `--output`, `--manifest-out`, `--strict-sandbox`, `--seccomp-only`), pre-sandbox output FD setup, orchestration |
| `src/safe_io.c` | Raw syscall wrappers (`SYS_statx`, `SYS_getdents64`, `SYS_openat` with `O_NOATIME`/`O_NOFOLLOW` + `..` guard, `SYS_fadvise64(DONTNEED)`, `SYS_ioprio_set`, JSON escaping) |
| `src/sandbox.c` | `st_dev` same-device write refusal (`/` and `/var`), `PR_SET_NO_NEW_PRIVS`, Landlock ABI v1–v5+ dynamic bitmasking, `seccomp-bpf` read-only + `AF_NETLINK` + read-only `bpf()` filter |
| `src/impact_ledger.c` | Emits `ledger/impact_ledger.jsonl` with syscall footprint, `atime_preserved`, fallbacks, and `COLLECTOR_ACTIVITY` SSH/TTY self-noise tags |
| `src/collect_volatile.c` | `volatile/host_info.json`, `volatile/processes.jsonl` (`PID + start_time_ticks + mnt/pid/net` namespaces, `exe_deleted`, `exe_memfd`, `exec_from_tmp_or_shm`, `anon_rwx_count`), `recovered/*.bin`, `volatile/sockets.jsonl` |
| `src/crossview.c` | Five independent cross-view checks emitted to `crossview/checks.jsonl` |
| `src/sha256.c` & `src/tar_stream.c` | Standalone FIPS 180-4 SHA-256 and deterministic sorted POSIX `ustar` writer (`mtime=0`, `uid=0`, `gid=0`, `mode=0644`) |

---

## 3. Design Invariants

1. **Zero Workstation Code on Target:** Python analyzers, rules, and TUI never run on the suspect machine.
2. **Sandbox Before Parsing Untrusted `/proc` Inputs:** Kernel read-only confinement activates *before* traversing `/proc` or reading target files.
3. **Never Silent Degradation:** Every unavailable guardrail (missing Landlock, `hidepid=2`, `O_NOATIME` `EPERM`, `yama.ptrace_scope >= 1`, missing `CAP_BPF`) is logged explicitly in `impact_ledger.jsonl` and `manifest.json`.
4. **Deterministic Evidence:** Sorted `ustar` entries with fixed headers allow reproducible hashing and offline replay.
