# Kernel Compatibility, Syscall Benchmarks & Fallback Rules

**Track:** Member 1 (C Collector & Guardrails)  
**Day 1 Deliverable:** Syscall microbenchmarks (`statx`, `seccomp-bpf`, `Landlock`) and deterministic fallback rules for older/restricted Linux kernels and `hidepid=2` `/proc` mounts.

---

## 1. Benchmark Harness & Measured Baseline

A standalone static C probe/benchmark is provided in `collector-c/bench/bench_syscalls.c` to verify kernel support and measure per-operation overhead before locking `toolkit-collect` sandbox behavior.

### Build & Run (Dynamic + Static)

```bash
cd collector-c
make bench bench-static
./bench/bench_syscalls_static
./bench/bench_syscalls_static --json
```

### Observed Local Baseline (`docs/benchmarks/day1-syscall-bench.json`)

Measured on `Linux 7.3.6-17-omarchy (x86_64)` with `gcc -O2 -static` (`100,000` iterations for syscall tight loops):

| Syscall / Mechanism | Measured Metric | Result | Forensic Takeaway |
| :--- | :--- | :--- | :--- |
| **`statx` vs `fstatat`** | Latency (`100k` iters) | `1093.54 ns` vs `1118.54 ns` | Zero latency penalty vs `fstatat`, while exposing `stx_btime` and `stx_dev_major:minor` |
| **`statx` birth time** | `STATX_BTIME` mask | `/` = `true`, `/proc` = `false` | Must check `stx_mask & STATX_BTIME`; virtual filesystems omit `btime` |
| **`seccomp-bpf`** | Filter install (`PR_SET_NO_NEW_PRIVS` + BPF) | `89.80 us` one-time setup | Negligible startup cost |
| **`seccomp-bpf`** | Per-syscall filter overhead | `+6.94 ns/call` (`241.17 -> 248.11 ns`) | Safe to enforce strict allowlist across tens of thousands of `/proc` reads |
| **`seccomp-bpf` guard** | `openat(O_WRONLY\|O_CREAT)`, `unlinkat` | Blocked with `EPERM` (`PASS`) | Enforces write refusal in kernel space |
| **`Landlock LSM`** | Ruleset create / add rule / restrict | `9.26 us` / `5.71 us` / `9.36 us` (~`24.3 us` total) | Sub-30 µs full read-only filesystem lock |
| **`Landlock` guard** | Read `/proc/self/stat` vs write `/tmp` | Read `PASS`, write `EACCES` (`PASS`) | Blocks filesystem mutation even if collector code has a path bug |
| **`O_NOATIME`** | Unprivileged (`euid=1000`) on `/etc/passwd` | `EPERM` (`errno=1`) | Non-root collection on files owned by `root` requires documented fallback |

> **Ubuntu LTS Test Target Note:** Run `./bench/bench_syscalls_static --json` directly on the primary Ubuntu LTS test VM (e.g., Ubuntu 24.04 LTS `6.8.0-45-generic` or Ubuntu 22.04 LTS `5.15.x`) during lab bring-up to archive the VM-specific baseline alongside this host measurement.

---

## 2. Kernel & Distro Compatibility Matrix

| Feature / Syscall | Minimum Kernel | Ubuntu 20.04 (`5.4`) | Ubuntu 22.04 (`5.15`) | Ubuntu 24.04 (`6.8`) | RHEL/Alma 9 (`5.14`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`statx` + `STATX_BTIME`** | `4.11` | Supported (FS-dependent) | Supported (FS-dependent) | Supported (FS-dependent) | Supported (FS-dependent) |
| **`seccomp-bpf` (`SECCOMP_SET_MODE_FILTER`)** | `3.5` | Supported | Supported | Supported | Supported |
| **`Landlock LSM`** | `5.13` (ABI v1) | Unavailable (`ENOSYS`) | ABI v1 | ABI v4 (`5.13`–`6.8`) | Unavailable on stock `5.14` (`ENOSYS` / disabled) |
| **`bpf(BPF_PROG_GET_NEXT_ID)`** | `4.13` (privileged) | Supported (`CAP_SYS_ADMIN` / `CAP_BPF`) | Supported | Supported | Supported |
| **`AF_NETLINK` `SOCK_DIAG`** | `3.3` | Supported | Supported | Supported | Supported |

### Critical Landlock ABI Version Rule

Landlock ruleset flags **must be masked dynamically** against the runtime ABI returned by `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`:

- **ABI v1 (`5.13+`):** Base filesystem read/write/execute/remove/make flags (`bits 0..12`).
- **ABI v2 (`5.19+`):** Adds `LANDLOCK_ACCESS_FS_REFER` (`bit 13`).
- **ABI v3 (`6.2+`):** Adds `LANDLOCK_ACCESS_FS_TRUNCATE` (`bit 14`).
- **ABI v5 (`6.10+`):** Adds `LANDLOCK_ACCESS_FS_IOCTL_DEV` (`bit 15`).

**Rule:** Never pass `handled_access_fs` bits newer than the running kernel's ABI version; doing so causes `EINVAL` on Ubuntu 22.04 (`5.15`, ABI v1) and Ubuntu 24.04 (`6.8`, ABI v4).

---

## 3. Mandatory Fallback Rules (Never Silent)

Every fallback **must** be reflected in both `manifest.json` (`collector.sandbox`) and `ledger/impact_ledger.jsonl`. The collector never hides a degraded guardrail.

### 3.1 Landlock Unavailable (`ENOSYS`, `EOPNOTSUPP`, or `ABI <= 0`)

1. **Detection:** `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` returns `< 0` (`ENOSYS` on `< 5.13` kernels, `EOPNOTSUPP` if `landlock` is absent from `/sys/kernel/security/lsm`).
2. **Default Fallback:**
   - Set `collector.sandbox.landlock_enforced = false` in `manifest.json`.
   - Still enforce `PR_SET_NO_NEW_PRIVS`, `seccomp-bpf` (denying `openat` write flags, `unlinkat`, `renameat2`, `mkdirat`, `symlinkat`, `linkat`, `chmod`, `chown`, `execve`, `connect`, `bind`), and `st_dev` same-device output refusal.
   - Emit an entry in `ledger/impact_ledger.jsonl` with `impact_level: "DOCUMENTED_IMPACT"` and `fallback_reason: "landlock_unavailable_seccomp_only"`.
3. **Strict Mode (`--strict-sandbox`):**
   - If the responder passes `--strict-sandbox`, refuse to collect and exit non-zero (`EX_UNAVAILABLE`) with `impact_level: "UNSUPPORTED"`.

### 3.2 `hidepid=1`, `hidepid=2`, or `subset=pid` Active on `/proc`

When `/proc` is mounted with `hidepid=1`, `hidepid=2` (or `hidepid=invisible` on newer kernels), non-root processes (`geteuid() != 0` without `/proc` group exemption) cannot see PIDs owned by other UIDs.

1. **Detection:** Parse `/proc/mounts` for the `proc` mount at `/proc` and extract `hidepid=` and `gid=` / `subset=` options before starting volatile process scans.
2. **Behavior & Cross-View Guardrail:**
   - Both `readdir(/proc)` and `statx(/proc/<pid>)` return `ENOENT`/`EACCES` for other users' PIDs under `hidepid=2`.
   - **Do NOT emit `OBSERVATION_TAMPERED`** simply because fewer PIDs are visible or `geteuid() != 0` sees gaps.
   - Set consistency on `volatile/processes.jsonl` and the process cross-view record in `crossview/checks.jsonl` to `"PARTIAL"` (or `"UNAVAILABLE"` if cross-view comparison cannot reach target PIDs).
   - Log `DOCUMENTED_IMPACT` in `impact_ledger.jsonl` noting `proc_hidepid_active` and recommend re-running with `sudo` / `CAP_SYS_PTRACE` (or `proc` gid membership).
3. **Why This Matters:** Without explicit `hidepid=2` detection, an analyst running an unprivileged pre-check could misinterpret kernel privacy hardening as either an empty host or a rootkit.

### 3.3 `O_NOATIME` Permission Fallback (`EPERM`)

1. **Detection:** Opening a file with `O_RDONLY | O_NOATIME | O_NOFOLLOW` fails with `EPERM` when `euid != 0`, the caller lacks `CAP_FOWNER`, and the caller does not own the target inode (observed on `/etc/passwd` when `euid=1000`). Certain virtual/FUSE filesystems may also reject `O_NOATIME` (`EINVAL`/`EPERM`).
2. **Fallback Rule:**
   - Retry open with `O_RDONLY | O_NOFOLLOW` (never drop `O_NOFOLLOW`).
   - Record `atime_preserved: false` and `impact_level: "DOCUMENTED_IMPACT"` in `impact_ledger.jsonl` for that collector operation.
   - If `--strict-noatime` is requested, skip the file and log `impact_level: "UNSUPPORTED"` instead of mutating `atime`.

### 3.4 `statx` & `STATX_BTIME` Fallback

1. **Pre-4.11 Kernel (`ENOSYS`):** Fall back to `fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW)` and record `btime_ns: null`, `btime_supported: false`.
2. **Filesystem Lacks Birth Time (`(stx.stx_mask & STATX_BTIME) == 0`):** Expected on `/proc`, `/sys`, `tmpfs`, and older ext3/NFS mounts. Emit `btime_ns: null` so downstream timestomping detectors (`mtime < btime`) skip the `btime` rule cleanly instead of comparing against `0`.

### 3.5 Landlock + `yama.ptrace_scope` Non-Root `/proc/<pid>/{exe,maps,ns}` Rule

1. **Observed Kernel Behavior:** On Linux kernels with `kernel.yama.ptrace_scope >= 1` (Ubuntu LTS default) or active **Landlock LSM** (`security/landlock/ptrace.c`), a Landlock-confined non-root process (`euid != 0`, lacking `CAP_SYS_PTRACE`) is denied `PTRACE_MODE_READ` on sibling/parent processes' `/proc/<pid>/exe`, `/proc/<pid>/maps`, and `/proc/<pid>/ns/*`.
2. **Default Behavior (Privileged DFIR):** Run `toolkit-collect-static` with `sudo` / `CAP_SYS_PTRACE` so `PR_SET_NO_NEW_PRIVS` + `Landlock` + `seccomp-bpf` **and** full `/proc/<pid>/exe` recovery work simultaneously (`impact_level: "MINIMIZED_IMPACT"`).
3. **Unprivileged Fallback (`euid != 0`):**
   - By default, `toolkit-collect-static` keeps Landlock active and honestly flags `volatile/processes.jsonl` as `PARTIAL` / `DOCUMENTED_IMPACT` (`landlock_non_root_ptrace_scope_limits_proc_exe` or `yama_ptrace_scope_non_root`) in `ledger/impact_ledger.jsonl`.
   - For unprivileged test/triage environments where `/proc/<pid>/exe` recovery is needed without `sudo`, pass `--seccomp-only` (retains `PR_SET_NO_NEW_PRIVS`, `seccomp-bpf` write/exec/socket blocking, and `st_dev` guard, while logging `landlock_enforced: false`, `fallback_reason: "seccomp_only_non_root_proc_read"`, `DOCUMENTED_IMPACT`).

