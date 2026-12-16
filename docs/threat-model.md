# Threat Model & Trust Boundaries

This document defines what `toolkit` defends against, how the collector and analyzer harden themselves against hostile targets, and where kernel-space compromises establish a hard boundary.

---

## 1. Adversary Capability Tiers

| Tier | Adversary Profile | Example Techniques | Toolkit Defense |
| :--- | :--- | :--- | :--- |
| **L1 (Standard CTF / Post-Exploit)** | Unprivileged or root userland attacker | Cron backdoors, rogue `systemd` units, SSH `authorized_keys` `command=`, `/tmp` or `/dev/shm` scripts, unlinked `(deleted)` binaries | Static C `/proc` acquisition, `/proc/<pid>/exe` recovery, persistence/package checks, Sigma/YARA replay |
| **L2 (Anti-Forensics)** | Attacker actively covering tracks | Log wiping (`auth.log` truncation), `wtmp` gaps, `touch` timestomping (`mtime < btime` or `mtime > ctime`) | `statx` birth-time anomalies, zero-byte / sequence-gap log detection, `manifest.json` + Ed25519 + hash-chained `custody.jsonl` |
| **L3 (`LD_PRELOAD` Userland Rootkit)** | Shared-library hooking of `libc` | `LD_PRELOAD` / `/etc/ld.so.preload` hooking `readdir`, `fopen`, `stat` to hide PIDs, ports, or files from `ps`/`ss`/`ls` | Static C binary invoking raw kernel syscalls (`getdents64`, `statx`, `openat`, `AF_NETLINK`) + cross-view mismatch flagging (`OBSERVATION_TAMPERED`) |
| **L4 (Kernel LKM / eBPF Rootkit)** | Code execution in Ring 0 / kernel eBPF | Unlinked LKMs (`list_del` on `modules`), syscall table / ftrace / kprobe hooks hiding PIDs or sockets across *all* kernel interfaces | Partial detection via `/proc/modules` vs `/sys/module/*/initstate`, kernel taint flags, `bpf(BPF_PROG_GET_NEXT_ID)`, and cross-view comparisons; full bypass requires external RAM/disk imaging |

---

## 2. Acquisition-Side Self-Defense (`toolkit-collect`)

1. **No Host Library or Binary Trust:** Compiled `-static` using direct `syscall(...)` wrappers so target `PATH`, shell aliases, and `LD_PRELOAD` hooks cannot intercept `toolkit-collect`.
2. **Kernel-Enforced Read-Only Isolation:**
   - `PR_SET_NO_NEW_PRIVS` blocks SUID/capability elevation.
   - `Landlock` restricts filesystem access to read-only (`READ_FILE | READ_DIR | EXECUTE`).
   - `seccomp-bpf` rejects `openat` with write/create/truncate/append flags, `unlinkat`, `renameat2`, `mkdirat`, `execve`, `ptrace`, `connect`, `bind`, and non-`AF_NETLINK` sockets, allowing `write` only to the pre-opened output FD and `stderr`.
3. **Host Storage Write Refusal:** `st_dev` check refuses `--output` when its parent block device matches `/` or `/var`.
4. **Symlink & Path-Traversal Safety:** Leaf reads enforce `O_NOFOLLOW` and reject `..` path components; pre/post `statx` inode checks label concurrent mutations as `RACED`.
5. **Stream & Memory Caps:** Bounded reads (`--max-bytes`, 32 MB per recovered `/proc/<pid>/exe`) prevent memory/disk exhaustion on hostile targets.

---

## 3. Workstation-Side Self-Defense (`toolkit` / `detection` / `tui`)

1. **Hardened SSH Transport (`transport/ssh_stream.py`):**
   - Uses `ssh -a -T` (disables agent forwarding so a compromised server cannot abuse workstation SSH keys; disables PTY so binary `.tar` stdout is uncorrupted).
   - Validates usernames/hostnames against leading `-` option injection and enforces `--` separator + `StrictHostKeyChecking=yes` + stream `max_bytes` cap.
2. **Hostile Archive Defense (`detection/replay.py`):**
   - Never extracts `.tar` members to disk during replay.
   - Rejects `..`, absolute paths, Windows drive prefixes, duplicate member paths, symlinks, >20,000 members, >32 MB single artifacts, and >512 MB total archive size.
3. **Output Sanitization (`reporting/sanitize.py`):**
   - Strips ANSI terminal escape sequences and control characters before rendering CLI, TUI (`tui/app.py`), or Markdown reports so malicious process names/filenames cannot spoof terminal output.
