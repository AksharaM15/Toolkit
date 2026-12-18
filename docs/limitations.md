# Known Forensic & Operational Limitations

`toolkit` explicitly surfaces what it cannot observe or guarantee rather than making impossible "zero-impact" or "universal rootkit immunity" claims.

---

## 1. Kernel-Space Rootkits (Tier L4 Ceiling)

- **Boundary:** If an attacker controls kernel space (via a malicious Loadable Kernel Module or privileged eBPF program) and consistently hooks *all* independent kernel inspection paths (`getdents64`, `statx`, `AF_NETLINK` `SOCK_DIAG`, `/sys/module`, and `bpf()`), no user-space tool running on that live kernel can bypass it.
- **Mitigation:** Cross-view checks catch partial/inconsistent kernel hiding (e.g., an LKM unlinking from `/proc/modules` while remaining in `/sys/module/*/initstate`), and `volatile/host_info.json` always records `kernel_tainted`. When L4 compromise is suspected, acquire physical RAM externally (**AVML** / **LiME**) or image the disk offline.

---

## 2. Live Host Acquisition Footprint & Volatility

- **No Physical RAM Imaging by Default:** `volatile/host_info.json` explicitly sets `"memory_imaging_performed": false`. Only targeted `/proc/<pid>/exe` recovery (for `(deleted)`, `memfd:`, `/tmp`, `/dev/shm` executables) and `/proc/<pid>/maps` `RWX` metadata are captured.
- **No True Atomic Snapshot:** Processes and sockets churn during collection. Observations are keyed by `(pid, start_time_ticks, mnt_ns, pid_ns, net_ns)` and checked via pre/post `statx`; mid-read exits are labeled `RACED` rather than silently dropped.
- **SSH Session Self-Noise:** SSH mode creates legitimate session logs (`auth.log`, `wtmp`). The collector records its own `PID`, `PPID`, `TTY`, and `SSH_CONNECTION` in `ledger/impact_ledger.jsonl` under `COLLECTOR_ACTIVITY`.

---

## 3. Privilege & Kernel Policy Boundaries

- **Landlock + `yama.ptrace_scope >= 1` (Non-Root):** On Ubuntu LTS and modern kernels with `yama.ptrace_scope = 1` or Landlock active, a non-root process (`euid != 0`, no `CAP_SYS_PTRACE`) is blocked by `security/landlock/ptrace.c` from reading sibling processes' `/proc/<pid>/exe`, `/proc/<pid>/maps`, and `/proc/<pid>/ns/*`. Always run `toolkit-collect-static` with `sudo` on target hosts; `--seccomp-only` is provided strictly as a documented fallback (`DOCUMENTED_IMPACT`).
- **`/proc` `hidepid=1` / `hidepid=2`:** Non-root runs cannot see other UIDs' PIDs; `toolkit-collect` marks visibility `PARTIAL` and suppresses false `OBSERVATION_TAMPERED` alerts.
- **`O_NOATIME` `EPERM`:** Without root/`CAP_FOWNER`, reading root-owned files with `O_NOATIME` fails with `EPERM`; the collector retries with `O_RDONLY | O_NOFOLLOW` and logs `atime_preserved: false` (`DOCUMENTED_IMPACT`).
- **`bpf(BPF_PROG_GET_NEXT_ID)`:** Requires root or `CAP_BPF`/`CAP_SYS_ADMIN`; unprivileged runs record `status: "UNAVAILABLE"`, `consistency: "PARTIAL"`.
- **Landlock Absence (`< 5.13` / RHEL 9 `5.14`):** Falls back to `PR_SET_NO_NEW_PRIVS` + `seccomp-bpf` + `st_dev` guard (`landlock_enforced: false`), unless `--strict-sandbox` is passed.

---

## 4. Current Offline Analyzer & Collector Scope Notes

- **Detection Subsets (`rules/`):** Built-in `detection/sigma_engine.py` and `detection/yara_scanner.py` implement dependency-free JSON-YAML Sigma and text-only YARA subsets (binary ELF YARA scanning requires external `yara-python` integration if added later).
- **systemd Journal:** Only traditional text logs (`auth.log`, `secure`) are collected. On systems that log only to the binary journal (many Arch-based distributions), authentication events are not captured; export them with `journalctl` before triage.
- **Package Integrity Scope:** `collectors/packages.py` currently implements `dpkg` `.md5sums` verification; full `rpm` DB verification and `collector-c` native C persistence/log/package collectors are not yet unified into the C binary.
- **Lab Coverage:** Checked-in `lab/ground_truth.yaml` scores inert synthetic fixtures; live VM scripts (`lab/setup_tier*.sh`) require a disposable Ubuntu LTS VM/container to run full OS-level compromises safely.
