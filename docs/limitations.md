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

- **Detection Subsets (`rules/`, `toolkit sigma features`):** `detection/sigma_engine.py` supports YAML & JSON community Sigma rules (single-event selections, `|all`, `|cidr`, `|re`, `|base64`, `|base64offset`, `1 of ...` / `all of ...`, Linux process & network field aliases), while raising explicit `RuleFormatError` on stateful aggregation (`timeframe`, `| count()`), `|windash`, `|expand`, and binary ELF YARA scanning (text YARA only without external `yara-python`).
- **Logs (`auth`, `auditd`, `journald`):** The static host snapshot includes `/var/log/audit/audit.log` and `audit.log.1` when readable. Offline derivation groups their records by audit timestamp/serial, retains the raw host files, records source SHA-256 provenance, and merges parsed events into `logs/logs_and_files.json` even when `--include-host-collectors` has already created that artifact. Audit timestamps retain available fractional seconds. Other rotated/compressed audit files are not guaranteed in this collector revision. Binary systemd journals can be exported via `journalctl -o json` and analyzed with `toolkit timeline --journal <file> --gaps` including `__SEQNUM` gap detection.
- **Custody Log Final-Record Anchor:** Hash-chaining `custody.jsonl` alone cannot detect silent deletion of trailing records unless paired with `custody.sig` (Ed25519 tail signature created on bundle seal) or an external anchor.
- **Package Integrity Scope:** `collectors/packages.py` supports `dpkg` `.md5sums` verification plus strict read-only `rpmdb.sqlite` package extraction; per-file RPM payload hash verification and legacy BerkeleyDB `Packages` parsing remain work for a future release.
- **Lab Coverage:** Checked-in `lab/ground_truth.yaml` scores inert fixtures, while [`lab/run_evaluation.py`](../lab/run_evaluation.py) drives an isolated `ubuntu:24.04` container plus real host `journald`, `auditd`, `abuse.ch`/MISP, MITRE ATT&CK STIX, and 20 SigmaHQ rules; full host-level Tier L1–L4 scripts (`lab/setup_tier*.sh`) require a disposable Linux VM (`--confirm-lab-vm`).
