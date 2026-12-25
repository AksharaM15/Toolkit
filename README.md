# `toolkit` — Read-Only Linux Host Forensics & Offline Triage

`toolkit` is a read-only, kernel-sandboxed Linux incident response acquisition binary (`toolkit-collect-static`) paired with a deterministic, offline forensic analysis CLI, interactive 4-screen TUI, and print-ready reporting suite (`toolkit`).

Built for first responders investigating a suspected server compromise who need volatile runtime state, sockets, deleted/fileless binaries, persistence hooks, auth logs, package status, and file timelines—**without modifying suspect storage or trusting userland binaries hooked by rootkits**.

---

## 1. Architecture & Why It Outperforms Standard Triage Scripts

Standard response scripts run target binaries (`ps`, `ss`, `ls`, `find`) and write archives onto `/tmp` or `/var`. On a compromised server, `LD_PRELOAD` rootkits hide processes from `ps`/`ls`, local disk writes overwrite unlinked attacker binaries, and reads without `O_NOATIME` contaminate file access timestamps.

```text
┌─────────────────────────────────────────────┐       ┌──────────────────────────────────────────────────┐
│ Suspect Linux Host (NEVER install Python)   │       │ Clean Analyst Workstation (100% Offline)         │
│                                             │       │                                                  │
│  toolkit-collect-static (Static C Binary)   │ .tar  │  toolkit (CLI · 4-Tab TUI · White HTML Reports)  │
│  ├─ PR_SET_NO_NEW_PRIVS + Landlock + seccomp├──────▶│  ├─ Trusted Workstation Ed25519 + Custody Proof  │
│  ├─ st_dev same-device write refusal        │stream │  ├─ Offline Host Record Derivation (`derive.py`)   │
│  ├─ O_NOATIME + O_NOFOLLOW + statx          │  or   │  ├─ Automatic Attack Reconstruction Engine       │
│  ├─ 5 cross-view checks + (deleted) exe rec.│  USB  │  ├─ Context-Aware IOC Detection + Allowlists     │
│  ├─ Raw host file copies + file_index.jsonl │       │  ├─ MITRE ATT&CK Matrix & Navigator Export       │
│  └─ Forensic Impact Ledger + self-noise tag │       │  └─ Baseline Diff · Unified UTC Timeline · BSA   │
└─────────────────────────────────────────────┘       └──────────────────────────────────────────────────┘
```

### Core Capabilities

1. **Remote & Local Parity via Static C Collection + Offline Derivation (`collect_files.c` -> `analysis/derive.py`):** On `standard`, `full`, and `targeted` profiles, `toolkit-collect-static` reads raw persistence paths (`/etc/passwd`, `/etc/sudoers*`, `cron*`, `systemd`, `authorized_keys`, shell profiles/histories, `/etc/ld.so.preload`, `sshd_config`, `/etc/hosts`, `/etc/resolv.conf`, `/var/lib/dpkg/status`, `/var/www`, `auth.log*`/`secure`) using `O_NOATIME`/`O_NOFOLLOW`, keeps the newest 4 MB of large logs, enforces UTF-8/path safety (`tk_utf8_seq_len`), caps each watched root at 8,000 indexed entries (`INDEX_PER_ROOT` so one flooded directory cannot starve others), and derives structured persistence, log, stealth, and package records offline on the analyst workstation.
2. **Automatic Attack Reconstruction Engine (`toolkit reconstruct`):** Correlates observed evidence dynamically into chronological kill-chain stages (`Initial Access` -> `Execution` -> `Persistence` -> `Defense Evasion` -> `Command & Control / Impact`) and causal artifact links (parent spawn, recovered ELF binary, evasion env, remote socket).
3. **Context-Aware IOC Detection & Feeds (`toolkit triage` / `findings` / `ioc`):** Checks process lineage (web/SSH/cron services spawning `/tmp` or deleted binaries), matches case IPs/domains/URLs/hashes against MISP JSON & `abuse.ch` Feodo/URLhaus/ThreatFox feeds (`--ioc-feed`), prioritizes high-signal runtime indicators ahead of benign JIT mappings, mutes `COLLECTOR_ACTIVITY` self-noise and `ignored_ips` / `ignored_paths` / CIDR ranges in [profiles/allowlist.yaml](profiles/allowlist.yaml), and ranks findings `0–100` using **Severity + Corroboration Confidence + Evidence Quality**.
4. **Tamper Protection & Active Tamper Detection (`toolkit verify` / `proof`):**
   - *Protection:* Enforces `PR_SET_NO_NEW_PRIVS`, `Landlock`, and `seccomp-bpf` read-only locks, refuses target-disk writes (`st_dev`), preserves `atime` (`O_NOATIME`), streams atomically over SSH via `.partial` files, refuses non-empty case directories, seals manifests with RFC 8785 SHA-256 + Ed25519 using a workstation key outside case folders (`~/.config/toolkit/keys/`), and chains `custody.jsonl` anchored with an Ed25519 tail signature (`custody.sig`).
   - *Detection:* Catches `.tar` byte flips, edited/truncated/multi-deleted custody chains and trailing record deletion (`custody.sig`), duplicate/traversal archive paths, and forged signatures—and flags host anti-forensics (`OBSERVATION_TAMPERED`, timestomped metadata, wiped logs, `/dev/null` history symlinks, deleted running binaries, and `LD_PRELOAD`).
5. **MITRE ATT&CK STIX & Community Sigma Engine (`toolkit attack` / `sigma` / `export`):** Ingests official MITRE ATT&CK Enterprise STIX 2.1 (`enterprise-attack.json`), evaluates YAML/JSON community Sigma rules (`|all`, `|re`, `|base64`, `|base64offset`, `1 of ...` / `all of ...`, Linux field aliases), explicitly surfaces unsupported Sigma modifiers (`RuleFormatError`), and exports ATT&CK Navigator layers & STIX 2.1 bundles.
6. **Historical Baselining & Multi-Run Drift (`toolkit diff` / `baseline`):** Compares clean snapshots against compromised cases (`toolkit diff`) and stores sequential collections in SQLite (`baseline_collections`) via `toolkit baseline record|report`, flagging compromises already present in Collection #1 (`pre_existing_compromise_in_baseline`).
7. **Unified Chronological UTC Timeline & Gap Analysis (`toolkit timeline`):** Combines host boot (`boot_time_unix`), process launch times (`boot_time + start_time_ticks`), raw `journalctl -o json` streams (`--journal`), `auth.log`/`secure` `auth_events`, `mtime`/`ctime` timestomp divergences, persistence changes, package mismatches, stealth checks, cross-view tamper alerts, and custody events—annotated with `collected_at_utc`, `timestamp_provenance`, and automatic `JOURNAL_SEQUENCE_GAP`, `QUIET_LOG_GAP`, `TIMESTAMP_PROVENANCE_ANOMALY`, and `FUTURE_EVENT_TIMESTAMP` detection.

| Capability | `toolkit` | UAC / CatScale | `rkhunter` / `chkrootkit` |
| :--- | :--- | :--- | :--- |
| **Target Footprint** | Static C binary, streaming `.tar`, zero suspect disk writes | Shell scripts invoking host tools | Local scripts calling host tools |
| **Kernel Read-Only Lock** | **Yes** (`no_new_privs` + `Landlock` + `seccomp-bpf`) | No | No |
| **`LD_PRELOAD` Immunity** | **Yes** (direct raw syscalls in static C) | Partial | No |
| **Cross-View Checks** | **Yes** (5 domains: PIDs, `AF_NETLINK`, modules, `getdents64`, `bpf()`) | No | Signature heuristics only |
| **Workstation Key Trust + Custody** | **Yes** (`~/.config/toolkit/keys/` + Ed25519 + hash-chained `custody.jsonl`) | Hash list only | None |

---

## 2. Detection Rules & How Servers Are Evaluated

`toolkit` evaluates collected evidence deterministically offline without trusting target binaries or executing collected scripts:

### Sigma & YARA Rules (`rules/sigma/`, `rules/yara/`)

| Rule ID | Category | Detection Logic / Trigger | Severity | MITRE ATT&CK |
| :--- | :--- | :--- | :--- | :--- |
| `M3-SIGMA-CROSSVIEW-001` | Cross-View | Flags any cross-view domain reporting `OBSERVATION_TAMPERED` | `CRITICAL` | `T1014` |
| `M3-SIGMA-VOLATILE-001` | Process | Active process with `exe_deleted`, `exe_memfd`, or `/tmp`/`/dev/shm` path | `HIGH` | `T1620`, `T1070.004` |
| `M3-SIGMA-ENV-STEALTH-001` | Process Env | `/proc/<pid>/environ` sets `LD_PRELOAD` or `HISTFILE=/dev/null` / `HISTSIZE=0` | `HIGH` | `T1574.006`, `T1562.003` |
| `M3-SIGMA-PERSIST-001` | Persistence | Cron / systemd entry containing `/tmp/`, `/dev/shm/`, or `curl`/`wget` piped to shell | `HIGH` | `T1053.003`, `T1543.002`, `T1059.004` |
| `M3-SIGMA-SSH-FORCED-001` | SSH Keys | `authorized_keys` line configured with `command=` forced execution | `HIGH` | `T1098.004` |
| `M3-SIGMA-TIMESTOMP-001` | Logs / Files | Empty text auth logs (`auth.log`/`syslog`/`messages`) or `statx` `MTIME_*` anomaly | `LOW` | `T1070.002`, `T1070.006` |
| `TK_YARA_REVERSE_SHELL_OR_PRELOAD` | YARA Text | Matches `/dev/tcp/`, `bash -i`, `nc -e `, or `ld.so.preload` in artifacts | `HIGH` | `T1059.004`, `T1574.006` |
| `M3_YARA_SUSPICIOUS_DOWNLOAD` | YARA Text | Requires `"curl "` AND `"\| sh"` on the same line (`scope = "line"`) | `HIGH` | `T1105`, `T1059.004` |

### Offline Host Rules (`analysis/host_rules.py`)

Evaluated directly against raw `host/*` files and `host/file_index.jsonl` gathered by the static C collector:

| Rule ID | Trigger Condition | Severity | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| `HOST-EXTRA-UID0` | Non-`root` account with UID `0` in `host/etc/passwd` | `CRITICAL` | `T1136.001` |
| `HOST-BAD-COMMAND` | Reverse shells (`/dev/tcp`, `nc -e`, Python `pty.spawn`), `curl\|sh`, `base64 -d\|sh`, or `exec -a [k...` in autostart files | `HIGH` | `T1059.004` |
| `HOST-TEMP-EXEC` | Cron, systemd, or autostart unit executing out of `/tmp/`, `/var/tmp/`, or `/dev/shm/` | `HIGH` | `T1053.003` |
| `HOST-LOGIN-AFTER-FAILURES` | Successful SSH authentication after prior failed attempts from the same IP in `auth.log` / `secure` | `HIGH` | `T1110.001`, `T1078` |
| `HOST-SUID-UNUSUAL` | Regular SUID (`04000`) binary in `/tmp/`, `/var/tmp/`, `/dev/shm/`, `/home/`, `/usr/local/`, `/var/www/` (`HIGH`), or non-`chrome-sandbox` binary in `/opt/` (`MEDIUM`) | `HIGH` / `MEDIUM` | `T1548.001` |
| `HOST-BRUTE-FORCE` | `>= 5` failed password authentication attempts from a single IP | `MEDIUM` | `T1110.001` |
| `HOST-RECENT-CHANGE` | File `ctime` changed within 7 days of host `collected_at_utc` (or newest indexed timestamp) in watched OS/web paths | `LOW` | — |

### Cross-View Checks, Stealth & Context Chains
- **5 Kernel Cross-View Checks (`crossview/checks.jsonl`):** Compares `/proc` `getdents64` vs sequential `statx` PID walk, `/proc/net` vs `AF_NETLINK SOCK_DIAG` (with dual-pass race recheck so transient closing sockets mark `CONSISTENT`/`RACED` rather than false `OBSERVATION_TAMPERED`), `/proc/modules` vs `/sys/module/*/initstate`, directory `getdents64` vs `statx`, and `bpf()` programs.
- **Stealth & Package Collectors (`collectors/stealth.py`, `packages.py`):** Flags truncated or `/dev/null`-linked shell history, unexpected `/etc/hosts` / `resolv.conf` overrides, PHP/Python web shells, world-accessible `docker.sock`, and `dpkg` MD5 mismatches.
- **Attack Chains (`analysis/risk_and_chains.py`):** Corroborates `CHAIN-PROC-SOCK-PERSIST` (`CRITICAL`), `CHAIN-AUTH-PRIVESC` (`HIGH`), and `CHAIN-EVASION-IMPLANT` (`HIGH`/`CRITICAL`) only across independent evidence signals.

---

## 3. Where to Use & Precautions

- **Remote Live Response:** `toolkit remote collect user@host --output ./cases/c1` runs `toolkit-collect-static` (`standard` profile by default) over hardened SSH (`ssh -a -T --`, 300s timeout, concurrent multiplexed reads, atomic `.partial` save) and tags responder activity as `COLLECTOR_ACTIVITY`.
- **Air-Gapped / USB Console:** Copy only `collector-c/bin/toolkit-collect-static` onto clean USB media and write to that external USB mount (`--output /mnt/usb/case.tar`).
- **What to Avoid:**
  - **Never** run `./install.sh`, `git clone`, `pip`, or Python on a compromised server—only the static C binary touches the target.
  - **Never** write evidence output onto the suspect disk (`/`, `/tmp`, `/var`); same-device `st_dev` writes are refused (`exit=3`).
  - **Never** pass an already-populated `--output` folder to `toolkit collect` / `remote collect` (refused so separate incidents never mix).
  - **Do not** ignore `OBSERVATION_TAMPERED` or `DOCUMENTED_IMPACT` notices; under confirmed L4 kernel/eBPF rootkits, capture external RAM (`AVML`/`LiME`) before rebooting.
  - **Do not** unpack untrusted `.tar` archives manually with `tar -xf`; analyze via `toolkit verify` / `toolkit replay`.

---

## 4. Installation & Short Command Reference

Run on your **clean analyst workstation** (tested on Python 3.11–3.14):

```bash
git clone https://github.com/AksharaM15/Toolkit.git toolkit
cd toolkit
./install.sh
toolkit doctor
```

*(Ensure `~/.local/bin` is on your `PATH`. The first local or remote collection generates your persistent Ed25519 analyst signing keypair at `~/.config/toolkit/keys/` with `0600` private key permissions.)*

| Command | Purpose |
| :--- | :--- |
| `toolkit doctor` | Verify Python, `cryptography`, static C binary, profiles & Sigma/YARA rule counts |
| `toolkit profiles list` | List acquisition profiles (`quick` volatile-only, `standard`, `full`, `targeted`) |
| `toolkit collect --dry-run` | Probe kernel `no_new_privs`, `Landlock`, `seccomp`, `hidepid`, and `st_dev` guardrails |
| `toolkit collect --output DIR` | Run static C collector into fresh directory, derive records & seal with Ed25519 |
| `toolkit remote collect USER@HOST --output DIR` | Stream static C collector (`standard` default) over SSH into signed workstation bundle |
| `toolkit verify CASE` | Verify SHA-256 hashes, Ed25519 manifest & `custody.sig` tail anchor & custody chain |
| `toolkit triage CASE` | Print 60s verdict, Risk Score, chains, ATT&CK techniques & Top-5 threats (`--ioc-feed`) |
| `toolkit reconstruct CASE` | Show automatic multi-stage kill-chain reconstruction, causal graph & tamper status |
| `toolkit findings CASE` | List all context-aware Sigma, YARA, `HOST-*`, stealth & chain findings |
| `toolkit ioc extract\|match CASE` | Extract bundle IOCs or match against MISP JSON / `abuse.ch` CSV feeds (honors `ignored_ips`) |
| `toolkit sigma features\|run` | Print supported/unsupported Sigma matrix or run unmodified YAML rules cleanly |
| `toolkit attack load-stix FILE` | Parse official MITRE ATT&CK Enterprise STIX 2.1 bundle (`enterprise-attack.json`) |
| `toolkit process-tree CASE` | Show flagged processes pinned above the full parent-child hierarchy |
| `toolkit timeline CASE` | Print unified UTC timeline + `timestamp_provenance` (`--journal FILE`, `--gaps`, `--json`) |
| `toolkit diff BASELINE CURRENT` | Compare baseline vs current `.tar`/directory (`--format text\|json`) |
| `toolkit baseline record\|report` | Track sequential host collections in SQLite (reboots, missed runs, RSS/elapsed, drift triage) |
| `toolkit replay CASE` | Deterministic offline Sigma/YARA/host-rule/correlation replay (`--output out.json`) |
| `toolkit tui CASE` | Launch 4-screen colorized TUI (`1–4` tabs, `w` open HTML report, `c` open BSA cert, `q` quit) |
| `toolkit report CASE --format html --output r.html --open` | Render print-ready white CSP-hardened HTML/MD/JSON report & open in browser |
| `toolkit export CASE --format stix\|navigator\|plaso` | Export STIX 2.1 bundle, MITRE ATT&CK Navigator JSON, or Plaso JSONL |
| `toolkit certificate CASE --format html --output c.html --open` | Generate printable BSA Section 63 draft certificate *(requires legal review)* |
| `toolkit demo [--keep]` | Run zero-mutation live demo in `/tmp` (kept at `/tmp/toolkit-demo` with `--keep`) |
| `toolkit benchmark [--json]` | Run kernel probe, `ptrace` 0-write audit, live diff/tamper proof & regression score |

---

## 5. Verification & Live Walkthrough

Every check below runs safely without modifying host OS configuration. Run Steps 1–5 in sequence for a complete verification pass:

### Step 1 — Verify Toolchain & Kernel Sandbox
```bash
toolkit doctor
toolkit collect --dry-run
```
**Expected:** `collector_c_static_exists: true`, `sigma_rules_count: 6`, `yara_rules_count: 2`, and `--dry-run` shows `no_new_privs=true`, `seccomp=true`, and active `landlock` ABI status.

### Step 2 — Run Live Rootkit Bypass, Zero-Write & Reconstruction Demo
```bash
toolkit demo --keep
```
**What this proves dynamically:**
1. Locks read-only kernel filters and refuses writing to host storage `/var/tmp` (`exit=3`).
2. Traces `toolkit-collect-static` with `ptrace_write_audit` (`open_write_count=0`, `write_non_stdio_count=0`, `fs_mutate_count=0`).
3. Spawns an unlinked `/tmp` RWX binary (`HISTFILE=/dev/null`) plus a target PID hidden from `libc` `ls /proc` via `LD_PRELOAD`.
4. Captures the hidden PID via raw kernel syscalls, recovers the deleted ELF binary, signs/verifies with your workstation Ed25519 key + `custody.jsonl`, and writes white print-ready reports at `file:///tmp/toolkit-demo/report.html` and `file:///tmp/toolkit-demo/bsa_s63_certificate.html`.

### Step 3 — Inspect Tamper Proof, Attack Reconstruction, Timeline & TUI
```bash
toolkit verify /tmp/toolkit-demo
toolkit reconstruct /tmp/toolkit-demo
toolkit timeline /tmp/toolkit-demo | head -n 20
toolkit tui /tmp/toolkit-demo
```
**Inside `toolkit tui`:** Cycle through `1` **Triage**, `2` **Findings**, `3` **Processes**, and `4` **Proof & CrossView**. Press **`w`** to open the white HTML forensic report in your browser, **`c`** to open the printable BSA Section 63 draft certificate, and **`q`** to quit.

### Step 4 — Live Syscall Probe, Dynamic Tamper Detection & Benchmark
```bash
toolkit benchmark
```
**What this checks live:**
- Benchmarks `statx` vs `fstatat`, `seccomp-bpf` overhead, `Landlock` setup time, and `O_NOATIME` `EPERM` fallback.
- Traces `quick` and `standard` profiles via `ptrace` (`0` filesystem mutations).
- Runs a live baseline-vs-compromised collection + `toolkit diff`, proves `toolkit verify` catches injected `.tar` byte flips, edited `custody.jsonl` rows, and corrupted `manifest.sig` signatures, and verifies Clean + L1–L3 rule regression (`Precision: 1.00 | Recall: 1.00`).

### Step 5 — Full Automated Test Suite
```bash
python3 -m unittest discover -s tests/units -v
python3 -m unittest discover -s tests/fuzz -v
python3 -m unittest discover -s tests/adversarial -v
python3 -m unittest discover -s tests/vm_ci -v
python3 -m unittest discover -s tests -p "test_member1_e2e.py" -v
```
Runs all 53 unit, line-scoped YARA, host-rule, offline-derivation, safe-tar, remote-packaging, adversarial C collector, parser fuzzing, baseline-diff, tamper-detection, and end-to-end CLI tests (matching `.github/workflows/tests.yml`).

### Step 6 — End-to-End Evaluation, Cross-Distro Matrix & Full VM Lab
Run the 6-area evaluation, 5-distro validation, pinned 211-rule SigmaHQ + `pySigma` reference comparison, and 25-scenario ATT&CK emulation:
```bash
python3 lab/run_evaluation.py              # 6-area evaluation (live feeds -> /tmp/toolkit-eval)
python3 lab/validate_cross_distro.py       # Ubuntu, Debian, Fedora, Alpine & Arch host parity + ptrace
python3 lab/validate_sigma_pinned.py       # Pinned 211 SigmaHQ Linux rules vs pySigma reference
python3 lab/emulate_25_attacks.py          # 25 ATT&CK scenarios + clean negative control
./lab/setup_ubuntu_vm.sh                   # Boot real Ubuntu 24.04 KVM VM (sshd, auditd, cron, journald)
```
See observed outputs and open gaps in [docs/evaluation-report.md](docs/evaluation-report.md), [docs/cross-distro-matrix.md](docs/cross-distro-matrix.md), [docs/sigma-pinned-validation.md](docs/sigma-pinned-validation.md), and [docs/attack-emulation-25.md](docs/attack-emulation-25.md). Hourly continuous collection units live in [deploy/systemd/toolkit-baseline.timer](deploy/systemd/toolkit-baseline.timer) and [deploy/systemd/toolkit-baseline.service](deploy/systemd/toolkit-baseline.service).

For standalone host VM compromise tiers (modify `/etc/cron.d`, `/etc/systemd/system`, `/var/log/auth.log`, `/root/.ssh/authorized_keys`, or `/etc/ld.so.preload`; refuse without `--confirm-lab-vm`):
```bash
sudo toolkit lab run-tier 1 --confirm-lab-vm   # Cron, systemd, SSH command=, deleted binary
sudo toolkit lab run-tier 2 --confirm-lab-vm   # Log wipe + statx timestomped binary
sudo toolkit lab run-tier 3 --confirm-lab-vm   # Userland LD_PRELOAD hook test
sudo toolkit lab run-tier 4 --confirm-lab-vm   # Kernel taint, module & eBPF visibility check

# Clean up planted VM artifacts:
sudo toolkit lab run-tier 1 --confirm-lab-vm --cleanup
```

---

## 6. Architecture Docs & Contributors

- **Deep-Dive Docs:** [docs/architecture.md](docs/architecture.md) · [docs/threat-model.md](docs/threat-model.md) · [docs/evidence-format.md](docs/evidence-format.md) · [docs/kernel-compat-and-fallbacks.md](docs/kernel-compat-and-fallbacks.md) · [docs/evaluation-report.md](docs/evaluation-report.md) · [docs/cross-distro-matrix.md](docs/cross-distro-matrix.md) · [docs/sigma-pinned-validation.md](docs/sigma-pinned-validation.md) · [docs/attack-emulation-25.md](docs/attack-emulation-25.md) · [docs/limitations.md](docs/limitations.md) · [PATCH_NOTES.md](PATCH_NOTES.md)
- **Project:** `toolkit` — Linux Host Forensics and Triage Toolkit for Compromised Servers
- **Contributors:** Akshar Maheshwari · Om Chandra · Tusar Jha
