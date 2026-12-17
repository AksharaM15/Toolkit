# `toolkit` — Read-Only Linux Host Forensics & Offline Triage

`toolkit` is a read-only, kernel-sandboxed Linux incident response binary (`toolkit-collect-static`) paired with a deterministic, offline forensic analysis CLI, interactive TUI, and print-ready reporting suite (`toolkit`).

Built for first responders investigating a suspected server compromise who need volatile runtime state, sockets, deleted/fileless binaries, persistence hooks, package hashes, and logs—**without writing to suspect storage or trusting userland binaries hooked by rootkits**.

---

## 1. Architecture & Why It Outperforms Standard Triage Scripts

Standard live-response scripts run host tools (`ps`, `ss`, `ls`, `find`) and write `.tar` files onto `/tmp` or `/var`. On a compromised server, `LD_PRELOAD` rootkits hide processes from `ps`/`ls`, and local disk writes overwrite unlinked artifacts and mutate `atime` timestamps.

```text
┌─────────────────────────────────────────────┐       ┌──────────────────────────────────────────────────┐
│ Suspect Linux Host (NEVER install Python)   │       │ Clean Analyst Workstation (100% Offline)         │
│                                             │       │                                                  │
│  toolkit-collect-static (Static C Binary)   │ .tar  │  toolkit (CLI · 4-Tab TUI · White HTML Reports)  │
│  ├─ PR_SET_NO_NEW_PRIVS + Landlock + seccomp├──────▶│  ├─ Ed25519 + RFC 8785 + SHA-256 + Custody Proof │
│  ├─ st_dev same-device write refusal        │stream │  ├─ Automatic Attack Reconstruction Engine       │
│  ├─ O_NOATIME + O_NOFOLLOW + statx          │  or   │  ├─ Context-Aware IOC Detection + Allowlists     │
│  ├─ 5 cross-view checks + (deleted) exe rec.│  USB  │  ├─ MITRE ATT&CK Matrix & Navigator Export       │
│  ├─ boot_time_unix + /proc/<pid>/environ    │       │  ├─ Historical Baseline Diff (Proc/Net/Persist)  │
│  └─ Forensic Impact Ledger + self-noise tag │       │  └─ Unified UTC Timeline + BSA s.63 Cert Drafts  │
└─────────────────────────────────────────────┘       └──────────────────────────────────────────────────┘
```

### Core Capabilities

1. **Automatic Attack Reconstruction Engine (`toolkit reconstruct`):** Automatically correlates observed evidence into chronological kill-chain stages (`Initial Access` -> `Execution` -> `Persistence` -> `Defense Evasion` -> `Command & Control / Impact`) and constructs causal links (for example, service parent -> untrusted child PID -> recovered ELF / outbound socket / matching persistence entry).
2. **Context-Aware IOC Detection (`toolkit findings` / `triage`):** Evaluates parent-child lineage (`nginx`/`sshd`/`cron` spawning `/tmp`, `memfd`, or deleted executables), filters `COLLECTOR_ACTIVITY` self-noise and `profiles/allowlist.yaml` baseline software, and scores threats dynamically (`0–100`) using **Severity + Corroboration Confidence + Evidence Quality** (`CONSISTENT`, `OBSERVATION_TAMPERED`, `RACED`).
3. **Tamper Protection & Active Tamper Detection (`toolkit verify` / `proof`):**
   - *Protection:* Enforces `PR_SET_NO_NEW_PRIVS`, `Landlock`, and `seccomp-bpf` read-only locks in C, refuses writes matching the target block device (`st_dev`), preserves `atime` (`O_NOATIME`), packs deterministic `.tar` headers, seals canonical metadata with RFC 8785 SHA-256 + Ed25519 (`manifest.sig`), and chains custody events in `custody.jsonl`.
   - *Detection:* Catches bit-flips, missing/extra archive files, altered custody rows, and forged signatures at verification time—and flags host-side anti-forensics (cross-view `OBSERVATION_TAMPERED`, `statx` timestomps, wiped logs, `/dev/null` shell histories, `LD_PRELOAD`, and deleted running executables).
4. **MITRE ATT&CK Mapping (`toolkit export --format navigator`):** Maps triggered Sigma rules, YARA signatures, stealth checks, and attack chains to Enterprise ATT&CK Technique IDs and Tactics, surfacing a unified ATT&CK table in the CLI, HTML report, and ATT&CK Navigator JSON layer.
5. **Historical Baselining & Comparison (`toolkit diff`):** Compares clean golden snapshots against compromised captures across persistence files, `dpkg` packages, file `statx` metadata, running binaries, network sockets, DNS/hosts hashes, and cross-view consistency.
6. **Unified Chronological UTC Timeline (`toolkit timeline`):** Timelines every evidence source in UTC—host boot (`boot_time_unix`), process launch times (`boot_time + start_time_ticks`), `btime`/`ctime`/`mtime` timestomp divergences, persistence changes, auth logs, package mismatches, stealth checks, cross-view flags, Forensic Impact Ledger operations, and custody events.

| Capability | `toolkit` | UAC / CatScale | `rkhunter` / `chkrootkit` |
| :--- | :--- | :--- | :--- |
| **Target Footprint** | Single static C binary, streaming `.tar`, zero disk writes | Shell scripts invoking host tools | Local scripts invoking host binaries |
| **Kernel Read-Only Lock** | **Yes** (`no_new_privs` + `Landlock` + `seccomp-bpf`) | No | No |
| **`LD_PRELOAD` Immunity** | **Yes** (direct raw kernel syscalls in static C) | Partial | No |
| **Cross-View Checks** | **Yes** (5 domains: PIDs, `AF_NETLINK`, modules, `getdents64`, `bpf()`) | No | Signature heuristics only |
| **Tamper Proof + Detection** | **Yes** (RFC 8785 + Ed25519 + hash-chained `custody.jsonl`) | Hash list only | None |

---

## 2. Detection Rules & How Servers Are Evaluated

`toolkit` evaluates collected bundles deterministically offline without trusting host tools or executing captured files:

### Sigma & YARA Rules (`rules/sigma/`, `rules/yara/`)

| Rule ID | Category | Detection Logic / Trigger | Severity | MITRE ATT&CK |
| :--- | :--- | :--- | :--- | :--- |
| `M3-SIGMA-CROSSVIEW-001` | Cross-View | Flags any cross-view domain reporting `OBSERVATION_TAMPERED` | `CRITICAL` | `T1014` |
| `M3-SIGMA-VOLATILE-001` | Process | Active process with `exe_deleted`, `exe_memfd`, or `/tmp`/`/dev/shm` path | `HIGH` | `T1620`, `T1070.004` |
| `M3-SIGMA-ENV-STEALTH-001` | Process Env | `/proc/<pid>/environ` contains `LD_PRELOAD` or `HISTFILE=/dev/null` / `HISTSIZE=0` | `HIGH` | `T1574.006`, `T1562.003` |
| `M3-SIGMA-PERSIST-001` | Persistence | Cron / systemd entry containing `/tmp/`, `/dev/shm/`, or `curl`/`wget` piped execution | `HIGH` | `T1053.003`, `T1543.002`, `T1059.004` |
| `M3-SIGMA-SSH-FORCED-001` | SSH Keys | `authorized_keys` line with forced `command=` execution option | `HIGH` | `T1098.004` |
| `M3-SIGMA-TIMESTOMP-001` | Logs / Files | Empty text auth logs (`auth.log`/`syslog`/`messages`) or `statx` `MTIME_*` anomaly | `LOW` | `T1070.002`, `T1070.006` |
| `TK_YARA_REVERSE_SHELL_OR_PRELOAD` | YARA Text | Matches `/dev/tcp/`, `bash -i`, `nc -e `, or `ld.so.preload` in artifacts | `HIGH` | `T1059.004`, `T1574.006` |
| `M3_YARA_SUSPICIOUS_DOWNLOAD` | YARA Text | Matches download-and-execute or staging path patterns (`curl `, `\| sh`, `/tmp/`, `/dev/shm/`) | `HIGH` | `T1105`, `T1059.004` |

### Cross-View, Stealth, Package & Context Chains

- **5 Kernel Cross-View Checks (`crossview/checks.jsonl`):** Compares `/proc` `getdents64` vs sequential `statx` PID probe (`1..max`), `/proc/net` vs `AF_NETLINK SOCK_DIAG`, `/proc/modules` vs `/sys/module/*/initstate`, directory `getdents64` vs `statx`, and `bpf()` program enumeration.
- **Stealth & Integrity Collectors (`collectors/stealth.py`, `packages.py`):** Detects truncated/devnull shell history (`T1562.003`), `/etc/hosts` & `/etc/resolv.conf` overrides (`T1565.001`, `T1584.002`), web shells in `/var/www` / nginx (`T1505.003`), exposed `docker.sock` (`T1611`), and `dpkg --verify` / `.md5sums` mismatches (`T1554`).
- **Context-Aware Attack Chains (`analysis/risk_and_chains.py`):** Corroborates `CHAIN-PROC-SOCK-PERSIST` (`CRITICAL`), `CHAIN-AUTH-PRIVESC` (`HIGH`), and `CHAIN-EVASION-IMPLANT` (`HIGH`/`CRITICAL`) only when independent evidence streams corroborate, preventing single weak signals from inflating risk scores.

---

## 3. Where to Use & What to Avoid

- **Remote Live Response:** `toolkit remote collect user@host --output ./cases/c1` streams `.tar` bytes over hardened SSH (`ssh -a -T --`), automatically tags responder activity as `COLLECTOR_ACTIVITY`, and seals the case on your workstation. *(Note: remote binary attestation is explicitly marked `NOT_ATTESTED_BY_REMOTE_HOST` in `manifest.json`.)*
- **Air-Gapped / USB Console:** Copy only `collector-c/bin/toolkit-collect-static` onto clean USB media and write to that external USB mount (`--output /mnt/usb/case.tar`).
- **Precautions — What to Avoid:**
  - **Never** install Python dependencies, run `./install.sh`, or run `git clone` on a compromised host.
  - **Never** write evidence to the suspect disk (`/`, `/tmp`, `/var`); the C collector blocks same-device `st_dev` outputs (`exit=3`).
  - **Do not** ignore `OBSERVATION_TAMPERED` or `DOCUMENTED_IMPACT` ledger notices; under confirmed L4 kernel/eBPF rootkits, capture external physical memory (`AVML`/`LiME`) before rebooting.
  - **Do not** extract untrusted archives with raw `tar -xf`; use `toolkit verify` / `toolkit replay`.

---

## 4. Installation & Short Command Reference

Run on your **clean analyst workstation** (tested on Python 3.11–3.14):

```bash
git clone https://github.com/AksharaM15/Toolkit.git toolkit
cd toolkit
./install.sh
toolkit doctor
```

*(Ensure `~/.local/bin` is on your `PATH`.)*

| Command | Purpose |
| :--- | :--- |
| `toolkit doctor` | Check Python, crypto, static C binary, profiles & Sigma/YARA rule counts |
| `toolkit profiles list` | List collection profiles (`quick`, `standard`, `full`, `targeted`) |
| `toolkit collect --dry-run` | Probe kernel `no_new_privs`, `Landlock`, `seccomp`, `hidepid`, and `st_dev` |
| `toolkit collect --output DIR` | Run static collector & create signed, hash-chained case bundle (`--seccomp-only` if unprivileged) |
| `toolkit remote collect USER@HOST --output DIR` | Stream static C collector over hardened SSH into signed local bundle |
| `toolkit verify CASE` | Verify SHA-256 digests, Ed25519 signature & custody chain (`--json` supported) |
| `toolkit triage CASE` | Print 60s verdict, Risk Score, correlated chains, ATT&CK map & Top-5 threats |
| `toolkit reconstruct CASE` | Show automatic multi-stage kill-chain reconstruction, causal graph & tamper status |
| `toolkit findings CASE` | List all context-aware Sigma, YARA, stealth & chain findings |
| `toolkit process-tree CASE` | Show flagged processes pinned above the full parent-child tree |
| `toolkit timeline CASE` | Print unified chronological UTC timeline across all artifacts |
| `toolkit diff BASELINE CURRENT` | Compare baseline vs current persistence, packages, metadata, procs, sockets & DNS (`--format text\|json`) |
| `toolkit replay CASE` | Run deterministic offline Sigma/YARA/correlation replay (`--output out.json`) |
| `toolkit tui CASE` | Launch 4-screen colorized TUI (`1–4` tabs, `w` open HTML report, `c` open BSA cert, `q` quit) |
| `toolkit report CASE --format html --output r.html --open` | Render print-ready white CSP-hardened HTML/MD/JSON report & open in browser |
| `toolkit export CASE --format stix\|navigator\|plaso` | Export STIX 2.1 bundle, MITRE ATT&CK Navigator layer, or Plaso JSONL |
| `toolkit certificate CASE --format html --output c.html --open` | Generate printable BSA Section 63 draft certificate *(requires legal counsel review)* |
| `toolkit demo [--keep]` | Run zero-mutation live demo in `/tmp` (saved at `/tmp/toolkit-demo` with `--keep`) |
| `toolkit benchmark [--json]` | Run kernel syscall probe, `ptrace` 0-write audit, live diff/tamper proof & regression score |

---

## 5. Verification & Live Walkthrough (Mentor Demo Flow)

Every check below runs safely on a workstation or inside an isolated VM without altering host OS files. Follow Steps 1–6 in order for a complete verification walkthrough:

### Step 1 — Verify Toolchain & Kernel Sandbox
```bash
toolkit doctor
toolkit collect --dry-run
```
**Expected:** `collector_c_static_exists: true`, `sigma_rules_count >= 6`, `yara_rules_count >= 2`, and `--dry-run` prints `no_new_privs=true`, `seccomp=true`, and active `landlock` ABI status.

### Step 2 — Run Live Rootkit Bypass, Zero-Write & Reconstruction Demo
```bash
toolkit demo --keep
```
**What this proves dynamically:**
1. Enforces kernel read-only locks and refuses writing output onto `/var/tmp` (`exit=3`).
2. Audits `toolkit-collect-static` via `ptrace_write_audit` (`open_write_count=0`, `write_non_stdio_count=0`, `fs_mutate_count=0`).
3. Spawns an unlinked `/tmp` RWX process (`HISTFILE=/dev/null`) plus an `LD_PRELOAD`-hidden process unseen by `ls /proc`.
4. Captures the hidden PID via raw syscalls, recovers the deleted ELF binary, verifies SHA-256 + Ed25519 + `custody.jsonl`, and outputs a live risk verdict with clickable `file:///tmp/toolkit-demo/report.html` and `bsa_s63_certificate.html` links.

### Step 3 — Inspect Tamper Check, Attack Reconstruction, Timeline & Interactive TUI
```bash
toolkit verify /tmp/toolkit-demo
toolkit reconstruct /tmp/toolkit-demo
toolkit timeline /tmp/toolkit-demo | head -n 20
toolkit tui /tmp/toolkit-demo
```
**Inside `toolkit tui`:** Navigate `1` **Triage**, `2` **Findings**, `3` **Processes**, `4` **Proof & CrossView**. Press **`w`** to open the clean white HTML incident report in your browser, **`c`** to open the BSA Section 63 draft certificate, and **`q`** to exit.

### Step 4 — Live Syscall Probe, Dynamic Tamper Detection & Benchmark
```bash
toolkit benchmark
```
**What this checks live:**
- Measures live `statx` vs `fstatat`, `seccomp-bpf` per-call overhead, `Landlock` setup latency, and `O_NOATIME` `EPERM` fallback.
- Traces `quick` and `standard` profiles via `ptrace` (`0` filesystem mutations).
- Collects a live baseline vs compromised snapshot dynamically, tests `toolkit diff` process drift, proves `toolkit verify` catches injected `.tar` byte flips, `custody.jsonl` edits, and forged `manifest.sig` signatures, and verifies Clean + Tier L1–L3 rule regression (`Precision: 1.00 | Recall: 1.00`).

### Step 5 — Full Automated Test Suite
```bash
python3 -m unittest discover -s tests/units -v
python3 -m unittest discover -s tests/fuzz -v
python3 -m unittest discover -s tests/adversarial -v
python3 -m unittest discover -s tests/vm_ci -v
python3 -m unittest discover -s tests -p "test_member1_e2e.py" -v
```
Runs all unit, integrity, remote-case packaging, safe-tar-extraction, adversarial C collector, parser fuzzing, risk/stealth, baseline-diff, tamper-detection, and end-to-end CLI integration tests (matching `.github/workflows/tests.yml`).

### Step 6 — Disposable Lab VM Compromise Tiers *(Isolated VM Only)*
Tier setup scripts modify `/etc/cron.d`, `/etc/systemd/system`, `/var/log/auth.log`, or `/etc/ld.so.preload` and refuse to run without `--confirm-lab-vm`:
```bash
sudo toolkit lab run-tier 1 --confirm-lab-vm   # Cron, systemd, SSH command=, deleted binary
sudo toolkit lab run-tier 2 --confirm-lab-vm   # Log wipe + statx timestomped binary
sudo toolkit lab run-tier 3 --confirm-lab-vm   # Userland LD_PRELOAD hook test
sudo toolkit lab run-tier 4 --confirm-lab-vm   # Kernel taint, module & eBPF visibility check

# Clean up planted VM artifacts:
sudo toolkit lab run-tier 1 --confirm-lab-vm --cleanup
```

---

## 6. Architecture Docs & Team

- Deep-dive docs: [docs/architecture.md](docs/architecture.md) · [docs/threat-model.md](docs/threat-model.md) · [docs/evidence-format.md](docs/evidence-format.md) · [docs/kernel-compat-and-fallbacks.md](docs/kernel-compat-and-fallbacks.md) · [docs/limitations.md](docs/limitations.md)
- **Project:** Linux Host Forensics and Triage Toolkit for Compromised Servers (`toolkit`)
- **Team:** Akshar Maheshwari · Om Chandra · Tusar Jha
- **Mentor:** Aabhaas Singhal
