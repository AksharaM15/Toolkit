# `toolkit` — Linux Host Forensics & Triage Toolkit

A read-only, kernel-sandboxed Linux incident response acquisition binary (`toolkit-collect-static`) paired with a deterministic, offline forensic analysis CLI and interactive terminal UI (`toolkit`).

Built for first responders who need volatile runtime state, network sockets, deleted/fileless executables, persistence artifacts, package hashes, and authentication logs from a suspected compromised Linux server—**without altering target storage or trusting userland binaries hooked by malware**.

---

## 1. What Is `toolkit` and Why Is It Better?

Traditional live-response scripts run host tools (`ps`, `ss`, `netstat`, `ls`, `find`) and write `.tar` files onto `/tmp` or `/var`. On a compromised server, that fails in four ways:
1. **`LD_PRELOAD` rootkits lie to host tools:** Any script relying on `libc` or `/bin/ps` misses hidden processes, ports, or files.
2. **Writing to the suspect disk destroys evidence:** Creating tarballs on `/` or updating `atime` timestamps can overwrite deleted attacker binaries and contaminate timelines.
3. **Single-view blind spots:** Reading only `/proc` or `/proc/net/tcp` misses kernel/userland discrepancies.
4. **Unverified outputs:** Raw archives lack non-repudiable cryptographic signatures and self-noise tagging.

### How `toolkit` Solves This

```text
┌─────────────────────────────────────────────┐       ┌──────────────────────────────────────────────────┐
│ Suspect Linux Host (NEVER install Python)   │       │ Clean Analyst Workstation (Offline Analysis)     │
│                                             │       │                                                  │
│  toolkit-collect-static (Static C Binary)   │  .tar │  toolkit (Python CLI + Colorized 4-Tab TUI)      │
│  ├─ PR_SET_NO_NEW_PRIVS + Landlock + seccomp├──────▶│  ├─ Ed25519 + RFC 8785 + SHA-256 verification    │
│  ├─ st_dev same-device write refusal        │stream │  ├─ Cross-Domain Attack Chains + Risk Ranker     │
│  ├─ O_NOATIME + O_NOFOLLOW + statx          │  or   │  ├─ Stealth & Anti-Forensics Detectors           │
│  ├─ 5 cross-view checks + (deleted) exe rec.│  USB  │  ├─ Sigma, YARA, Allowlists & UTC Timeline       │
│  ├─ /proc/<pid>/environ stealth flags       │       │  ├─ Visual CSP-HTML Reports & BSA s.63 Certs     │
│  └─ Forensic Impact Ledger + self-noise tag │       │  └─ Offline `replay`, `diff`, STIX/ATT&CK/Plaso  │
└─────────────────────────────────────────────┘       └──────────────────────────────────────────────────┘
```

### Sharp Detection & Triage Capabilities
- **Cross-Domain Attack Correlation:** Links separate clues into corroborated kill chains—`Process -> Socket -> Persistence` (`CHAIN-PROC-SOCK-PERSIST`), `Auth -> Privilege Escalation` (`CHAIN-AUTH-PRIVESC`), and `Evasion + Implant` (`CHAIN-EVASION-IMPLANT`).
- **Stealth & Anti-Forensics Detectors:** Inspects `/proc/<pid>/environ` in static C for `LD_PRELOAD` and history evasion (`HISTFILE=/dev/null`, `HISTSIZE=0`), plus shell history truncation, DNS/resolver hijacks (`/etc/hosts`, `/etc/resolv.conf`), web-shell patterns, and exposed `docker.sock` mounts.
- **Automated Risk Scoring (0–100) + Top-5 Ranker & Allowlists:** Ranks every finding by **Severity + Confidence + Evidence Quality** (`CONSISTENT` / `OBSERVATION_TAMPERED` / `RACED`) so 60-second triage surfaces real threats first while `profiles/allowlist.yaml` mutes known-good noise transparently.

| Capability | `toolkit` | UAC | Velociraptor | CatScale | `rkhunter` / `chkrootkit` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Target Footprint** | Static C binary (`memfd`/USB), streaming `.tar`, refuses same-device writes | Shell scripts + host binaries, writes locally | Heavy Go agent | Shell script calling host binaries | Local scripts calling host binaries |
| **Kernel Read-Only Sandbox** | **Yes** (`no_new_privs` + `Landlock` + `seccomp-bpf`) | No | No | No | No |
| **`LD_PRELOAD` Immunity** | **Yes** (raw kernel syscalls in static C) | Partial | Mostly (no cross-view checks) | No | No |
| **Cross-View Tamper Checks** | **Yes** (PIDs, `AF_NETLINK`, modules, `getdents` vs `statx`, `bpf()`) | No | Partial via custom VQL | No | Basic heuristics only |
| **Cryptographic Custody & Replay** | **Yes** (RFC 8785 + Ed25519 + hash-chained `custody.jsonl` + deterministic replay) | SHA-256 list only | Server-side storage | Basic hashes | None |

---

## 2. Where and How Can It Be Used?

### Mode A: Remote Agentless Collection Over SSH
Use when SSH is still accessible from your clean analyst workstation:
- `toolkit remote collect` connects with hardened flags (`ssh -a -T --`, agent forwarding disabled, no PTY, strict host-key verification, stream size caps).
- `toolkit-collect-static` streams deterministic `.tar` bytes to the workstation, which packages the result into a signed case with a manifest and custody chain.
- The workstation signature protects the case after receipt. The remote executable itself is not attested; the case manifest marks its hash as unverified.
- Logs the responder's own SSH PID, TTY, and connection details as `COLLECTOR_ACTIVITY` in `ledger/impact_ledger.jsonl` so your own session is never mistaken for an intruder.

### Mode B: Air-Gapped / USB Pendrive Collection
Use when SSH is blocked, firewalled, or you are on a physical/KVM/hypervisor console:
- Run the static binary from a mounted clean USB drive (`sudo /mnt/usb/toolkit-collect-static --output /mnt/usb/case.tar`).
- Enforces **same-device (`st_dev`) write refusal**: if `--output` resolves to the same block device as `/` or `/var`, the collector refuses to write.
- Unmount the USB drive and analyze offline on your workstation.

### Mode C: Offline Workstation Investigation
Once the bundle is on your workstation, every command (`verify`, `triage`, `tui`, `timeline`, `diff`, `replay`, `report`, `export`, `certificate`) runs **100% offline** with zero network calls.

---

## 3. What Should Be Avoided While Using `toolkit`

- **DO NOT run `./install.sh`, `git clone`, `pip`, or `toolkit` (Python) on a compromised server.** Only the static C binary (`toolkit-collect-static`) ever touches a suspect host.
- **DO NOT write evidence output onto the suspect server's internal disk** (`/`, `/tmp`, `/var`). Stream over `stdout`/SSH or write to external USB media on a separate `st_dev`.
- **DO NOT run live incident collection without `sudo` unless you accept `PARTIAL` visibility:** Under `hidepid=2` or `Landlock` + `yama.ptrace_scope >= 1`, non-root users cannot inspect other UIDs' `/proc/<pid>/exe` or `bpf()` IDs. Run with `sudo` on suspect servers; `--seccomp-only` is strictly a documented fallback (`DOCUMENTED_IMPACT`) for unprivileged local testing.
- **DO NOT ignore `OBSERVATION_TAMPERED` or `DOCUMENTED_IMPACT` flags** in `crossview/checks.jsonl` or `ledger/impact_ledger.jsonl`.
- **DO NOT rely solely on user-space collection for confirmed L4 kernel/eBPF rootkits:** When an attacker controls Ring 0 and hooks all syscall interfaces simultaneously, acquire physical RAM externally (**AVML** / **LiME**) or image the disk offline.
- **DO NOT unpack untrusted `.tar` archives manually with `tar -xf` on your workstation:** Always inspect via `toolkit verify` / `toolkit replay`, which block `..` traversal, symlinks, and oversized bombs without extracting to disk.

---

## 4. Installation & Setup (Analyst Workstation)

The supported full installation is from a source checkout using `./install.sh`. The CLI reads profiles and rules from that checkout and builds the static C collector there; a plain `pip install .` does not include the collector binary and runtime data files.

```bash
# 1. Clone the repository onto your clean analyst workstation
git clone https://github.com/AksharaM15/Toolkit.git toolkit
cd toolkit

# 2. Build the static C collector and install the `toolkit` CLI into ~/.local/bin
./install.sh

# 3. Verify everything is ready from any directory
toolkit --help
toolkit doctor
```

> **Note:** Make sure `~/.local/bin` is in your `PATH` (for example: `export PATH="$HOME/.local/bin:$PATH"`).

The automated test workflow runs on Python 3.11 through 3.14. Archive extraction is implemented without the Python 3.12-only `tarfile` filter argument and rejects unsafe paths, links, duplicate entries, and oversized inputs.

---

## 5. Commands Reference & What Each Command Does

### Setup, Health & Profiles
| Command | What It Does |
| :--- | :--- |
| `toolkit --help` | Displays all available commands, command groups, and quick usage examples. |
| `toolkit version` | Prints the installed `toolkit` version. |
| `toolkit doctor` | Checks Python version, `cryptography`, `gcc`, `ssh`, static C binary, profiles, and Sigma/YARA rule counts. |
| `toolkit profiles list` | Lists available acquisition profiles (`quick`, `standard`, `full`, `targeted`) and their scope. |

### Acquisition (Target & Local)
| Command | What It Does |
| :--- | :--- |
| `toolkit collect --dry-run` | Probes kernel sandbox capabilities (`no_new_privs`, `Landlock` ABI, `seccomp`, `hidepid`, `st_dev`) without collecting. |
| `toolkit collect --profile standard --output ./cases/c1` | Runs `toolkit-collect-static`, packs deterministic `bundle.tar`, generates canonical `manifest.json`, signs `manifest.sig` (Ed25519), appends `custody.jsonl`, and loads SQLite (`case.sqlite3`). Add `--seccomp-only` if testing unprivileged without `sudo`; add `--allow-same-dev` only for controlled local testing when case metadata is on the host root filesystem; add `--include-host-collectors` for Python persistence/log/dpkg checks. |
| `toolkit remote collect user@host --output ./cases/c1` | Streams `toolkit-collect-static` over hardened SSH (`ssh -a -T --`) into `./cases/c1/bundle.tar` with custody logging. |
| `sudo /mnt/usb/toolkit-collect-static --output /mnt/usb/c1.tar --manifest-out /mnt/usb/c1.manifest.json` | Standalone USB pendrive acquisition directly on an air-gapped suspect server (refuses same-device writes). |

### Verification, Triage & Interactive Analysis (Offline)
| Command | What It Does |
| :--- | :--- |
| `toolkit verify <case>` | Verifies SHA-256 digests, Ed25519 signature, and hash-chained `custody.jsonl` (`--json` for machine output). |
| `toolkit triage <case>` | Prints the 60-second verdict, Risk Score (0–100), correlated attack chains, and Top 5 ranked threats (`--allowlist` supported). |
| `toolkit findings <case>` | Lists all ranked Sigma, YARA, stealth, and attack-chain findings with plain-English explanations & next actions. |
| `toolkit process-tree <case>` | Highlights flagged/deleted/evasive processes at the top, followed by the full parent-child tree. |
| `toolkit timeline <case>` | Displays the chronological UTC timeline across persistence, logs, metadata checks, and custody events. |
| `toolkit tui <case>` | Launches the colorized 4-screen curses terminal UI (`1`–`4` tabs, `j`/`k` scroll, `w` open HTML web report in browser, `c` open BSA certificate in browser, `q` quit). |
| `toolkit diff <baseline> <current>` | Compares a clean baseline snapshot against a suspect snapshot for added/modified/removed persistence, packages, and file metadata. |
| `toolkit replay <case>` | Re-evaluates a `.tar` or case directory deterministically against Sigma and YARA rules without modifying or extracting files. |

### Reports, Exports & Certificates
| Command | What It Does |
| :--- | :--- |
| `toolkit report <case> --format html --redact-secrets --output out.html` | Exports a visual CSP-hardened (`default-src 'none'`) HTML, Markdown, JSON, or text report with secrets redacted and prints a clickable `file://` link. |
| `toolkit export <case> --format stix\|navigator\|plaso` | Exports findings to STIX 2.1, MITRE ATT&CK Navigator JSON, or Plaso JSONL. |
| `toolkit certificate <case> --format html --output cert.html` | Generates a printable HTML or Markdown draft Bharatiya Sakshya Adhiniyam (BSA) Section 63 electronic evidence certificate with clickable `file://` link *(requires legal review)*. |

---

## 6. Self-Check, Verification & Live Walkthrough (Pre-Incident Lab)

Anyone reviewing or evaluating `toolkit` can verify every security guardrail, rootkit bypass, cryptographic proof, and detection rule in under 2 minutes—**safely in `/tmp` without altering the host OS**.

### Step 1 — Workstation Readiness Check
```bash
toolkit --help
toolkit doctor
```
- **What we are checking:** Confirms the static C collector (`toolkit-collect-static`), `cryptography` (Ed25519), collection profiles, and Sigma/YARA rules are installed cleanly.
- **Why it matters:** Ensures the analyst workstation is ready offline before touching an incident.

### Step 2 — Live End-to-End Acquisition, Rootkit Bypass & Triage (`toolkit demo --keep`)
```bash
toolkit demo --keep
```
- **What is happening & what we are checking:**
  1. **Kernel Sandbox & Write Refusal:** Verifies `PR_SET_NO_NEW_PRIVS`, `Landlock`, and `seccomp-bpf` read-only locks, and confirms `--output /var/tmp/...` is refused (`exit=3`) because its block device (`st_dev`) matches the host disk.
  2. **Zero-Write Syscall Audit:** Traces every syscall via `ptrace_write_audit` to prove `open_write_count=0`, `write_non_stdio_count=0`, and `fs_mutate_count=0`.
  3. **Live Deleted-Binary & `LD_PRELOAD` Attack Simulation:** Spawns a deleted `/tmp` executable with anonymous `RWX` memory and `HISTFILE=/dev/null`, plus a second process hidden from `libc` `ls /proc` by `LD_PRELOAD`.
  4. **Bypass, Recovery & Corroborated Triage:** `toolkit-collect-static` bypasses `LD_PRELOAD` via raw syscalls, recovers the deleted binary from `/proc/<pid>/exe`, verifies SHA-256 + Ed25519 + `custody.jsonl`, and surfaces `CHAIN-EVASION-IMPLANT` + `M3-SIGMA-ENV-STEALTH-001` + `M3-SIGMA-VOLATILE-001` in the Top-5 Risk Ranker.
- **Expected result:** All 5 steps print `[PASS]`, verdict shows `HIGH RISK`, and clickable `file:///tmp/toolkit-demo/report.html` + `file:///tmp/toolkit-demo/bsa_s63_certificate.html` links are generated.

### Step 3 — Inspect Integrity, Interactive TUI & Web Views
```bash
toolkit verify /tmp/toolkit-demo
toolkit triage /tmp/toolkit-demo
toolkit tui /tmp/toolkit-demo
```
- **Inside the TUI (`toolkit tui /tmp/toolkit-demo`):**
  - `1` **Triage:** Executive verdict, Risk Score (`0–100`), correlated attack chains, and Top 5 ranked threats with plain-English `Why:` and `Action:`.
  - `2` **Findings:** Full ranked list of Sigma, YARA, stealth, and chain hits.
  - `3` **Processes:** Flagged/deleted/evasive processes pinned at the top above the parent-child tree.
  - `4` **Proof & CrossView:** Manifest/Ed25519/custody checks, all 5 cross-view checks, and the Forensic Impact Ledger.
  - **`w` / `c` keys:** Directly generate and open the **Visual HTML Report** (`w`) or **Printable BSA Section 63 Certificate** (`c`) in your web browser (`file://`).

### Step 4 — Performance, Syscall Overhead & Blind Accuracy Benchmark (`toolkit benchmark`)
```bash
toolkit benchmark
```
- **What we are checking:** Measures `statx` vs `fstatat` speed, `seccomp-bpf` filter overhead, `Landlock` setup time, `O_NOATIME` `EPERM` fallback, `quick` vs `standard` runtime/size, `ptrace` zero-write count, and blind ground-truth scoring across clean + Tier L1–L3 cases.
- **Expected result:** `quick` finishes in ~200–250 ms, `ptrace` reports 0 write violations, and blind detection scores `Precision: 1.00 | Recall: 1.00` (`FP=0, FN=0`). *(Pass `--json` for raw machine output.)*

### Step 5 — Full Automated Test Suite (33 Tests)
```bash
python3 -m unittest \
  tests/test_member1_e2e.py \
  tests/units/test_evidence_integrity.py \
  tests/units/test_member3_validation.py \
  tests/units/test_risk_and_stealth.py \
  tests/adversarial/test_collector_adversarial.py \
  tests/fuzz/test_parser_fuzz.py \
  tests/vm_ci/test_cli_end_to_end.py -v
```
- **What we are checking:** Covers collector guardrails, hostile tar/JSONL fuzzing, custody tamper detection, stealth/DNS/webshell detectors, cross-domain chains, allowlist filtering, and the full CLI pipeline.

### Step 6 — Disposable VM Attack Testing (Optional, Isolated VM Only)
**Precautions:** **ONLY** run `setup_tier*.sh` inside an **isolated, disposable VM or container** (never on your workstation or a production server). Scripts refuse to execute without `--confirm-lab-vm` and support `--cleanup`.

```bash
# Inside a disposable Ubuntu LTS lab VM (as root):
sudo toolkit lab run-tier 1 --confirm-lab-vm   # Cron, systemd unit, SSH command=, deleted /tmp binary
sudo toolkit lab run-tier 2 --confirm-lab-vm   # Zero-byte auth.log + timestomped file
sudo toolkit lab run-tier 3 --confirm-lab-vm   # Userland LD_PRELOAD hiding test
sudo toolkit lab run-tier 4 --confirm-lab-vm   # Kernel taint / module / eBPF / AVML baseline check

# Revert planted artifacts when done:
sudo toolkit lab run-tier 1 --confirm-lab-vm --cleanup
```

---

## 7. Architecture Documentation & Team

- Deep-dive docs: [docs/architecture.md](docs/architecture.md) · [docs/threat-model.md](docs/threat-model.md) · [docs/evidence-format.md](docs/evidence-format.md) · [docs/kernel-compat-and-fallbacks.md](docs/kernel-compat-and-fallbacks.md) · [docs/limitations.md](docs/limitations.md)
- **Project:** Linux Host Forensics and Triage Toolkit for Compromised Servers (`toolkit`)
- **Team:** Akshar Maheshwari, Om Chandra, Tusar Jha · **Mentor:** Aabhaas Singhal
