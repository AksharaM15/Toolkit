# Linux Host Forensics & Triage Toolkit (`toolkit`)

A read-only, kernel-sandboxed Linux incident response acquisition binary (`toolkit-collect`) paired with a deterministic, offline investigation CLI & terminal UI (`toolkit`).

Built for first responders who need volatile memory state, network sockets, persistence mechanisms, package integrity verification, and authentication logs from a suspected compromised Linux server—**without mutating target storage or trusting userland tools that an attacker may have hooked**.

> **Project Status:** **Complete Prototype Ready Across All 3 Tracks** — Static C collector (`collector-c/bin/toolkit-collect-static`), Ed25519 + RFC 8785 + SHA-256 chain of custody (`evidence/`, `transport/`, `collectors/`, `store/`), Sigma/YARA offline replay + interactive TUI + STIX/ATT&CK/Plaso/BSA-s.63 exports (`detection/`, `tui/`, `exports/`, `reporting/`), unified `cli.py` (`install.sh` / `pyproject.toml`), and disposable lab + safe local live demo (`lab/`) are integrated and passing (`31/31` tests).

---

## 1. Why We Need This

When a Linux server is suspected of compromise, traditional live-response workflows break down in four common ways:

1. **Calling compromised host binaries:** Tools like `ps`, `ss`, `netstat`, `ls`, or `find` depend on the target's `libc` and dynamically linked userland. An `LD_PRELOAD` rootkit can hide processes, network ports, or implant files from every shell script that invokes them.
2. **Altering target evidence during collection:** Writing output `.tar` files to `/tmp` or `/var`, updating `atime` timestamps on untouched files, or leaving Python packages behind on the host can overwrite deleted malware artifacts and contaminate the timeline.
3. **Single-view blind spots:** Checking only `/proc` or only `/proc/net/tcp` misses rootkits that filter one kernel text interface while leaving low-level kernel views (`statx`, `AF_NETLINK` `SOCK_DIAG`, `/sys/module`, `bpf()`) exposed.
4. **Unverified & non-reproducible bundles:** Ad-hoc tarballs lack cryptographic non-repudiation, canonical manifests, or self-noise separation (making the responder's own SSH session look like an intruder).

### How `toolkit` Compares to Existing Tools

| Capability | `toolkit` | UAC | Velociraptor | CatScale | `rkhunter` / `chkrootkit` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Target Footprint** | Static C binary (`memfd` / USB), streaming `.tar`, refuses same-device disk writes | Shell scripts + host tools, writes tar locally | Heavy Go agent, higher RAM footprint | Shell script calling host tools | Local scripts using host binaries |
| **Kernel-Enforced Read-Only** | **Yes** (`no_new_privs` + `Landlock` + `seccomp-bpf`, verifiable via `strace`) | No | No (read/write VQL) | No | No |
| **Userland `LD_PRELOAD` Resilience** | **Yes** (direct raw syscalls in static C) | Partial | Mostly (no cross-view checks) | No | No |
| **Cross-View Tamper Detection** | **Yes** (PIDs, `netlink`, modules, `getdents` vs `statx`, `bpf()`) | No | Partial via custom VQL | No | Basic heuristics only |
| **Offline Deterministic Replay & Signing** | **Yes** (RFC 8785 JCS + Ed25519 + hash-linked custody + Sigma/YARA replay) | SHA-256 list only | Server-side artifact storage | Basic hashes | None |

---

## 2. Architecture (Two-Part Decoupled Design)

`toolkit` separates **host acquisition** from **forensic analysis** across a single verified `.tar` evidence boundary:

```text
┌─────────────────────────────────────────────┐       ┌──────────────────────────────────────────────────┐
│ Suspect Linux Host (NEVER install Python)   │       │ Clean Analyst Workstation (Offline Analysis)     │
│                                             │       │                                                  │
│  toolkit-collect (Static C Binary)          │  .tar │  toolkit (Python CLI + Interactive TUI)          │
│  ├─ PR_SET_NO_NEW_PRIVS + Landlock + seccomp├──────▶│  ├─ Ed25519 + RFC 8785 + SHA-256 verification    │
│  ├─ st_dev same-device write refusal        │stream │  ├─ SQLite normalized store & UTC timeline       │
│  ├─ O_NOATIME + O_NOFOLLOW + statx          │  or   │  ├─ Sigma & YARA rules + cross-event correlation │
│  ├─ Cross-view checks + (deleted)/memfd exe │  USB  │  ├─ Deterministic offline `replay` & `diff`      │
│  └─ Forensic Impact Ledger + self-noise tag │       │  └─ 60-sec `triage`, `tui`, STIX/ATT&CK/Plaso    │
└─────────────────────────────────────────────┘       └──────────────────────────────────────────────────┘
```

- **Target Collector (`toolkit-collect`):** Self-contained static C binary (`-static` / `musl`). Speaks directly to the kernel via raw syscalls, locks itself read-only in kernel space immediately after opening its output descriptor, and streams deterministic `.tar` entries with on-the-fly `SHA-256` (and optional `SHA-512`).
- **Offline Workstation Suite (`toolkit`):** Runs **only** on the analyst's clean machine. Verifies Ed25519 signatures and hash-linked `custody.jsonl`, loads observations into SQLite, correlates Sigma/YARA findings, and renders both scriptable CLI output and `toolkit tui`.

---

## 3. Where to Use It (Field Operating Modes)

### Mode A: Remote Agentless Collection over SSH
Use when SSH is reachable from the analyst workstation:
- Connects via hardened SSH (`ssh -a -T -- <host>` — agent forwarding disabled, no PTY allocation, strict host-key checks).
- Stages `toolkit-collect` in target RAM (`memfd_create` or `/dev/shm`), never touching target SSD/HDD.
- Streams `.tar` evidence directly over `stdout` back to the workstation with strict size caps.
- Logs the collector's own SSH PID, TTY, and source IP as `COLLECTOR_ACTIVITY` in `ledger/impact_ledger.jsonl` so triage never flags the responder's session as lateral movement.

### Mode B: Local / USB Pendrive Collection (Air-Gapped or SSH-Blocked)
Use when SSH is down, firewalled, or responding via physical/KVM/hypervisor console:
- Run the pre-compiled static `toolkit-collect` directly from a mounted clean USB drive (`sudo /mnt/usb/toolkit-collect --output /mnt/usb/cases/case-001`).
- Enforces **same-device (`st_dev`) write refusal**: if `--output` resolves to the same block device as `/` or `/var`, the collector refuses to run.
- Unmount the USB drive and run `toolkit evidence verify`, `toolkit triage`, and `toolkit tui` completely offline on the analyst workstation.

### Where **Not** to Use It as a Sole Tool
- **Confirmed L4 Kernel / eBPF Rootkits:** If an attacker controls kernel space and hooks all syscall paths (`getdents64`, `statx`, `bpf`, `netlink`) simultaneously, no live user-space collector on that OS can bypass a compromised kernel. Use external memory acquisition (e.g., **AVML** / **LiME**) or offline disk imaging when kernel implants are suspected.

---

## 4. How to Use It

### Quick Start (Workstation Setup & Safe Live Demo)

```bash
# 1. Build static C collector & verify workstation dependencies (run ONLY on analyst workstation)
./install.sh

# 2. Run the safe zero-host-mutation end-to-end live demo (pass --keep to open in TUI afterwards)
./lab/run_safe_local_demo.sh

# 3. Run all unit, E2E, adversarial, and fuzz test suites (31 tests)
python3 -m unittest \
  tests/test_member1_e2e.py \
  tests/units/test_evidence_integrity.py \
  tests/units/test_member3_validation.py \
  tests/adversarial/test_collector_adversarial.py \
  tests/fuzz/test_parser_fuzz.py \
  tests/vm_ci/test_cli_end_to_end.py -v

# 4. Run collector performance + ptrace + blind ground-truth benchmark
./lab/benchmark.sh
```

> **Disposable VM Lab Scripts:** `lab/setup_tier1_ctf.sh`, `lab/setup_tier2_evasion.sh`, `lab/setup_tier3_preload.sh`, and `lab/setup_tier4_kernel.sh` require `--confirm-lab-vm` (and support `--cleanup`) so they never run accidentally on an analyst workstation. See [docs/architecture.md](docs/architecture.md), [docs/threat-model.md](docs/threat-model.md), [docs/limitations.md](docs/limitations.md), and [docs/kernel-compat-and-fallbacks.md](docs/kernel-compat-and-fallbacks.md).

### Unified CLI & Field Workflow

```bash
# Health check & available collection profiles
python3 cli.py doctor
python3 cli.py profiles list

# Local collection (add --seccomp-only if running unprivileged without sudo; use sudo on suspect hosts)
python3 cli.py local collect --profile standard --output ./cases/case-001 \
    --examiner "Examiner Name" --authority "IR-2026-042" --tlp AMBER

# Or remote SSH RAM-streaming from analyst workstation
python3 cli.py remote collect analyst@192.168.1.50 --profile quick --output ./cases/case-001 \
    --examiner "Examiner Name" --authority "IR-2026-042" --tlp AMBER

# Or standalone static USB collector directly on suspect host
sudo /mnt/usb/toolkit-collect-static --dry-run
sudo /mnt/usb/toolkit-collect-static --profile standard --output /mnt/usb/cases/case-001.tar \
    --manifest-out /mnt/usb/cases/manifest.json --examiner "Examiner Name" --authority "IR-2026-042" --tlp AMBER

# Offline verification, 60-second triage & interactive TUI (workstation only)
python3 cli.py evidence verify ./cases/case-001
python3 cli.py triage ./cases/case-001
python3 cli.py tui ./cases/case-001
python3 cli.py timeline ./cases/case-001
python3 cli.py diff ./cases/baseline ./cases/case-001
python3 cli.py replay ./cases/case-001 --sigma-rules ./rules/sigma/

# Redacted reports, standards exports & BSA Section 63 draft certificate
python3 cli.py report ./cases/case-001 --format html --redact-secrets --output ./case-001.html
python3 cli.py export ./cases/case-001 --format stix|navigator|plaso
python3 cli.py certificate ./cases/case-001 --template bsa-s63
```

---

## 5. What to Avoid (Critical Operational Rules)

- **DO NOT run `install.sh`, `pip`, `git clone`, or the Python `toolkit` analyzer on a compromised server.** Only the static C binary (`toolkit-collect`) ever touches the suspect machine.
- **DO NOT write collection output onto the suspect host's internal disk** (`/`, `/tmp`, `/var`). Always stream over `stdout`/SSH or write to external media on a distinct `st_dev`.
- **DO NOT run collection unprivileged without checking `impact_ledger.jsonl`:** When `/proc` is mounted with `hidepid=1` or `hidepid=2` or `O_NOATIME` fails (`EPERM`), non-root runs produce `PARTIAL` visibility and `DOCUMENTED_IMPACT` fallbacks. Always run with `sudo`/root for full forensic visibility.
- **DO NOT treat PID alone as process identity:** Live hosts reuse PIDs. Always correlate by `(pid, start_time_ticks, mnt_ns, pid_ns, net_ns)` and check `consistency` (`CONSISTENT`, `PARTIAL`, `RACED`, `UNVERIFIED`).
- **DO NOT ignore `OBSERVATION_TAMPERED` or `DOCUMENTED_IMPACT` flags:** The collector never hides failed guardrails (e.g., Landlock unavailable on RHEL 9 `5.14` / Ubuntu 20.04 `5.4`). Inspect `collector.sandbox` in `manifest.json` before drawing conclusions.
- **DO NOT extract `.tar` evidence bundles with naive tools on the analyst box:** Always use `toolkit evidence verify`, which rejects `..` path traversal, symlinks, and decompression bombs, and sanitizes ANSI escapes before rendering terminal/HTML output.
- **DO NOT rely on user-space collection when kernel-mode (L4 LKM/eBPF) rootkits are suspected:** Pair with external RAM capture (`AVML`/`LiME`) or dead-box disk forensics.

---

## 6. Frozen Evidence Contract & Repository Layout

Every bundle follows the canonical layout locked in [docs/evidence-format.md](docs/evidence-format.md), anchored by root [manifest.json](manifest.json) (`schema_version: "1.0.0"`) and [custody.jsonl](custody.jsonl):

```text
toolkit/
├── .gitignore                          # Git ignore rules for build artifacts, keys, local DBs, and test outputs
├── README.md                           # Project overview, setup instructions, and architecture summary
├── install.sh                          # Environment and dependency setup script
├── pyproject.toml                      # Python packaging, dependencies, and tool configuration
├── cli.py                              # Main CLI entry point for collection, verification, and analysis
├── manifest.json                       # Evidence bundle manifest listing artifact hashes, sizes, and states
├── custody.jsonl                       # Append-only, hash-chained chain-of-custody event log
│
├── collector-c/                        # Low-level Linux target collector written in C
│   ├── Makefile                        # Build rules for the C collector and syscall benchmarks
│   ├── bench/
│   │   └── bench_syscalls.c            # Syscall performance and overhead benchmark utility
│   ├── include/
│   │   ├── sandbox.h                   # Sandboxing definitions and restrictions
│   │   ├── crossview.h                 # Cross-view consistency check structures and declarations
│   │   └── collector.h                 # Core collector types, flags, and shared definitions
│   └── src/
│       ├── main.c                      # C collector entry point and execution flow
│       ├── sandbox.c                   # Read-only / restricted execution sandbox implementation
│       ├── crossview.c                 # Multi-view checks to spot hidden/tampered system state
│       ├── volatile.c                  # Volatile process and socket artifact collection
│       ├── impact_ledger.c             # Acquisition impact and self-activity ledger logging
│       └── tar_stream.c                # Streaming `.tar` archive output over stdout or file
│
├── evidence/                           # Evidence packaging, canonical manifests, signing, and custody
│   ├── __init__.py                     # Package exports for evidence utilities
│   ├── tar_builder.py                  # Deterministic `.tar` archive builder
│   ├── manifest.py                     # Canonical manifest generation and artifact hashing
│   ├── signing.py                      # Cryptographic signing and signature verification
│   └── custody.py                      # Hash-chained `custody.jsonl` append and verification helpers
│
├── transport/                          # Safe evidence transfer from target hosts to workstation
│   ├── __init__.py                     # Package exports for transport modules
│   └── ssh_stream.py                   # Hardened SSH streaming client keeping `stdout` clean for data
│
├── collectors/                         # Host-level artifact collectors (persistence, logs/files, packages)
│   ├── __init__.py                     # Package exports for collector modules
│   ├── persistence.py                  # Cron/at jobs, systemd units, and SSH persistence artifacts
│   ├── logs_and_files.py               # Auth/session logs, journald paths, and file/timestamp checks
│   └── packages.py                     # Installed package inventory and integrity checks (`dpkg` / `rpm`)
│
├── store/                              # Local workstation storage for normalized evidence and findings
│   ├── __init__.py                     # Package exports for storage layer
│   └── sqlite_store.py                 # SQLite database schema and ingestion/query helpers
│
├── analysis/                           # Offline forensic analysis over collected data and custody logs
│   ├── __init__.py                     # Package exports for analysis modules
│   ├── timeline.py                     # Chronological UTC timeline builder across artifacts and custody
│   ├── diff.py                         # Comparison between baseline and current snapshots
│   └── correlate.py                    # Cross-artifact correlation for investigative leads
│
├── detection/                          # Rule-based scanning and event/log replay
│   ├── __init__.py                     # Package exports for detection modules
│   ├── sigma_engine.py                 # Sigma rule evaluation engine
│   ├── yara_scanner.py                 # YARA rule scanning over collected files/artifacts
│   └── replay.py                       # Replay of collected events/artifacts against detection logic
│
├── tui/                                # Interactive terminal user interface for triage and inspection
│   ├── __init__.py                     # Package exports for TUI application
│   ├── app.py                          # Main TUI application controller
│   └── views/
│       ├── triage.py                   # High-level case triage view
│       ├── findings.py                 # Findings and detection hits view
│       ├── process_tree.py             # Process hierarchy/tree inspection view
│       └── proof.py                    # Evidence hash, consistency, and custody proof view
│
├── exports/                            # Interoperability exporters for external formats and tools
│   ├── __init__.py                     # Package exports for exporters
│   ├── stix_export.py                  # STIX format exporter
│   ├── navigator_export.py             # ATT&CK Navigator layer exporter
│   ├── plaso_export.py                 # Plaso / super-timeline format exporter
│   └── bsa_s63.py                      # BSA s63 / structured evidence export helper
│
├── reporting/                          # Human-readable investigation reporting
│   ├── __init__.py                     # Package exports for reporting
│   └── report.py                       # Case report generator
│
├── rules/                              # Detection rule sets
│   ├── sigma/                          # Sigma detection rules directory
│   └── yara/                           # YARA detection rules directory
│
├── profiles/                           # Collection profiles controlling scope and depth
│   ├── quick.yaml                      # Fast triage collection profile
│   ├── standard.yaml                   # Default balanced collection profile
│   ├── full.yaml                       # Comprehensive collection profile
│   └── targeted.yaml                   # Focused collection profile for specific artifacts/indicators
│
├── schemas/                            # JSON Schemas validating collector outputs
│   ├── crossview_check.schema.json     # Schema for cross-view consistency check records
│   ├── host_info.schema.json           # Schema for target host metadata
│   ├── impact_ledger.schema.json       # Schema for acquisition impact ledger entries
│   ├── volatile_process.schema.json    # Schema for volatile process records
│   └── volatile_socket.schema.json     # Schema for volatile network socket records
│
├── lab/                                # Test lab setups, ground truth, and benchmarks
│   ├── ground_truth.yaml               # Expected artifacts/anomalies for test scenarios
│   ├── setup_tier1_ctf.sh              # Tier 1 lab setup script
│   ├── setup_tier2_evasion.sh          # Tier 2 evasion scenario setup script
│   ├── setup_tier3_preload.sh          # Tier 3 preload scenario setup script
│   ├── setup_tier4_kernel.sh           # Tier 4 kernel scenario setup script
│   └── benchmark.sh                    # Lab benchmark runner script
│
├── tests/                              # Automated test suites
│   ├── unit/
│   │   └── test_evidence_integrity.py  # Unit tests for custody chains, transport validation, and collectors
│   ├── fuzz/                           # Fuzz tests for parsers, archives, and custody verification
│   ├── adversarial/                    # Adversarial edge-case and security tests
│   └── vm_ci/                          # VM / container integration tests
│
└── docs/                               # Project documentation and benchmark results
    ├── evidence-format.md              # Evidence bundle layout, schemas, and integrity rules
    ├── kernel-compat-and-fallbacks.md  # Kernel compatibility notes and fallback behavior
    ├── architecture.md                 # System architecture overview
    ├── threat-model.md                 # Threat model and trust boundaries
    ├── limitations.md                  # Known operational and forensic limitations
    └── benchmarks/
        └── day1-syscall-bench.json     # Day 1 syscall benchmark results
```

## 7. 5-Day Execution Plan & Team Split

| Day | Milestone | Member 1 (C Collector & Guardrails) | Member 2 (Persistence, Transport & Integrity) | Member 3 (Detection, Replay, TUI & Lab) |
| :--- | :--- | :--- | :--- | :--- |
| **Day 1** | **Research & Schema Freeze** | Benchmark `statx`, `seccomp-bpf`, `Landlock`; lock fallback rules (`hidepid=2`, `O_NOATIME`, no-Landlock) & collector schemas | Map Linux persistence/log/package paths; freeze `manifest.json` + `custody.jsonl` | Define `ground_truth.yaml` for CTF compromises & align Sigma/YARA schemas |
| **Day 2** | **End-to-End Read-Only Pipe** | Static `toolkit-collect` core (`no_new_privs`, `seccomp`+`Landlock`, `st_dev` guard, Impact Ledger, volatile JSON) | Hardened SSH RAM-streaming, deterministic `.tar`, SHA-256, Ed25519 signing/verify | Clean baseline Linux VM & minimal Python CLI verifier/reporter |
| **Day 3** | **Persistence, Logs & Packages** | `(deleted)` `/proc/<pid>/exe` recovery, `/tmp`/`/dev/shm` flags, `PID+start_time+ns`, `ioprio`/`fadvise` | Cron, systemd, SSH `authorized_keys`, `auth.log`/journald/`wtmp`, `statx` recents, `dpkg`/`rpm` checks | Tier L1 CTF scenarios on lab VM registered in `ground_truth.yaml` |
| **Day 4** | **Cross-View, Timeline & TUI** | Cross-view checks (`/proc` vs `statx`, `/proc/net` vs `SOCK_DIAG`, modules, `bpf()`) | SQLite store, unified UTC timeline, timestomp/log-gap detectors, baseline `diff` | Sigma/YARA IOC flagging, deterministic `replay`, interactive `toolkit tui` |
| **Day 5** | **Lab Validation & Benchmarks** | `strace` zero-write verification & Tier L3 (`LD_PRELOAD`) / high-load stress tests | Tamper tests on altered `.tar`/sigs, `COLLECTOR_ACTIVITY` tagging, Tier L2 detection | Blind clean + L1–L3 runs scored vs `ground_truth.yaml` (TP/FP/FN) & rule tuning |

---

## Team & Attribution

- **Project:** Linux Host Forensics and Triage Toolkit for Compromised Servers (NCIIPC BCyber Internship — IIT Madras)
- **Team:** Akshar Maheshwari, Om Chandra, Tusar Jha
- **Mentor:** Aabhaas Singhal
