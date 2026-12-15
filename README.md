# Linux Host Forensics & Triage Toolkit (`toolkit`)

A read-only, kernel-sandboxed Linux incident response acquisition binary (`toolkit-collect`) paired with a deterministic, offline investigation CLI & terminal UI (`toolkit`).

Built for first responders who need volatile memory state, network sockets, persistence mechanisms, package integrity verification, and authentication logs from a suspected compromised Linux server—**without mutating target storage or trusting userland tools that an attacker may have hooked**.

> **Project Status:** **Member 1 Static Collector & Cross-View Guardrails Complete (Days 1–5) + Member 2 Packaging/SSH Transport (`evidence/`, `transport/`) Ready** — `toolkit-collect-static` (kernel sandbox, `st_dev` guard, Impact Ledger, deleted/memfd exe recovery, all 5 cross-view checks, deterministic `ustar` `.tar` streaming) and `ptrace` / `LD_PRELOAD` / `signing.py` E2E tests are built and verified. Member 2 persistence/log/package collectors & timeline and Member 3 detection/TUI/blind VM lab are next.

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

### Available Now (Static C Collector, Benchmarks & Validation Suite)

Build and run the static C collector (`toolkit-collect-static`), run the Day 1 syscall benchmarks, and execute the Member 1 + `evidence/signing.py` validation suite:

```bash
# Build static collector + syscall benchmark + ptrace/LD_PRELOAD test helpers
cd collector-c
make all static bench-static test-helpers

# Dry-run kernel capability & sandbox check
./bin/toolkit-collect-static --dry-run

# Stream deterministic .tar to stdout + write manifest.json sidecar (use sudo on target for full /proc/<pid>/exe access)
./bin/toolkit-collect-static --profile standard --stdout --manifest-out /tmp/manifest.json > /tmp/case.tar

# Run Day 1 syscall benchmark probe
./bench/bench_syscalls_static --json

# Run ptrace zero-write audit + deleted-exe/Ed25519/LD_PRELOAD/churn test suite
cd ..
python3 -m unittest tests/test_member1_e2e.py -v
```

See [docs/kernel-compat-and-fallbacks.md](docs/kernel-compat-and-fallbacks.md) for measured baseline numbers and fallback rules.

### Target Workflow (Planned Across Days 2–5)

```bash
# 1. Dry-run capability & sandbox check on target (USB mode)
sudo /mnt/usb/toolkit-collect --dry-run

# 2. Collect over hardened SSH into RAM (from analyst workstation)
toolkit remote collect analyst@192.168.1.50 --profile quick --output ./cases/case-001 \
    --examiner "Examiner Name" --authority "IR-2026-042" --tlp AMBER

# 3. Or collect locally onto external USB media
sudo /mnt/usb/toolkit-collect --profile standard --output /mnt/usb/cases/case-001 \
    --examiner "Examiner Name" --authority "IR-2026-042" --tlp AMBER

# 4. Offline verification, 60-second triage & interactive TUI (workstation only)
toolkit evidence verify ./cases/case-001
toolkit triage ./cases/case-001
toolkit tui ./cases/case-001
toolkit timeline ./cases/case-001
toolkit diff ./cases/baseline ./cases/case-001
toolkit replay ./cases/case-001 --rules ./analyzer/rules/sigma/

# 5. Redacted reports & standards exports
toolkit report ./cases/case-001 --format markdown --redact-secrets
toolkit export ./cases/case-001 --format stix|navigator|plaso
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
Toolkit/
├── manifest.json                         # Frozen canonical bundle manifest contract (v1.0.0)
├── custody.jsonl                         # Hash-linked chain-of-custody log format
├── evidence/                             # Member 2: manifest builder, deterministic tar, Ed25519 sign/verify
├── transport/                            # Member 2: hardened SSH stdout streaming
├── schemas/                              # Locked JSON Schemas (Draft 2020-12)
│   ├── host_info.schema.json
│   ├── impact_ledger.schema.json
│   ├── volatile_process.schema.json
│   ├── volatile_socket.schema.json
│   └── crossview_check.schema.json
├── collector-c/                          # Member 1: Static C target collector, benchmarks & ptrace/preload probes
│   ├── Makefile
│   ├── include/toolkit.h
│   ├── src/{main,sha256,safe_io,sandbox,impact_ledger,collect_volatile,crossview,tar_stream}.c
│   ├── bench/bench_syscalls.c
│   └── tests/{ptrace_write_audit,fake_l3_preload,deleted_probe}.c
├── tests/
│   └── test_member1_e2e.py               # Member 1 + signing.py E2E & adversarial test suite
├── docs/
│   ├── evidence-format.md                # Locked archive layout & shared enums
│   ├── kernel-compat-and-fallbacks.md    # Ubuntu LTS / kernel matrix & fallback rules
│   └── benchmarks/day1-syscall-bench.json
└── README.md
```

*(Upcoming directories: `analyzer/`, `lab/`, `install.sh`, plus Member 2 persistence/log/package collectors.)*

---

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
