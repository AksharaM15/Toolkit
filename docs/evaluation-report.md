# End-to-End Evaluation Baseline Report (`toolkit`)

Reproducible validation run covering all six evaluation tracks via [`lab/run_evaluation.py`](../lab/run_evaluation.py).

## Environment & Reproduction

- **Host kernel / OS:** `Linux omarchy 7.3.6-17-omarchy #1 SMP PREEMPT_DYNAMIC x86_64`
- **Python runtime:** `3.14.10` (`PyYAML 6.0.4`, `cryptography 50.0.2`, `sqlite3 3.54.1`; optional `jcs` not installed -> canonical stdlib JSON fallback active)
- **Tools:** `gcc` (`-static`), `docker` (`ubuntu:24.04` digest `sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09`), `journalctl` (`systemd 262`), `curl`
- **Evaluated commit / binary:** `git HEAD dc1147f`, `collector-c/bin/toolkit-collect-static` SHA-256 `0bcf32d4c998b5ad66b1be80b2dcbec38c695326791002e353ee51d1fec0f6f3`
- **Relevant commits in this evaluation cycle:**
  - `c1685ba` — `custody.sig` Ed25519 tail signature anchor & tamper tests
  - `2adf7d1` — MISP / `abuse.ch` IOC matcher, `ignored_ips` CIDR filtering, `auth_events` attack stages
  - `08d9a75` — YAML community Sigma engine, `RuleUnsupportedError` tracking, MITRE ATT&CK STIX loader
  - `4cff448` — SQLite longitudinal baseline store (`baseline record` / `baseline report`)
  - `0594025` — Raw `journalctl -o json` ingestion, explicit `timestamp_provenance`, gap analysis
  - `2873069` — HTML/Markdown timestamp provenance & gap tables
  - `dc1147f` — Sealed-case artifact normalization in `replay` & `_load_snapshot_dir`

To reproduce from repo root (downloads live feeds into `/tmp/toolkit-eval/_downloads` on first run; pass `--offline` afterward):

```bash
./install.sh
python3 lab/run_evaluation.py
# Or reuse cached feeds:
python3 lab/run_evaluation.py --offline
```

---

## 1. Attack Reconstruction (Isolated Ubuntu 24.04 Container)

A disposable `ubuntu:24.04` container (`--cap-add=SYS_PTRACE`) was compromised across four stages: SSH failures + accepted key in `/var/log/auth.log`, active `/tmp/.cache_upd` ELF holding a TCP loopback socket (`127.0.0.1:4444`) with `HISTFILE=/dev/null`, and persistence across `/etc/cron.d/sys-telemetry`, `/etc/systemd/system/telemetry-agent.service`, and forced-command `/root/.ssh/authorized_keys`. Collection ran inside the container via `toolkit-collect-static --profile standard --seccomp-only --stdout` (27 artifacts, `1,035,508` bytes).

- **Original Input & Bundle SHA-256:**
  - `auth.log`: `c586c4e3b2bb2fefa8cf04a49d28698629aa260f7fa90c3c99af6c7241e09bbe`
  - `/root/.ssh/authorized_keys`: `6a93a5656fcff8ce3e98dc4cdd06ede5f3cb802051fa71a1130c8b4f54238a99`
  - `/etc/cron.d/sys-telemetry`: `fb21142280cc608af4c594e2e33cd67d494d27eba7f3429c48de8c9643a001bf`
  - `/etc/systemd/system/telemetry-agent.service`: `589b9168f86806659dbd1bdb820840ee36a4b371dfbf358bcf9f39962fa38c92`
  - `bundle.tar`: `eecb9413a7ea1d1f894e3da2ddb24ad51b3a48dfa9b04f26e22f4073e3fc7ae7`
  - `manifest.json`: `c1ea8eb04f1997b240dacd2c42a2ac42eb215b9d5a38decb186b7e9bc0c36124`
- **Commands:**
  ```bash
  python3 cli.py reconstruct /tmp/toolkit-eval/area1_attack_vm/case --public-key /tmp/toolkit-eval/_keys/eval_ed25519.pub.pem --json
  python3 cli.py triage /tmp/toolkit-eval/area1_attack_vm/case --public-key /tmp/toolkit-eval/_keys/eval_ed25519.pub.pem
  python3 cli.py report /tmp/toolkit-eval/area1_attack_vm/case --public-key /tmp/toolkit-eval/_keys/eval_ed25519.pub.pem --format html --output /tmp/toolkit-eval/area1_attack_vm/attack_reconstruction_report.html
  ```
- **Observed Result:**
  - **Verdict:** `HIGH RISK (90/100)` across 4 reconstructed stages (`Initial Access` at `2026-12-21T16:51:02Z`, `Execution`, `Persistence`, `Defense Evasion`), 5 causal links (`pid=18 (/tmp/.cache_upd) -> recovered/pid_18_exe.bin`, all 3 persistence paths -> `.cache_upd`, `pid=18 -> HISTFILE=/dev/null`), and 12 ATT&CK techniques (`T1053.003`, `T1059.004`, `T1070.004`, `T1078`, `T1098.004`, `T1110.001`, `T1543.002`, `T1562.003`, `T1565.001`, `T1574.006`, `T1584.002`, `T1620`).
  - **Important Container / Sandbox Caveat Observed:** Without `--seccomp-only` (and `--cap-add=SYS_PTRACE` inside Docker), Landlock LSM + container ptrace restrictions blocked `readlink("/proc/18/exe")` (`exe_path: null`), suppressing `Execution` stage correlation until fallback `--seccomp-only` was passed. Root bare-metal acquisitions without Docker cap drops avoid this.

---

## 2. IOC Extraction, `abuse.ch` / MISP Matching & `ignored_ips`

- **Original Feed & Config SHA-256:**
  - Live `feodo_ipblocklist.csv`: `ed47be907faee9488c1045282a225b39c1d9ec815532e646610bc61c077c9ca1`
  - `misp_event.json`: `d3d40495c84d1657130bfe1c1803044867b39aad16448b857336672275ce1823`
  - `allowlist_ignored_ips.yaml`: `0fcbffedd946681419c5df85156e14c55441b7b9598bf5d42958a2862edd1f24`
- **Commands:**
  ```bash
  python3 cli.py ioc extract /tmp/toolkit-eval/area2_ioc/case_with_ioc
  python3 cli.py ioc match /tmp/toolkit-eval/area2_ioc/case_with_ioc --feed /tmp/toolkit-eval/_downloads/feodo_ipblocklist.csv
  python3 cli.py ioc match /tmp/toolkit-eval/area2_ioc/case_with_ioc --feed /tmp/toolkit-eval/area2_ioc/misp_event.json
  python3 cli.py ioc match /tmp/toolkit-eval/area2_ioc/case_with_ioc --feed /tmp/toolkit-eval/_downloads/feodo_ipblocklist.csv --allowlist /tmp/toolkit-eval/area2_ioc/allowlist_ignored_ips.yaml
  ```
- **Observed Result:**
  - Extracted `9` unique IPs, `34` domains, `53` URLs, and `1` ELF SHA-256 hash.
  - Both live `abuse.ch` Feodo CSV and MISP JSON flagged live indicator `162.243.103.246` (`Emotet`, `IOC-THREAT-INTEL-IP`, `HIGH`) across `host/var/log/auth.log` + `volatile/sockets.jsonl`.
  - With `allowlist_ignored_ips.yaml` (`ignored_ips: ["162.243.103.246", "198.51.100.0/24"]`), `matches` dropped from `1` to `0` and `162.243.103.246` moved to `muted_ips`.

---

## 3. Custody Tamper Verification Suite

- **Originals (3 records):**
  - `custody.jsonl`: `8bd13afc1d53bcc2a3109d9803c779e61d96bebcdbc2959c0073c06573cbad28`
  - `custody.sig`: `4cd6dc98b3107e51d10c1b0033a4b3f682011a6db81c069d679dd33980b6f541`
- **Command per clone:** `python3 cli.py verify <tamper_dir> --public-key <pub.pem> --json`

| Test Case | Mutated `custody.jsonl` SHA-256 | Exit | `custody_valid` | Error Reported |
| :--- | :--- | :--- | :--- | :--- |
| Clean baseline | `8bd13afc1d53bcc2...cbad28` | `0` | `true` | None (`VERIFIED`) |
| **Delete final record (signed `custody.sig`)** | `7b4b68f19b95d8b4...4f7654` | `1` | `false` | `Ed25519 custody.sig mismatch (tail truncation or tampering detected)` |
| **Delete final record (unanchored negative control — `custody.sig` removed)** | `7b4b68f19b95d8b4...4f7654` | `0` | `true` | **Missed** when `custody.sig` is absent (hash chain alone stays self-consistent on tail removal) |
| **Delete multiple records** | `440ab96321579cb6...139957` | `1` | `false` | `Ed25519 custody.sig mismatch (tail truncation or tampering detected)` |
| **Partial log truncation** | `114fa09d77bfd58d...c4c435` | `1` | `false` | `Line 3: invalid JSON (...)` + `custody.sig mismatch` |
| **Modify existing record** | `0254be5c6b7b8a63...a0fa0a` | `1` | `false` | `Line 1 (seq=1): event_hash mismatch` + `custody.sig mismatch` |

**Limitation documented:** Without an out-of-band `custody.sig` (or external RFC 3161 / syslog anchor), deleting trailing lines from a hash-chained JSONL alone cannot be detected because the remaining prefix is internally valid. Signing `custody.jsonl` -> `custody.sig` on workstation close closes that gap.

---

## 4. MITRE ATT&CK STIX Ingestion & 20 Unmodified Community Sigma Rules

- **Official STIX 2.1 bundle:** `enterprise-attack.json` SHA-256 `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5`
  - Command: `python3 cli.py attack load-stix /tmp/toolkit-eval/_downloads/enterprise-attack.json`
  - Result: `bundle--334dd54f-ac9f-4990-9d9e-e51ecfff5430`, `706` techniques loaded (`356` Linux-applicable across `15` tactics).
- **20 Unmodified SigmaHQ Linux Rules (`rules/linux/...`):**
  - Command:
    ```bash
    python3 cli.py sigma features
    python3 cli.py sigma run --rules /tmp/toolkit-eval/area4_attack_sigma/community_sigma_20 --events /tmp/toolkit-eval/area4_attack_sigma/eval_sigma_events.jsonl
    ```
  - **Result (`total_rules: 20`):**
    - `19` rules compiled and evaluated (`3` matches triggered across `New Cron File Created` [`file_event_lnx_susp_cron_file_created.yml`] and `Linux Reverse Shell Indicator` [`net_connection_lnx_back_connect_shell_dev.yml`]; remaining `17` evaluated with 0 matches against those 8 test events).
    - `1` rule cleanly flagged as **unsupported** (`unsupported_count: 1`): `net_connection_lnx_susp_malware_callback_port.yml` rejected with `RuleFormatError: modifier |cidr is unsupported`.
- **Supported vs. Unsupported Matrix (`toolkit sigma features`):**
  - **Supported:** YAML & JSON-form rules, selection dicts + list-of-dicts OR groups, `equals`, `contains`, `startswith`, `endswith`, `re`, `base64`, `base64offset`, multi-value `|all`, boolean `and`/`or`/`not`/parens, `1 of them` / `all of them` / `<prefix>*`, Linux field normalization (`Image`, `CommandLine`, `ParentImage`, `TargetFilename`, `User`).
  - **Unsupported:** Temporal aggregation / pipes (`timeframe`, `| count()`, `| min`, `| max`, `near`), `|cidr`, `|windash`, `|expand`, `%EnvVar%` placeholders, Windows-only event schemas, multi-doc correlation (`action: global|repeat`).

---

## 5. Longitudinal Host Baselining (`baseline record` / `baseline report`)

Executed 3 sequential `toolkit-collect-static --profile quick` collections on `omarchy` (`515` live host processes, `110` live sockets), introducing controlled cron persistence drift in Snapshot #2 (`snap-2`) and socket drift (`127.0.0.1:55555 -> 203.0.113.88:4444`) in Snapshot #3 (`snap-3`), plus a second DB (`baseline_dirty_initial.db`) where Run #1 already contained `/etc/cron.d/eval-drift`.

- **SQLite DB SHA-256 (`baseline_3runs.db`, 3 rows):** `c9a93e22463a582d4e8e343f4adbe679b65bd7c9266305da52db0bc06673e7e9`
- **Commands:**
  ```bash
  python3 cli.py baseline record /tmp/toolkit-eval/area5_baselining/host_snap_1 --db /tmp/toolkit-eval/area5_baselining/baseline_3runs.db --timestamp 2026-12-21T10:00:00Z
  python3 cli.py baseline record /tmp/toolkit-eval/area5_baselining/host_snap_2 --db /tmp/toolkit-eval/area5_baselining/baseline_3runs.db --timestamp 2026-12-21T11:00:00Z
  python3 cli.py baseline record /tmp/toolkit-eval/area5_baselining/host_snap_3 --db /tmp/toolkit-eval/area5_baselining/baseline_3runs.db --timestamp 2026-12-21T12:00:00Z
  python3 cli.py baseline report --db /tmp/toolkit-eval/area5_baselining/baseline_3runs.db --format markdown
  ```
- **Observed Results:**
  - `omarchy-snap-1` -> `CLEAN / LOW RISK (0/100)` (`persistence=0`, `findings=0`)
  - `omarchy-snap-2` -> `HIGH RISK (77/100)` (`+1` `PERSISTENCE_LEAD` on `/etc/cron.d/eval-drift`, `diff_summary.persistence_changes=1`, `process_changes=8`)
  - `omarchy-snap-3` -> `HIGH RISK (77/100)` (`diff_summary.socket_changes=1` catching `NEW_SOCKET 127.0.0.1:55555 -> 203.0.113.88:4444`)
  - **Dirty initial baseline (`baseline_dirty_initial.db`):** Flagged `pre_existing_compromise_in_baseline: true` listing `M3-SIGMA-PERSIST-001`, `PERSISTENCE_LEAD`, and `HOST-TEMP-EXEC` already present in Collection #1.

---

## 6. Forensic Timeline, `journald` Provenance & Gap Analysis

- **Artifacts & SHA-256:**
  - Raw host `journalctl -n 120 -o json` export (`120` records): `d605c8ba89a08b17d6348fa9f8c130d7473c44a3db63ef5d0bbed7d064db851f`
  - Tampered journald clone (4 middle `__SEQNUM` records dropped + `+2100s` shift): `703421be71378a3d65246167035996533e305372b3c53116ada53b740a85b337`
- **Commands:**
  ```bash
  journalctl -n 120 -o json > /tmp/toolkit-eval/area6_timeline/host_journal_raw.jsonl
  python3 cli.py timeline /tmp/toolkit-eval/area5_baselining/host_snap_1 --journal /tmp/toolkit-eval/area6_timeline/host_journal_raw.jsonl --gaps --json
  python3 cli.py timeline /tmp/toolkit-eval/area6_timeline/case_timeline --journal /tmp/toolkit-eval/area6_timeline/host_journal_with_gaps.jsonl --gaps --json
  ```
- **Observed Results:**
  - Clean run (`host_snap_1` + unedited `host_journal_raw.jsonl`): `0` gaps (`clean_run_gaps_count: 0`).
  - Gapped/tampered run recorded `timestamp_provenance` across 8 source classes (`kernel_statx_mtime: 519`, `journald_realtime_us: 36`, `collector_wallclock_utc: 16`, `syslog_wallclock_naive_utc: 7`, `custody_wallclock_utc: 3`, `kernel_proc_stat_btime: 1`, `kernel_statx_ctime: 1`, `proc_boot_plus_ticks: 1`) and detected:
    - `JOURNAL_SEQUENCE_GAP` (`HIGH`): `__SEQNUM` jumped `2499864 -> 2499869` (`4` missing records)
    - `QUIET_LOG_GAP` (`MEDIUM`): `2118s` and `7082s` quiet gaps across log sources
    - `TIMESTAMP_PROVENANCE_ANOMALY` (`HIGH`): `MTIME_OLDER_THAN_CTIME` on `/tmp/.cache_upd`
    - `FUTURE_EVENT_TIMESTAMP` (`HIGH`): shifted journal entries exceeding `collected_at_utc` (`2026-12-21T18:51:28Z`)

---

## Remaining Limitations & Next Iteration Opportunities

1. **`rpm` DB & `auditd` log coverage:** Package integrity currently covers `dpkg`; native `rpm` verification and dedicated `auditd` syscalls parser are not yet implemented.
2. **Unmodified Sigma correlation / `|cidr` rules:** Single-event YAML rules run natively, whereas stateful `timeframe`/`count()` and `|cidr` rules raise explicit `RuleUnsupportedError` until a stateful aggregator or `ipaddress` CIDR evaluator is added.
3. **Unanchored `custody.jsonl`:** Protecting against final-record deletion requires `custody.sig` (or an external syslog/RFC-3161 anchor).
