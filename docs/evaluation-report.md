# End-to-End Evaluation Baseline Report (`toolkit`)

> **Evidence class: SYNTHETIC FIXTURES.** `lab/run_evaluation.py` writes log lines, sockets, cron entries and
> journal timestamps itself. These results are regression tests only, not proof of detection on real activity.

Reproducible validation run covering all six evaluation tracks via [`lab/run_evaluation.py`](../lab/run_evaluation.py).

## Environment & Reproduction

- **Host / Kernel:** `Linux omarchy 7.3.10-5-omarchy #1 SMP PREEMPT_DYNAMIC Tue, 22 Dec 2026 09:33:48 +0000 x86_64 GNU/Linux`
- **Python runtime:** `3.14.10`
- **Git commit:** `a758840`
- **Static collector SHA-256:** `0acb643a68a8daeae30c17096d77237e1aec2432f747a98022bc875198b0a436`

```bash
./install.sh
python3 lab/run_evaluation.py
# Or reuse cached external feeds:
python3 lab/run_evaluation.py --offline
```

## 1. Attack Reconstruction (`ubuntu:24.04` Isolated Container)

- **Bundle SHA-256:** `bundle.tar` `4d779b9df2014a7c8aabb28bb23c61fd6c803bf7bead91b41abd67043e3889ec` | `manifest.json` `5c0e03391c52a4a99f06008f1c8546747500ae1873a496cd88df01283c09aec9`
- **Original VM File SHA-256:** `auth.log` `d27a754df0ca2b28ebd6744f97fbd4b574bdf5cb022738a2a6992a9d323a2780`, `authorized_keys` `6a93a5656fcff8ce3e98dc4cdd06ede5f3cb802051fa71a1130c8b4f54238a99`, `sys-telemetry` `fb21142280cc608af4c594e2e33cd67d494d27eba7f3429c48de8c9643a001bf`, `telemetry-agent.service` `589b9168f86806659dbd1bdb820840ee36a4b371dfbf358bcf9f39962fa38c92`
- **Verdict:** **HIGH RISK (90/100)** | Causal links: `6` | ATT&CK IDs: `12`
- **Stage 1 (Initial Access):** `2026-12-23T15:54:18Z` — Authentication Compromise / Service Entry / Forced SSH (1 auth alert(s), 2 login/session event(s), 0 auditd auth event(s), 0 webshell(s), 1 forced SSH key(s), 0 unexpected service spawn(s).)
- **Stage 2 (Execution):** `2026-12-23T15:54:22Z` — Untrusted / Fileless / Audited Execution (1 suspicious live process(es) and 1 suspicious auditd execution record(s).)
- **Stage 3 (Persistence):** `2026-12-23T15:54:23Z` — System Persistence / Binary Replacement (3 suspicious persistence entry/entries and 0 package binary hash mismatch(es).)
- **Stage 4 (Defense Evasion):** `2026-12-23T15:54:22Z` — Anti-Forensics, Preload Hiding & History/Log Suppression (0 cross-view tamper discrepancy, 1 evasive process env(s), 3 history/DNS override(s).)

## 2. IOC Extraction, `abuse.ch` / MISP Matching & `ignored_ips`

- **Feed SHA-256:** `feodo_ipblocklist.csv` `ed47be907faee9488c1045282a225b39c1d9ec815532e646610bc61c077c9ca1`, `misp_event.json` `d3d40495c84d1657130bfe1c1803044867b39aad16448b857336672275ce1823`
- **Extracted IOCs:** `{'domains': 34, 'hashes': 1, 'ips': 9, 'urls': 53}`
- **Unfiltered Feodo & MISP match (`162.243.103.246`):** Feodo matched `1`, MISP matched `1`
- **After `ignored_ips` allowlist:** matched `0`, muted `1`

## 3. Custody Tamper Verification Suite

- **Original `custody.jsonl` SHA-256:** `d8e1f2270ea29f08d869df327c41b298ddfdced2ab1f90cf77d6383775e4bc84` (`3` records) | `custody.sig`: `9ae63ca87c9275855407e03ac4202c66711d345b39c5db9c323c4fcb7cbc7882`

| Test Case | `custody.jsonl` SHA-256 | Exit | `custody_valid` | Details |
| :--- | :--- | :--- | :--- | :--- |
| `0_clean_signed_baseline` | `d8e1f2270ea29f08...` | `0` | `True` | None |
| `1_delete_final_record_signed` | `8f09e0e71afc3009...` | `1` | `False` | Ed25519 custody.sig mismatch (tail truncation or tampering detected) |
| `1b_delete_final_record_unanchored` | `8f09e0e71afc3009...` | `0` | `True` | None |
| `2_delete_multiple_records` | `3f340c86f1804bdb...` | `1` | `False` | Ed25519 custody.sig mismatch (tail truncation or tampering detected) |
| `3_partial_log_truncation` | `2a7a1f7a631c68b1...` | `1` | `False` | Line 3: invalid JSON (Unterminated string starting at: line 1 column 154 (char 153)); Ed25519 custody.sig mismatch (tail truncation or tampering detected) |
| `4_modify_existing_record` | `9f58d2d990697a78...` | `1` | `False` | Line 1 (seq=1): event_hash mismatch (expected 5d44fbf453ff6d296772e26991ac74a5a6079e32aea16f6f9b8a7d9ef6367ebe, got 'f9af23d08c09b9ad1ab01f7a5149ab095fe4970347717ff378555711202bdd2f'); Ed25519 custody.sig mismatch (tail truncation or tampering detected) |

## 4. MITRE ATT&CK STIX & 20 Unmodified Community Sigma Rules

- **Official `enterprise-attack.json` SHA-256:** `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5` -> `706` techniques loaded (`356` Linux, `15` tactics)
- **SigmaHQ 20-rule run (`events` SHA-256 `4e99bc702a1777a7a315b0b59db2aa48eed33d8d2c37f102c67752c1440cb9df`):** total=`20`, evaluated=`20`, matched_rules=`4` / `5` hits (Code Injection by ld.so Preload, Linux Reverse Shell Indicator, New Cron File Created, Potentially Suspicious Malware Callback Communication - Linux), unsupported=`0` (None)
- **SigmaHQ against collected Ubuntu case (`toolkit sigma run --case ...`):** matched_rules=`3` (Linux Reverse Shell Indicator, Network Or Data Transfer Tool Execution Via Auditd Watch, New Cron File Created)

## 5. Longitudinal Host Baselining (`baseline_3runs.db`)

- **SQLite DB SHA-256:** `2e7818cebc93b8a29f2c68e7f641abaf784cf9cdeb9296ffe009ed1291e9184d` (`3` rows)
- `omarchy-snap-1` (`2026-12-23T15:54:26Z`): **CLEAN / LOW RISK** (0/100) — procs=523, sockets=85, persistence=0, findings=0
- `omarchy-snap-2` (`2026-12-23T15:54:28Z`): **HIGH RISK** (90/100) — procs=491, sockets=84, persistence=1, findings=3
- `omarchy-snap-3` (`2026-12-23T15:54:29Z`): **HIGH RISK** (90/100) — procs=491, sockets=85, persistence=1, findings=3
- **Dirty initial baseline (`baseline_dirty_initial.db`):** `pre_existing_compromise_in_baseline = True` (`3` Run #1 alerts)

## 6. Forensic Timeline, `journald` Provenance & Gap Analysis

- **Raw `journalctl -n 120 -o json` SHA-256:** `14f1667f99f94808817e40d46351671e9fcb1e0d5da8b448405632e4e9c7363d` (`120` records)
- **Tampered journal clone SHA-256:** `762828cd7f7de8f8b104364317310fedad929f3441072e7d1e4c5034aad1e179`
- **Clean host baseline gaps:** `0`
- **Provenance breakdown (tampered run):** `auditd_msg_epoch`: 1, `collector_wallclock_utc`: 16, `custody_wallclock_utc`: 3, `journald_realtime_us`: 36, `kernel_proc_stat_btime`: 1, `kernel_statx_ctime`: 1, `kernel_statx_mtime`: 520, `proc_boot_plus_ticks`: 1, `syslog_wallclock_naive_utc`: 7
- **Detected gaps:** `FUTURE_EVENT_TIMESTAMP` (21), `JOURNAL_SEQUENCE_GAP` (1), `QUIET_LOG_GAP` (1), `TIMESTAMP_PROVENANCE_ANOMALY` (2)
