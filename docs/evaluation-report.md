# End-to-End Evaluation Baseline Report (`toolkit`)

Reproducible validation run covering all six evaluation tracks via [`lab/run_evaluation.py`](../lab/run_evaluation.py).

## Environment & Reproduction

- **Host / Kernel:** `Linux omarchy 7.3.10-5-omarchy #1 SMP PREEMPT_DYNAMIC Tue, 22 Dec 2026 09:33:48 +0000 x86_64 GNU/Linux`
- **Python runtime:** `3.14.10`
- **Git commit:** `c8a9528`
- **Static collector SHA-256:** `0acb643a68a8daeae30c17096d77237e1aec2432f747a98022bc875198b0a436`

```bash
./install.sh
python3 lab/run_evaluation.py
# Or reuse cached external feeds:
python3 lab/run_evaluation.py --offline
```

## 1. Attack Reconstruction (`ubuntu:24.04` Isolated Container)

- **Bundle SHA-256:** `bundle.tar` `534c9d40af20d1ccaa8cfbfc3c02612877e8686ec3c4d71b42a62b61a0a28cf2` | `manifest.json` `9be545babbf75aaf8ad83b7e48c148f627a3bbe16548687a738eebec718fa25f`
- **Original VM File SHA-256:** `auth.log` `c586c4e3b2bb2fefa8cf04a49d28698629aa260f7fa90c3c99af6c7241e09bbe`, `authorized_keys` `6a93a5656fcff8ce3e98dc4cdd06ede5f3cb802051fa71a1130c8b4f54238a99`, `sys-telemetry` `fb21142280cc608af4c594e2e33cd67d494d27eba7f3429c48de8c9643a001bf`, `telemetry-agent.service` `589b9168f86806659dbd1bdb820840ee36a4b371dfbf358bcf9f39962fa38c92`
- **Verdict:** **HIGH RISK (90/100)** | Causal links: `5` | ATT&CK IDs: `12`
- **Stage 1 (Initial Access):** `2026-12-21T16:51:02Z` — Authentication Compromise / Service Entry / Forced SSH (1 auth alert(s), 1 login event(s), 0 webshell(s), 1 forced SSH key(s), 0 unexpected service spawn(s).)
- **Stage 2 (Execution):** `2026-12-23T08:38:11Z` — Untrusted / Fileless / Deleted Binary Execution (1 active process(es) executing from deleted binary, memfd, RWX anonymous mappings, or /tmp|/dev/shm.)
- **Stage 3 (Persistence):** `2026-12-23T08:38:12Z` — System Persistence / Binary Replacement (3 suspicious persistence entry/entries and 0 package binary hash mismatch(es).)
- **Stage 4 (Defense Evasion):** `2026-12-23T08:38:11Z` — Anti-Forensics, Preload Hiding & History/Log Suppression (0 cross-view tamper discrepancy, 1 evasive process env(s), 3 history/DNS override(s).)

## 2. IOC Extraction, `abuse.ch` / MISP Matching & `ignored_ips`

- **Feed SHA-256:** `feodo_ipblocklist.csv` `ed47be907faee9488c1045282a225b39c1d9ec815532e646610bc61c077c9ca1`, `misp_event.json` `d3d40495c84d1657130bfe1c1803044867b39aad16448b857336672275ce1823`
- **Extracted IOCs:** `{'domains': 34, 'hashes': 1, 'ips': 9, 'urls': 53}`
- **Unfiltered Feodo & MISP match (`162.243.103.246`):** Feodo matched `1`, MISP matched `1`
- **After `ignored_ips` allowlist:** matched `0`, muted `1`

## 3. Custody Tamper Verification Suite

- **Original `custody.jsonl` SHA-256:** `35dcb09a6b2e19447a0573c8afd2b96f9e16310fab8a3e53ee590dc0e563ca77` (`3` records) | `custody.sig`: `d0adb1ff72ac984af6edf73d0b5cc12592f2433251ffc9fc04ea34ff3d46a527`

| Test Case | `custody.jsonl` SHA-256 | Exit | `custody_valid` | Details |
| :--- | :--- | :--- | :--- | :--- |
| `0_clean_signed_baseline` | `35dcb09a6b2e1944...` | `0` | `True` | None |
| `1_delete_final_record_signed` | `47891a86a1b1304c...` | `1` | `False` | Ed25519 custody.sig mismatch (tail truncation or tampering detected) |
| `1b_delete_final_record_unanchored` | `47891a86a1b1304c...` | `0` | `True` | None |
| `2_delete_multiple_records` | `007f1a0e1e2b3204...` | `1` | `False` | Ed25519 custody.sig mismatch (tail truncation or tampering detected) |
| `3_partial_log_truncation` | `2ccd9f7791abed39...` | `1` | `False` | Line 3: invalid JSON (Unterminated string starting at: line 1 column 154 (char 153)); Ed25519 custody.sig mismatch (tail truncation or tampering detected) |
| `4_modify_existing_record` | `15a4286d60b3574e...` | `1` | `False` | Line 1 (seq=1): event_hash mismatch (expected b3cb5fa8d6808a846035976cc432ef2745acf8f81db6d08967aa00061072bccb, got '82fbb51167fa9b70ffd6210e40587e78cba92ddbda5b8a15c59d09ca404ea23e'); Ed25519 custody.sig mismatch (tail truncation or tampering detected) |

## 4. MITRE ATT&CK STIX & 20 Unmodified Community Sigma Rules

- **Official `enterprise-attack.json` SHA-256:** `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5` -> `706` techniques loaded (`356` Linux, `15` tactics)
- **SigmaHQ 20-rule run (`events` SHA-256 `3889922ca559a1a3cf9347bd4668ec73473389dbd2a5d7be4d98707ed23e24ac`):** total=`20`, evaluated=`20`, detections=`3` (Linux Reverse Shell Indicator, New Cron File Created), unsupported=`0` (None)

## 5. Longitudinal Host Baselining (`baseline_3runs.db`)

- **SQLite DB SHA-256:** `431a5168c630e0daa6127151327120a9c315ba76300af550f1f8130b2db9a869` (`3` rows)
- `omarchy-snap-1` (`2026-12-21T10:00:00Z`): **CLEAN / LOW RISK** (0/100) — procs=485, sockets=107, persistence=0, findings=0
- `omarchy-snap-2` (`2026-12-21T11:00:00Z`): **HIGH RISK** (90/100) — procs=485, sockets=106, persistence=1, findings=3
- `omarchy-snap-3` (`2026-12-21T12:00:00Z`): **HIGH RISK** (90/100) — procs=485, sockets=107, persistence=1, findings=3
- **Dirty initial baseline (`baseline_dirty_initial.db`):** `pre_existing_compromise_in_baseline = True` (`3` Run #1 alerts)

## 6. Forensic Timeline, `journald` Provenance & Gap Analysis

- **Raw `journalctl -n 120 -o json` SHA-256:** `8ed2e458ab5c2d4c656951c5becda11c8de9cfd19609ed3b41d582e1a231bb67` (`120` records)
- **Tampered journal clone SHA-256:** `c456053ac751c37a659a5100677896253c1efc169c6bbf0d46c94f8a134acdce`
- **Clean host baseline gaps:** `0`
- **Provenance breakdown (tampered run):** `auditd_msg_epoch`: 1, `collector_wallclock_utc`: 16, `custody_wallclock_utc`: 3, `journald_realtime_us`: 36, `kernel_proc_stat_btime`: 1, `kernel_statx_ctime`: 1, `kernel_statx_mtime`: 520, `proc_boot_plus_ticks`: 1, `syslog_wallclock_naive_utc`: 7
- **Detected gaps:** `FUTURE_EVENT_TIMESTAMP` (21), `JOURNAL_SEQUENCE_GAP` (1), `QUIET_LOG_GAP` (2), `TIMESTAMP_PROVENANCE_ANOMALY` (2)
