# Full Pinned SigmaHQ Linux Validation & `pySigma` Comparison

- **Pinned `SigmaHQ/sigma` commit:** `7e5653f48a85fd2e12f79f2ead7451776e49dce0`
- **Source tarball SHA-256:** `21c619207263d6df6c6f1219bfe453c898071ae8262262fdf9acb76b29438fbe`
- **Total Linux YAML rules evaluated:** `211` against `543` real host telemetry records (`has_auditd=False`, `has_sockets=True`)
- **Reference engine (`pySigma` `SigmaRule.from_yaml`):** `True`

## Per-Status Breakdown (All 211 Rules)

- `detected` (matched real telemetry): **2**
- `not_detected` (applicable telemetry checked, 0 matches): **153**
- `not_applicable` (service/category stream absent in host snapshot, e.g. `auditd`/app logs): **56**
- `unsupported` (`RuleUnsupportedError` feature guardrail): **0**
- `failed` (parse or runtime error): **0**
- Schema/parse disagreements vs `pySigma`: **0**

## Detected Rules on Genuine Host Telemetry

| Rule File | Title | Level | Hits |
|---|---|---|---:|
| `builtin/cron/lnx_cron_crontab_file_modification.yml` | Modifying Crontab | medium | 1 |
| `process_creation/proc_creation_lnx_awk_shell_spawn.yml` | Suspicious Invocation of Shell via AWK - Linux | high | 1 |

## Before-vs-After Improvement (Logsource Gating Fix `943f73a`)

- `net_connection_lnx_back_connect_shell_dev.yml` evaluated without `network_connection` logsource gating (legacy): **11** false positives on normal `/bin/bash` desktop processes
- Current engine (`943f73a`) with `logsource.category == network_connection` gating + socket PID enrichment: **0** false positives on plain process records

## `not_applicable` Logsource Breakdown

- **53 rule(s):** service=auditd not captured in unprivileged live snapshot
- **1 rule(s):** service='clamav' log source not part of standard host triage
- **1 rule(s):** service='guacamole' log source not part of standard host triage
- **1 rule(s):** service='vsftpd' log source not part of standard host triage

## Field-Mapping Issues, Fixes Completed & Remaining Limitations

- **Fixes completed:** Added Linux field normalization (`Image`, `CommandLine`, `ParentImage`, `TargetFilename`, `DestinationIp`, `SourceIp`, `DestinationPort`, `SourcePort`, `key`, `type`, `name`), added `|cidr` modifier, handled Python-keyword selection names (`import`) and numeric keywords, gated `network_connection` rules off plain `processes.jsonl` events, and merged `exe_path`/`cmdline` into `sockets.jsonl` events via PID.
- **Field-mapping gaps / limitations:** `file_event` rules match static persistence snapshots (e.g., `/etc/sudoers`) when `--include-host-collectors` runs offline rather than live inotify/fanotify creation timestamps; `service=auditd` rules require root `auditd` log access (`audit_events` > 0); Sigma aggregation pipes (`| count() >`, `timeframe`, `near`) remain intentionally unsupported (`RuleUnsupportedError`).
