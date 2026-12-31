# Scenario 6 code changes

## Root cause addressed

The local collection path can create `logs/logs_and_files.json` through `--include-host-collectors` before `derive_host_records()` runs. Previously, derivation wrote each derived artifact only when the output file did not already exist. Therefore, when the logs JSON already existed, parsed auditd events from the acquired raw `host/var/log/audit/audit.log` and `audit.log.1` files were silently skipped.

## Changes

- Merge derived auditd events into an existing logs artifact without replacing its previously collected log metadata or file checks.
- Record audit ingestion status, raw source paths, source-file SHA-256 hashes, byte sizes, event counts, timestamp provenance, and derivation time.
- Explicitly report when no raw audit log was present in the acquired host snapshot; do not erase any pre-existing audit events.
- Group parsed records by audit timestamp and serial, retain record types and useful `SYSCALL`/`PATH` fields, and sort events chronologically.
- Preserve fractional-second precision from auditd epoch timestamps and journald `__REALTIME_TIMESTAMP` values through timeline normalization.
- Include structured auditd observations in attack reconstruction. Ordinary/unclassified audit events remain visible but are not automatically classified as malicious or promoted to attack stages.
- Show the auditd observation count and classifications in the text `toolkit reconstruct` output.
- Preserve Scenario 5's earlier persistence-diff CLI rendering in the combined `cli.py` file.

## Files replaced

- `collectors/logs_and_files.py`
- `analysis/derive.py`
- `analysis/timeline.py`
- `analysis/reconstruct.py`
- `cli.py`
- `docs/limitations.md`

## Files added

- `tests/units/test_scenario6_auditd_pipeline.py`
- `docs/scenario6-auditd-integration.md`
