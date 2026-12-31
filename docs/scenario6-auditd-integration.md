# Scenario 6 — auditd ingestion, timeline and reconstruction

## Purpose

Scenario 6 validates that auditd records produced by the Linux Audit subsystem are
preserved in the acquired host snapshot, parsed into structured records, included in
the Toolkit timeline, and exposed to attack reconstruction without treating every
ordinary audit event as malicious.

## Data flow

1. The static collector acquires the configured raw audit log files under
   `host/var/log/audit/` when those files are available to the collector.
2. `analysis.derive.derive_host_records()` parses the acquired raw files and merges
   the derived `audit_events` into `logs/logs_and_files.json`.
3. If `--include-host-collectors` has already created `logs/logs_and_files.json`,
   the derivation step preserves its existing log and metadata records while adding
   the auditd data. This avoids silently skipping auditd enrichment.
4. `detection.replay.replay_case()` loads those records and passes them to timeline
   generation and rule evaluation.
5. `analysis.reconstruct.reconstruct_attack()` returns an `auditd_activity` section
   containing the observed records and a separate heuristic classification. An
   unclassified audit record remains visible but is not automatically called an attack.

## Timestamp handling

Audit event time is taken from the original `msg=audit(<epoch>:<serial>)` header.
Journald event time is taken from `__REALTIME_TIMESTAMP` in microseconds. UTC
normalisation retains available fractional-second precision. The time at which the
Toolkit derived the records is recorded separately as `derived_at_utc`; it does not
replace the source event time.

## Provenance

`logs/logs_and_files.json` includes `audit_collection` metadata:

- collection status (`CAPTURED_WITH_EVENTS`, `CAPTURED_NO_EVENTS`, or
  `NOT_PRESENT_IN_ACQUISITION`);
- source artifact paths within the case;
- SHA-256 and byte length of each raw audit log source;
- parsed event count;
- timestamp provenance (`auditd_msg_epoch`);
- derivation time.

The original raw audit log remains in the `host/` evidence area and is not rewritten
by the parser. The manifest created after derivation covers both the raw log and the
structured JSON artifact.

## Validation

Run the unit tests:

```bash
python3 -m unittest tests.units.test_scenario6_auditd_pipeline -v
python3 -m unittest tests.units.test_timeline_journald_gaps -v
```

On an isolated Linux target with auditd configured to record the desired test
activity, collect a fresh case after the activity occurs. Verify the case manifest,
inspect `artifacts/logs/logs_and_files.json`, then run:

```bash
toolkit verify CASE_DIR
toolkit timeline CASE_DIR --json
toolkit reconstruct CASE_DIR --json
```

A successful unit test validates the software path using a small parser fixture; it
does not substitute for the genuine target-VM experiment. Record unsuccessful,
missing, permission-denied, or unavailable audit collection explicitly.
