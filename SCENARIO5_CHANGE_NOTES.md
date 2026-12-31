# Scenario 5 code update: systemd referenced-file integrity

## Source baseline

- Repository archive commit: `82447cf0878edcfb0a3d1ce99fe267777acd9b75`
- This package contains only the Scenario 5 changed/new files, preserving repository-relative paths.
- It does not push or commit anything to GitHub.

## Files modified

1. `collectors/persistence.py`
   - Parses literal absolute file paths from systemd `ExecStart`, `ExecStartPre`, `ExecStartPost`, `ExecReload`, `ExecStop`, `ExecStopPost`, and `ExecCondition` directives.
   - Collects the referenced file through the existing no-follow/pre/post metadata-checking reader.
   - Emits `persistence/systemd_exec_references.jsonl` and adds records to the normal `items` array so existing snapshot persistence diffing can compare them.
   - Tracks the referencing unit and directive. It does not execute command strings or expand variables/systemd specifiers.
   - Rejects `..` traversal and parent-directory symlink traversal. Final symlinks are not followed; the symlink target text is hashed and labelled separately.

2. `analysis/diff.py`
   - Preserves reference context in persistence change records.
   - Reports changed fields and a specific reason for systemd-referenced file hash changes.
   - Adds `systemd_exec_reference_changes` to the summary.

3. `cli.py`
   - Displays persistence drift as `[CHANGE]`, not `[HIGH]`, because an integrity change is not by itself proof of malicious activity.
   - Shows the systemd unit(s) that reference a changed file.

## Files added

4. `tests/units/test_persistence_exec_references.py`
   - Six regression tests for direct and shell `-c` references, same-length content modification, multiple referencing units, symlink handling, and traversal rejection.

5. `docs/scenario5-persistence-integrity.md`
   - Describes behaviour and parser limitations.

## Deliberately not changed

- `analysis/correlate.py` and `analysis/reconstruct.py`: this particular issue is a baseline-to-current integrity comparison. These modules process single-case correlation/reconstruction and do not receive the historical diff. They are not required for the referenced-file collection/diff fix.
- `rules/sigma/suspicious_persistence.yml`: the rule detects suspicious content patterns in a single collection. A hash change between two independently collected snapshots is a baseline-integrity finding, not a Sigma content match. Treating every changed script as malicious would create false positives.
- `schemas/`: the current persistence JSON is not governed by a checked-in persistence schema. The added fields are additive and preserve the existing collector schema version.

## Validation performed in the packaged source tree

- Python compilation: passed.
- New Scenario 5 regression tests: 6 passed.
- Existing unit tests: 54 passed, 1 skipped (optional `jcs` dependency unavailable in this test environment).
- Existing top-level collector E2E tests: 6 passed.
- Existing adversarial tests: 4 passed.
- Existing fuzz tests: 3 passed.
- Existing VM/CLI E2E tests: 2 passed.

These are repository tests using temporary fixtures and existing test harnesses. They are not a substitute for rerunning the genuine live Scenario 5 experiment on the isolated target VM. Live validation is still required before claiming the issue is resolved in the demonstrated environment.
