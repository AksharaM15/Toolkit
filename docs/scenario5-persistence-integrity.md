# Scenario 5: Systemd persistence referenced-file integrity

## Problem addressed

The persistence collector recorded systemd unit files but did not separately
record files named by a unit's `ExecStart`, `ExecStartPre`, `ExecStartPost`,
`ExecReload`, `ExecStop`, `ExecStopPost`, or `ExecCondition` directive. A
worker script referenced from `/tmp` could therefore change while the unit
file itself remained unchanged. Baseline comparison would not have a record
for that script to compare.

## Implementation

The collector now emits additional records in
`persistence/systemd_exec_references.jsonl`. Each record identifies the
referenced path, the unit(s) and directive(s) that reference it, the SHA-256
hash, file metadata, and collection status. Referenced regular files are
collected through the existing no-follow, pre/post metadata-checking file
reader. Final-component symlinks are not followed; only the symlink target
text is hashed and the record explicitly identifies that hash scope.

The parser is deliberately conservative. It does not execute commands, expand
environment variables or systemd specifiers, or resolve relative paths. It
collects existing absolute path tokens only. It rejects `..` traversal and
parent-directory symlink traversal. As a result, commands whose relevant path
is hidden behind variable/specifier expansion or a complex shell expression
may not be collected; such cases should be reported as a limitation rather
than assumed to be covered.

## Baseline comparison

`analysis.diff.diff_snapshots` already compares persistence records by path,
SHA-256, and stat metadata. The new records therefore participate in the
existing comparison. The diff output now includes the record kind, reference
context, changed fields, and a specific change reason for a modified file
referenced by a systemd unit.

A content change is an integrity-drift observation, not proof of malicious
activity. It requires analyst review and should be corroborated with service
state, execution logs, audit records, or other independent evidence.

## Test

Run:

```bash
python3 -m unittest tests.units.test_persistence_exec_references -v
```

The tests use temporary fixture directories. They cover direct script
arguments, a path embedded in a shell `-c` argument, same-length content
changes detected by SHA-256, references from multiple units, symlink safety,
and parent traversal rejection. They do not replace the required live
Scenario 5 validation on the isolated target VM.
