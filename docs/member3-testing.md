# Member 3: Detection, Replay, TUI, and Lab Validation

Member 3's offline analysis layer lives in `detection/`, `tui/`, `rules/`, `exports/`, `reporting/`, and the synthetic cases under `lab/` and `tests/fixtures/member3/`. It reads evidence files and tar members without extracting them or executing collected content.

## Replay and triage

From the repository root:

```bash
python3 -m detection.cli replay ./case.tar --output replay.json
python3 -m detection.cli triage ./case.tar
python3 -m detection.cli report ./case.tar --output report.md
python3 -m tui.app replay.json
```

Replay accepts a case directory, JSON/JSONL artifact, or tar bundle. It parses JSON and JSONL records, evaluates the checked-in rules, runs the existing correlation layer, builds a UTC timeline, and reports manifest artifact hashes and custody-chain verification when those records are present. Archive members are never extracted; absolute/traversal paths, duplicate paths, symlinks, oversized members, and oversized bundles are rejected or skipped safely. Pass `--public-key key.pem` to replay/triage/report when a PEM Ed25519 public key is available; without a key, a manifest signature is reported as not checked.

`python3 -m tui.app <case-or-report.json>` opens four read-only screens: triage, findings, process hierarchy, and integrity proof. It falls back to a text summary when stdin or stdout is not a terminal.

## Detection rules and exports

- `rules/sigma/*.yml` are JSON-form YAML documents and therefore valid YAML 1.2. The dependency-free evaluator supports field selections, `contains`, `startswith`, `endswith`, `equals`, and `re`, plus boolean conditions over selection names. This is a documented Sigma subset, not a complete Sigma implementation.
- `rules/yara/*.yar` use the scanner's safe text-only subset: quoted strings with optional `nocase`, and `any of them`, `all of them`, or one string identifier as the condition. Binary YARA modules and arbitrary YARA expressions are not evaluated.
- Findings are combined with the repository's correlation leads. Rule findings include artifact references and stable identifiers without copying the full evidence content into the report.
- Export formats are available with `python3 -m detection.cli export CASE --format stix|navigator|plaso`. STIX indicators are emitted only for findings with a file path; ATT&CK Navigator includes techniques named by rule tags; Plaso output is JSON Lines derived from the replay timeline.

## Day 5 blind synthetic scoring

Run the offline scoring pass with:

```bash
python3 lab/score_ground_truth.py --blind
```

The runner replays one clean baseline and synthetic L1, L2, and L3 observations, then compares predictions with labels. `--blind` omits per-case labels and predictions from stdout while preserving aggregate TP/FP/FN/TN, precision, and recall. All inputs are inert test records; this does not claim to be a live or blind virtual-machine exercise and never launches a payload or changes host configuration.

The deterministic unit suite is:

```bash
python3 -m unittest tests/units/test_member3_validation.py -v
```

It validates fixture paths and schema records, the existing persistence correlation lead, rule replay determinism, L2/L3 expected indicators, path traversal rejection, custody tamper detection, and the aggregate scoring result.

## Scope boundaries

- Member 3's changes are limited to its unoccupied analysis, detection, TUI, export/report, lab, fixture, and Member 3 test/documentation paths. Shared collector, evidence, storage, and existing analysis modules are consumed without edits.
- The lab uses synthetic replay inputs rather than provisioning or altering a VM. Live L1-L3 VM scenarios and independent validation on multiple operating systems still require a dedicated disposable lab environment.
- Manifest verification here checks artifact hashes; Ed25519 signature verification is performed only when the analyst supplies a public key. Existing package integration issues in other tracks may still prevent the unrelated `tests/units/test_evidence_integrity.py` module from importing; they are outside Member 3's file ownership.
