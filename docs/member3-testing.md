# Member 3 Testing and Validation

This contribution adds an offline validation layer around interfaces that exist in the repository today. It does not add a Sigma/YARA detector, replay command, TUI, VM lab, or detection metrics: those components are absent. The suspicious fixture is evaluated through the existing `analysis.correlate_findings` interface, whose results are investigation leads rather than detector verdicts.

## Test architecture

- `lab/ground_truth.yaml` lists four Level 1 cases: clean baseline, inert suspicious persistence text, custody integrity, and malformed schema records. It uses JSON syntax, which is also valid YAML 1.2, so the tests can read it with Python's standard library and no new YAML dependency.
- `tests/fixtures/member3/` contains fixed synthetic persistence outputs and one JSONL record for each checked-in schema. No host data, credentials, executable payloads, or active configuration changes are used.
- `tests/units/test_member3_validation.py` checks the ground-truth entries and fixture references, schema-required fields/types/enums/bounds, existing correlation output, and custody-chain tamper detection. Its schema helper implements the subset of JSON Schema keywords used by this repository's five schemas; it is not a general JSON Schema validator.
- The custody test creates its supported-format JSONL in a temporary directory, verifies the untouched chain, changes an event payload, then verifies rejection. This keeps generated state out of the repository.

## Run the Member 3 tests

From the repository root:

```bash
python3 -m unittest tests/units/test_member3_validation.py -v
```

The expected output is six passing tests and `OK`. The suite is deterministic, offline, and does not require root, a VM, network access, a TUI, or third-party test/schema/YAML packages.

The suite reports assertions, not TP/FP/FN/TN metrics. There is no detector producing predictions to compare with labels. The suspicious fixture expects the existing correlation layer to return one `PERSISTENCE_LEAD` with `HIGH` severity; this is not represented as a Sigma/YARA detection result.

## Adding a scenario

Add a uniquely identified case to the `cases` array in `lab/ground_truth.yaml`, add small synthetic inputs beneath `tests/fixtures/member3/`, and write assertions against an existing collector, schema, verifier, analysis, detection, replay, or TUI interface. Keep expected outputs limited to behavior the implementation can actually produce. If detector/replay/TUI modules are added later, add integration tests for their actual APIs and update the ground truth with their supported finding identifiers and severities.

## Current limitations and integration points

- There is no `lab/` scenario runner, detection engine, offline replay module, or TUI in this repository. Ground truth is data exercised directly by the unittest suite; it is not a standalone lab runner.
- The checked-in JSON Schemas cover volatile host/process/socket records, cross-view checks, and impact-ledger entries. The Python persistence collector output has no corresponding checked-in schema, so its fixture follows the collector/correlation record shape and is not claimed to be JSON-Schema validated.
- The current correlation layer labels suspicious persistence observations as leads. It does not evaluate Sigma/YARA rules and does not produce detector predictions or performance metrics.
- Existing package integration issues currently prevent the prior unit test module from importing. `python3 -m unittest tests/units/test_evidence_integrity.py -v` fails while importing `collectors/packages.py` with `SyntaxError: expected 'except' or 'finally' block` at line 149. `evidence/__init__.py` also imports `sign_manifest_bytes` and `verify_manifest_bytes`, which are not defined in `evidence/signing.py`. The Member 3 custody test loads the existing `evidence/custody.py` file directly to test its implementation without changing that other member's package facade. These production issues need the owning member's integration fix before the existing unit module can run.
- The native collector end-to-end test builds and runs low-level test helpers and can exercise process collection. It was not run as part of this offline fixture suite.
