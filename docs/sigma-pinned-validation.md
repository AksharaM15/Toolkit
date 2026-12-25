# Full Pinned SigmaHQ Linux Validation & `pySigma` Comparison

- **Pinned `SigmaHQ/sigma` commit:** `7e5653f48a85fd2e12f79f2ead7451776e49dce0`
- **Source tarball SHA-256:** `21c619207263d6df6c6f1219bfe453c898071ae8262262fdf9acb76b29438fbe`
- **Total Linux YAML rules evaluated:** `211` against `518` real telemetry records
- **Reference engine (`pySigma` `SigmaRule.from_yaml`):** `True`

## Per-Status Totals

- `detected`: **1**
- `not_detected` (compiled & ran cleanly, 0 matches on clean/current telemetry): **210**
- `unsupported` (`RuleUnsupportedError` — explicit feature guardrail): **0**
- `failed` (parse/runtime error): **0**
- Reference disagreements (`pySigma` accepted, `toolkit` rejected/unsupported): **0**

## Reference Disagreements Sample (Unsupported in `toolkit`)

