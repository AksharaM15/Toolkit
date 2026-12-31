# Scenario 6 — GitHub upload and verification

This package contains the Scenario 6 auditd/timeline/reconstruction changes. It is a source patch only: it has not been pushed to GitHub and it has not been applied to the user's Kali checkout.

## Files to replace

- `collectors/logs_and_files.py`
- `analysis/derive.py`
- `analysis/timeline.py`
- `analysis/reconstruct.py`
- `cli.py`
- `docs/limitations.md`

**Important:** `cli.py` is a combined file. It includes the Scenario 5 persistence-diff rendering change from the earlier Scenario 5 package plus the Scenario 6 auditd reconstruction display. Use this version instead of the older `cli.py` from the Scenario 5 ZIP; it preserves the Scenario 5 CLI improvement.

## Files to add

- `tests/units/test_scenario6_auditd_pipeline.py`
- `docs/scenario6-auditd-integration.md`

## Recommended GitHub workflow

1. Create a working branch in the existing Toolkit repository.
2. Replace/add only the files listed above, preserving the directory paths.
3. Review the Git diff before committing.
4. Run the checks below in a clean checkout/environment.
5. Commit and push only after reviewing the test output.

## Verification commands

```bash
python3 -m py_compile \
  collectors/logs_and_files.py \
  analysis/derive.py \
  analysis/timeline.py \
  analysis/reconstruct.py \
  cli.py \
  tests/units/test_scenario6_auditd_pipeline.py

python3 -m unittest tests.units.test_scenario6_auditd_pipeline -v
python3 -m unittest tests.units.test_timeline_journald_gaps -v
python3 -m unittest discover -s tests/units -p 'test_*.py' -v
python3 -m unittest tests.test_member1_e2e -v
python3 -m unittest tests.vm_ci.test_cli_end_to_end -v

git diff --check
```

## Important validation limitation

The automated tests in this patch use representative auditd records and temporary case directories to prove the software path. They do not prove that auditd was enabled, the target generated the expected events, or the real target's audit log was acquired. After uploading the source changes, repeat Scenario 6 on the isolated target VM using a real auditd watch/event, collect a fresh Toolkit case after the event, run `toolkit verify`, `toolkit timeline`, and `toolkit reconstruct`, and preserve the original raw audit log plus its evidence manifest. Do not report the live scenario as complete until that experiment succeeds.
