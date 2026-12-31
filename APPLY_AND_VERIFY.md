# Apply and verify Scenario 5 changes

> Apply these files to the original `~/Toolkit` checkout only after reviewing the changes. Keep the pre-change evidence and Git commit available for rollback.

## 1. Verify the target repository

```bash
cd ~/Toolkit
git rev-parse HEAD
git status --short
```

The source ZIP used to prepare this patch was exported from commit:

`82447cf0878edcfb0a3d1ce99fe267777acd9b75`

If your checkout has a different commit or uncommitted changes, stop and inspect the difference before replacing files.

## 2. Back up files, then extract

Assuming the downloaded ZIP is in `~/Downloads/Scenario5-code-update.zip`:

```bash
cd ~/Toolkit
mkdir -p ~/Toolkit-Evidence/Scenario5/code-backup
cp --parents collectors/persistence.py analysis/diff.py cli.py \
  ~/Toolkit-Evidence/Scenario5/code-backup/

unzip -o ~/Downloads/Scenario5-code-update.zip -d /tmp/scenario5-code-update
cp /tmp/scenario5-code-update/Toolkit/collectors/persistence.py collectors/persistence.py
cp /tmp/scenario5-code-update/Toolkit/analysis/diff.py analysis/diff.py
cp /tmp/scenario5-code-update/Toolkit/cli.py cli.py
mkdir -p tests/units docs
cp /tmp/scenario5-code-update/Toolkit/tests/units/test_persistence_exec_references.py tests/units/
cp /tmp/scenario5-code-update/Toolkit/docs/scenario5-persistence-integrity.md docs/
```

## 3. Run validation

```bash
cd ~/Toolkit
python3 -m py_compile collectors/persistence.py analysis/diff.py cli.py \
  tests/units/test_persistence_exec_references.py
python3 -m unittest discover -s tests/units -v
python3 -m unittest discover -s tests -p 'test_*.py' -v
python3 -m unittest discover -s tests/adversarial -p 'test_*.py' -v
python3 -m unittest discover -s tests/fuzz -p 'test_*.py' -v
python3 -m unittest discover -s tests/vm_ci -p 'test_*.py' -v
```

## 4. Review and commit

```bash
git diff --check
git diff -- collectors/persistence.py analysis/diff.py cli.py
 git status --short
```

Only after reviewing the diff and passing tests, commit on your intended working branch:

```bash
git add collectors/persistence.py analysis/diff.py cli.py \
  tests/units/test_persistence_exec_references.py \
  docs/scenario5-persistence-integrity.md
git commit -m "Track systemd ExecStart referenced file integrity"
```

Push/merge to the original GitHub repository using your team's normal review process. These instructions do not push automatically.

## 5. Required live Scenario 5 re-test

On the isolated Ubuntu target, collect a baseline while the service and worker script are in their original state. Preserve that collection. Modify the worker script through the planned controlled test, collect a second snapshot, and run `toolkit diff BASELINE CURRENT`.

Expected evidence is a `systemd_exec_reference` persistence change naming the worker script and the unit that references it, with baseline/current SHA-256 values. Record the actual output, including any misses. Do not call the test successful unless the live collection contains the script record and the diff identifies its hash change.
