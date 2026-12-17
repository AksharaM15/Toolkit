# Security and reliability patch notes

This patch set addresses four issues identified during review of the supplied archive.

## Changes

1. `transport/ssh_stream.py`: concurrently reads SSH stdout/stderr, adds a 300-second default execution timeout, enforces the byte cap, and atomically publishes only completed output. Partial files are removed on failure.
2. `cli.py` local collection: refuses to merge a new collection into a non-empty output directory and creates the artifacts directory with restrictive permissions.
3. `cli.py` analyst keypair: reconstructs a missing public key from the private key and rejects mismatched keypairs.
4. `evidence/signing.py`: validates relative POSIX archive paths and rejects traversal, absolute paths, backslashes, and duplicate manifest/archive entries.

## Validation

Commands:

    python -m compileall -q .
    python -m pytest -q

Result: **47 passed, 1 skipped, 11 subtests passed**.

The skipped test depends on an optional RFC 8785 canonicalization dependency. Passing tests do not replace testing SSH against a real remote host and a representative large archive.
