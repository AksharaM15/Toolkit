"""Evidence packaging, canonical manifests, Ed25519 signing, and custody chain utilities."""

from .custody import (
    GENESIS_HASH,
    append_custody_event_jsonl,
    canonical_event_bytes,
    compute_event_hash,
    sign_custody_jsonl,
    verify_custody_chain_jsonl,
)
from .manifest import (
    build_manifest,
    canonicalize_manifest_bytes,
    hash_file,
    write_manifest,
)
from .signing import (
    generate_ed25519_keypair,
    load_private_key,
    load_public_key,
    sign_manifest,
    sign_manifest_bytes,
    verify_manifest_bytes,
    verify_manifest_signature,
    verify_tar_against_manifest,
)
from .tar_builder import build_deterministic_tar

__all__ = [
    "GENESIS_HASH",
    "append_custody_event_jsonl",
    "canonical_event_bytes",
    "compute_event_hash",
    "verify_custody_chain_jsonl",
    "build_manifest",
    "canonicalize_manifest_bytes",
    "hash_file",
    "write_manifest",
    "generate_ed25519_keypair",
    "load_private_key",
    "load_public_key",
    "sign_manifest",
    "sign_manifest_bytes",
    "verify_manifest_bytes",
    "verify_manifest_signature",
    "verify_tar_against_manifest",
    "build_deterministic_tar",
]
