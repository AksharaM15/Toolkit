import hashlib
import json
import os
import stat
import tarfile
from pathlib import PurePosixPath
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .manifest import canonicalize_manifest_bytes


def generate_ed25519_keypair(priv_key_path: Path, pub_key_path: Path) -> None:
    """Generate and save an Ed25519 private/public keypair in PEM format."""
    priv_key_path.parent.mkdir(parents=True, exist_ok=True)
    pub_key_path.parent.mkdir(parents=True, exist_ok=True)

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    private_fd = os.open(
        priv_key_path,
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0),
        stat.S_IRUSR | stat.S_IWUSR,
    )
    try:
        os.fchmod(private_fd, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(private_fd, "wb") as private_file:
            private_fd = -1
            private_file.write(priv_pem)
    finally:
        if private_fd >= 0:
            os.close(private_fd)
    pub_key_path.write_bytes(pub_pem)


def load_private_key(priv_key_path: Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(priv_key_path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("Expected Ed25519 private key")
    return key


def load_public_key(pub_key_path: Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(pub_key_path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("Expected Ed25519 public key")
    return key


def sign_manifest_bytes(canonical_bytes: bytes, priv_key_path: Path) -> bytes:
    """Sign raw canonical manifest bytes with an Ed25519 private key."""
    private_key = load_private_key(priv_key_path)
    return private_key.sign(canonical_bytes)


def verify_manifest_bytes(
    canonical_bytes: bytes, signature_bytes: bytes, pub_key_path: Path
) -> bool:
    """Verify an Ed25519 signature over raw canonical manifest bytes."""
    public_key = load_public_key(pub_key_path)
    try:
        public_key.verify(signature_bytes, canonical_bytes)
        return True
    except InvalidSignature:
        return False


def sign_manifest(manifest: dict[str, Any], priv_key_path: Path, sig_out_path: Path) -> bytes:
    """Sign canonicalized manifest bytes with Ed25519 and write raw signature to sig_out_path."""
    private_key = load_private_key(priv_key_path)
    canonical_bytes = canonicalize_manifest_bytes(manifest)
    signature = private_key.sign(canonical_bytes)

    sig_out_path.parent.mkdir(parents=True, exist_ok=True)
    sig_out_path.write_bytes(signature)
    return signature


def verify_manifest_signature(
    manifest: dict[str, Any], signature_bytes: bytes, pub_key_path: Path
) -> bool:
    """Verify Ed25519 signature against canonicalized manifest bytes."""
    public_key = load_public_key(pub_key_path)
    canonical_bytes = canonicalize_manifest_bytes(manifest)
    try:
        public_key.verify(signature_bytes, canonical_bytes)
        return True
    except InvalidSignature:
        return False


def verify_tar_against_manifest(
    tar_path: Path,
    manifest: dict[str, Any],
    signature_bytes: bytes | None = None,
    pub_key_path: Path | None = None,
) -> dict[str, Any]:
    """Verify signature (if provided) and SHA-256 digests of every artifact in tar_path."""
    result: dict[str, Any] = {
        "signature_valid": None,
        "all_hashes_match": True,
        "mismatches": [],
        "missing_in_tar": [],
        "extra_in_tar": [],
    }

    if signature_bytes is not None and pub_key_path is not None:
        result["signature_valid"] = verify_manifest_signature(manifest, signature_bytes, pub_key_path)

    def canonical_archive_path(raw_path: str) -> str:
        """Accept only unambiguous relative POSIX paths used by the manifest."""
        if not isinstance(raw_path, str) or not raw_path or "\\" in raw_path:
            raise ValueError(f"Invalid archive path: {raw_path!r}")
        # Permit the conventional ./ prefix, but do not strip arbitrary dots/slashes.
        while raw_path.startswith("./"):
            raw_path = raw_path[2:]
        path = PurePosixPath(raw_path)
        if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
            raise ValueError(f"Unsafe archive path: {raw_path!r}")
        return path.as_posix()

    expected_map: dict[str, str] = {}
    for item in manifest.get("artifacts", []):
        canonical = canonical_archive_path(item["path"])
        if canonical in expected_map:
            raise ValueError(f"Duplicate manifest artifact path: {canonical}")
        expected_map[canonical] = item["sha256"]
    seen_paths: set[str] = set()
    duplicate_paths: list[str] = []
    invalid_paths: list[str] = []

    with tarfile.open(tar_path, "r:*") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            try:
                name = canonical_archive_path(member.name)
            except ValueError:
                invalid_paths.append(member.name)
                result["all_hashes_match"] = False
                continue
            if name in seen_paths:
                duplicate_paths.append(name)
                result["all_hashes_match"] = False
                continue
            seen_paths.add(name)

            extracted = tf.extractfile(member)
            if extracted is None:
                continue

            digest = hashlib.sha256()
            while True:
                chunk = extracted.read(65536)
                if not chunk:
                    break
                digest.update(chunk)
            actual_sha256 = digest.hexdigest()

            expected_sha256 = expected_map.get(name)
            if expected_sha256 is None:
                result["extra_in_tar"].append(name)
                result["all_hashes_match"] = False
            elif actual_sha256 != expected_sha256:
                result["mismatches"].append(
                    {"path": name, "expected": expected_sha256, "actual": actual_sha256}
                )
                result["all_hashes_match"] = False

    result["duplicate_paths"] = duplicate_paths
    result["invalid_paths"] = invalid_paths

    for expected_path in expected_map:
        if expected_path not in seen_paths:
            result["missing_in_tar"].append(expected_path)
            result["all_hashes_match"] = False

    return result
