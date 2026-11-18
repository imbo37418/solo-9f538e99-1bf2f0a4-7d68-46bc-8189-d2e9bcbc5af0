"""Ed25519 attestations (independently verifiable delivery credentials).

A release engineer hands a *verified* artifact to an offline deployment team.
Besides the raw file, the team needs a credential it can verify on its own,
with no access to this service. This module produces that credential.

Trust model and layout
----------------------
* One long-lived Ed25519 keypair per deployment, kept as a PEM file on the
  persistent data volume (``config.SIGNING_KEY_PATH``, never baked into an
  image). The key is generated exactly once and never rotated silently: every
  attestation ever issued stays verifiable with the public key published at
  ``/attestation/key.pem``, even after service restarts.
* The signed payload is a *canonical JSON* document (see
  :data:`CANONICAL_JSON_NOTE`) holding exactly the four confirmed facts:
  artifact id, original filename, byte count and SHA-256, plus a version
  marker for forward compatibility.
* Signing is deterministic in content. The claim carries no timestamp and no
  randomness, so two requests for the same artifact yield byte-identical
  claim bytes and byte-identical signatures. The DB layer (see
  :func:`app.db.register_attestation`) makes sure concurrent requests share a
  single registered credential.
* Verification needs only the public key, the claim and the 64 signature
  bytes. ``scripts/verify_attestation.py`` demonstrates this using nothing but
  the cryptography library and the standard library.

Crash safety
------------
* Key creation writes a temp file in the same directory, fsyncs it and
  ``os.replace``\\ s it into place (atomic on POSIX), then fsyncs the
  directory. A crash can therefore leave either the previous complete key or
  a new complete key -- never a half-written one. An existing key that fails
  to parse makes startup fail loudly instead of being regenerated, because
  regenerating would orphan every credential already issued.
* Signing happens fully in memory; the credential is registered in a single
  SQLite transaction. A crash before commit leaves no credential (the caller
  simply retries and gets the identical deterministic signature); a crash
  after commit leaves a complete row whose signature is always backed by the
  already-persisted private key.
"""
from __future__ import annotations

import base64
import json
import os
import threading
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import config

ALGORITHM = "Ed25519"
SIGNATURE_LENGTH = 64
CLAIM_VERSION = 1
# Exact, machine-reproducible canonicalisation rule. It is embedded in every
# credential and shown on the encoding-rules endpoint so an offline verifier
# can reconstruct the signed bytes without importing this codebase.
CANONICAL_JSON_NOTE = (
    "UTF-8 encoded JSON produced by "
    "json.dumps(claim, sort_keys=True, separators=(',', ':'), ensure_ascii=False)"
)
VERIFY_STEPS = [
    "Take the JSON object named 'claim' from the credential file.",
    "Re-serialize it canonically: " + CANONICAL_JSON_NOTE + ".",
    "Base64-decode signature.value; the result must be exactly 64 bytes.",
    "Load the Ed25519 public key from signature.public_key.pem "
    "(or the separately delivered key.pem, which must be byte-identical).",
    "Verify the 64-byte signature over the canonical UTF-8 bytes with Ed25519.",
    "Optionally re-hash the delivered artifact: its SHA-256 must equal "
    "claim.sha256 and its size must equal claim.size_bytes.",
]

_key_lock = threading.Lock()
_private_key: Ed25519PrivateKey | None = None


class KeyInitError(RuntimeError):
    """Raised when an existing signing key exists but cannot be used.

    We deliberately never overwrite such a key: replacing it would make every
    previously issued credential unverifiable. Operators must investigate.
    """


def _fsync_dir(path: Path) -> None:
    flags = os.O_RDONLY
    fd = os.open(str(path), flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _load_or_create_key() -> Ed25519PrivateKey:
    """Return the process-wide signing key, creating it once on first use."""
    global _private_key
    if _private_key is not None:
        return _private_key
    with _key_lock:
        if _private_key is not None:
            return _private_key
        key_path: Path = config.SIGNING_KEY_PATH
        key_path.parent.mkdir(parents=True, exist_ok=True)
        if key_path.exists():
            try:
                pem = key_path.read_bytes()
                key = serialization.load_pem_private_key(pem, password=None)
            except Exception as exc:  # corrupt/partial/wrong-type file
                raise KeyInitError(
                    f"existing signing key at {key_path} is unusable: {exc}. "
                    "Refusing to replace it because credentials already issued "
                    "would become unverifiable; restore the key from backup."
                ) from exc
            if not isinstance(key, Ed25519PrivateKey):
                raise KeyInitError(
                    f"signing key at {key_path} is not an Ed25519 private key"
                )
        else:
            key = Ed25519PrivateKey.generate()
            pem = key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            # Atomic publish: temp file in the same directory + fsync + rename
            # + directory fsync, so a crash never exposes a truncated key.
            tmp = key_path.with_name(
                f".{key_path.name}.tmp-{os.getpid()}-{threading.get_ident()}"
            )
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, pem)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, key_path)
            os.chmod(key_path, 0o600)
            _fsync_dir(key_path.parent)
            # Re-read from disk: if another process published its own key in
            # the same race, the on-disk key is the shared source of truth and
            # must win over our in-memory copy.
            key = serialization.load_pem_private_key(
                key_path.read_bytes(), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise KeyInitError(
                    f"signing key at {key_path} is not an Ed25519 private key")
        _private_key = key
        return key


def get_public_key_pem() -> bytes:
    """SubjectPublicKeyInfo PEM of the deployment's Ed25519 public key."""
    priv = _load_or_create_key()
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def build_claim(artifact_id: str, original_name: str,
                size_bytes: int, sha256_hex: str) -> dict[str, Any]:
    """Construct the signed claim document from confirmed artifact facts."""
    if not isinstance(size_bytes, int) or size_bytes < 0:
        raise ValueError("size_bytes must be a non-negative integer")
    sha = sha256_hex.strip().lower()
    if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
        raise ValueError("sha256_hex must be 64 lowercase hex characters")
    return {
        "claim_version": CLAIM_VERSION,
        "artifact_id": artifact_id,
        "original_filename": original_name,
        "size_bytes": size_bytes,
        "sha256": sha,
    }


def canonical_claim_bytes(claim: dict[str, Any]) -> bytes:
    """Serialize a claim with the exact rule an offline verifier must use."""
    return json.dumps(
        claim, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sign_claim(claim: dict[str, Any]) -> bytes:
    """Return the raw 64-byte Ed25519 signature over the canonical claim."""
    key = _load_or_create_key()
    return key.sign(canonical_claim_bytes(claim))


def encode_signature(signature: bytes) -> str:
    """Transport encoding of the raw signature bytes (standard base64)."""
    if len(signature) != SIGNATURE_LENGTH:
        raise ValueError(
            f"Ed25519 signature must be {SIGNATURE_LENGTH} bytes, "
            f"got {len(signature)}"
        )
    return base64.b64encode(signature).decode("ascii")


def decode_signature(value: str) -> bytes:
    raw = base64.b64decode(value, validate=True)
    if len(raw) != SIGNATURE_LENGTH:
        raise ValueError("decoded signature is not 64 bytes")
    return raw


def build_envelope(claim: dict[str, Any], signature: bytes) -> dict[str, Any]:
    """Full credential document returned as a downloadable JSON file."""
    return {
        "schema_version": 1,
        "claim": claim,
        "signature": {
            "algorithm": ALGORITHM,
            "encoding": "base64 of the raw 64-byte Ed25519 signature",
            "value": encode_signature(signature),
            "signed_payload_encoding": "utf-8 canonical JSON",
            "canonical_json_rule": CANONICAL_JSON_NOTE,
            "public_key": {
                "format": "PEM",
                "type": "SubjectPublicKeyInfo (RFC 5280)",
                "pem": get_public_key_pem().decode("ascii"),
            },
        },
        "verification_steps": VERIFY_STEPS,
    }


def verify_credential(claim: dict[str, Any], signature: bytes,
                      public_key: Ed25519PublicKey) -> None:
    """Independent verification primitive. Raises InvalidSignature on failure."""
    public_key.verify(signature, canonical_claim_bytes(claim))


def load_public_key_pem(pem: bytes) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("provided PEM is not an Ed25519 public key")
    return key


def encoding_spec() -> dict[str, Any]:
    """Machine-readable description of every encoding rule in use."""
    return {
        "algorithm": ALGORITHM,
        "signature_length_bytes": SIGNATURE_LENGTH,
        "signature_encoding": "standard base64 (RFC 4648) of the raw "
                              "64-byte Ed25519 signature; decode with "
                              "base64.b64decode(value, validate=True)",
        "signed_payload": "the JSON object named 'claim'",
        "canonical_json_rule": CANONICAL_JSON_NOTE,
        "character_encoding": "UTF-8",
        "public_key_format": "PEM, SubjectPublicKeyInfo (RFC 5280), "
                             "also served at /attestation/key.pem",
        "claim_fields": {
            "claim_version": "schema version of the signed claim (integer)",
            "artifact_id": "platform artifact identifier (hex string)",
            "original_filename": "uploaded file name after secure_filename "
                                 "cleaning, as shown in the web UI",
            "size_bytes": "file length in bytes, measured at issuance by "
                          "re-reading the stored artifact",
            "sha256": "lowercase hex SHA-256, re-computed at issuance and "
                      "checked against the confirmed verification digest",
        },
        "verification_steps": VERIFY_STEPS,
    }


__all__ = [
    "ALGORITHM",
    "SIGNATURE_LENGTH",
    "CANONICAL_JSON_NOTE",
    "KeyInitError",
    "InvalidSignature",
    "build_claim",
    "canonical_claim_bytes",
    "sign_claim",
    "encode_signature",
    "decode_signature",
    "build_envelope",
    "verify_credential",
    "load_public_key_pem",
    "get_public_key_pem",
    "encoding_spec",
]
