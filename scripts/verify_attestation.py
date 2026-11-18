#!/usr/bin/env python3
"""Standalone, offline verifier for Ed25519 artifact attestations.

The deployment side needs no access to the signing service. It only needs:

  * the credential JSON downloaded from the platform
    (``attestation-<artifact_id>.json``),
  * this script (standard library + the ``cryptography`` package),
  * optionally the Ed25519 public key PEM (``--key``); when omitted the PEM
    embedded in the credential itself is used, and
  * optionally the delivered artifact file (``--artifact``) to additionally
    check byte count and SHA-256.

Examples
--------
Verify the signature only::

    python verify_attestation.py attestation-ab12....json

Verify signature and that the delivered file matches the signed claim::

    python verify_attestation.py attestation-ab12....json \\
        --artifact release.tar.gz --key attestation-public-key.pem

Exit code is 0 on success, non-zero with an explanation otherwise.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature

# Import the exact canonicalisation rule from the application package when it
# is importable; otherwise duplicate the *documented* rule locally so this
# script remains genuinely standalone.
try:  # pragma: no cover - convenience when run from the repository
    from app.attestation import (canonical_claim_bytes, load_public_key_pem,
                                 verify_credential)
except ImportError:  # pragma: no cover
    def canonical_claim_bytes(claim: dict) -> bytes:
        return json.dumps(
            claim, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")

    from cryptography.hazmat.primitives import serialization

    def load_public_key_pem(pem: bytes):
        return serialization.load_pem_public_key(pem)

    def verify_credential(claim, signature, public_key) -> None:
        public_key.verify(signature, canonical_claim_bytes(claim))


def _fail(msg: str) -> int:
    print(f"VERIFICATION FAILED: {msg}", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("credential", type=Path,
                        help="attestation JSON file from the platform")
    parser.add_argument("--key", type=Path, default=None,
                        help="Ed25519 public key PEM (default: the PEM "
                             "embedded in the credential)")
    parser.add_argument("--artifact", type=Path, default=None,
                        help="delivered artifact to check against the claim")
    args = parser.parse_args(argv)

    try:
        envelope = json.loads(args.credential.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return _fail(f"cannot read credential: {exc}")

    try:
        claim = envelope["claim"]
        sig_block = envelope["signature"]
        if sig_block.get("algorithm") != "Ed25519":
            return _fail("unsupported signature algorithm")
        signature = base64.b64decode(sig_block["value"], validate=True)
        if len(signature) != 64:
            return _fail(f"signature decodes to {len(signature)} bytes, "
                         "Ed25519 requires 64")
    except (KeyError, TypeError, ValueError) as exc:
        return _fail(f"malformed credential: {exc}")

    if args.key is not None:
        public_pem = args.key.read_bytes()
    else:
        try:
            public_pem = sig_block["public_key"]["pem"].encode("ascii")
        except (KeyError, AttributeError) as exc:
            return _fail(f"no usable embedded public key: {exc}")

    try:
        public_key = load_public_key_pem(public_pem)
    except Exception as exc:
        return _fail(f"invalid Ed25519 public key PEM: {exc}")

    try:
        verify_credential(claim, signature, public_key)
    except InvalidSignature:
        return _fail("Ed25519 signature does not verify against the claim")
    print("[ok] Ed25519 signature is valid over the canonical claim")

    if args.artifact is not None:
        data = args.artifact.read_bytes()
        actual_size = len(data)
        actual_sha = hashlib.sha256(data).hexdigest()
        if actual_size != claim["size_bytes"]:
            return _fail(
                f"size mismatch: claim {claim['size_bytes']} bytes, "
                f"file {actual_size} bytes")
        if actual_sha != claim["sha256"]:
            return _fail(
                f"sha256 mismatch: claim {claim['sha256']}, "
                f"file {actual_sha}")
        print(f"[ok] artifact matches the claim: {actual_size} bytes, "
              f"sha256={actual_sha}")

    print("\nSigned claim:")
    print(json.dumps(claim, ensure_ascii=False, indent=2, sort_keys=True))
    print("\nVERIFICATION PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
