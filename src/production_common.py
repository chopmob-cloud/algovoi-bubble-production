# SPDX-License-Identifier: Apache-2.0
"""Shared hybrid-signature statements for the production overlays.

Additive post-v1 helper. It uses the frozen Bubble v1.0.0 sign_binding
construction and canonical JSON; it does not modify the ERA core, seal format
or I9 destruction path.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

try:  # I10: never silently degrade to a classical-only signature.
    from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa

    _MLDSA_AVAILABLE = True
except ImportError:  # pragma: no cover
    _mldsa = None
    _MLDSA_AVAILABLE = False

import sats_canon
import sign_binding as SB

PRODUCTION_SUITE = "bubble-production-v1"
_STATEMENT_KEYS = {
    "payload",
    "suite_id",
    "era",
    "classical_signature",
    "pqc_signature",
}


class CryptoError(ValueError):
    """Base error for production statement validation."""


class CryptoUnavailableError(CryptoError):
    """Raised when the required hybrid primitive is unavailable."""


def fsync_directory(path: str | os.PathLike[str]) -> None:
    """Sync a directory entry after an atomic replace on POSIX hosts."""
    if os.name != "posix":
        return
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class HybridPublicKey:
    classical: bytes
    pqc: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.classical, bytes) or len(self.classical) != 32:
            raise CryptoError("classical public key must be 32 bytes")
        if not isinstance(self.pqc, bytes) or len(self.pqc) != 1952:
            raise CryptoError("ML-DSA-65 public key must be 1952 bytes")

    def to_dict(self) -> dict[str, str]:
        return {"classical": self.classical.hex(), "pqc": self.pqc.hex()}

    @classmethod
    def from_dict(cls, value: Any) -> "HybridPublicKey":
        if not isinstance(value, dict) or set(value) != {"classical", "pqc"}:
            raise CryptoError("public key mapping must have classical and pqc")
        try:
            return cls(
                bytes.fromhex(value["classical"]),
                bytes.fromhex(value["pqc"]),
            )
        except (TypeError, ValueError) as exc:
            raise CryptoError("malformed public key hex") from exc


class HybridKeyPair:
    """In-memory software key pair; production custody must protect it."""

    def __init__(self) -> None:
        if not _MLDSA_AVAILABLE:
            raise CryptoUnavailableError(
                "ML-DSA-65 unavailable; refusing classical-only fallback (I10)"
            )
        self._classical = SB.new_key()
        self._pqc = SB.new_pqc_key()
        self._public = HybridPublicKey(
            self._classical.public_key().public_bytes_raw(),
            self._pqc.public_key().public_bytes_raw(),
        )

    @classmethod
    def generate(cls) -> "HybridKeyPair":
        return cls()

    @classmethod
    def from_private_seeds(cls, classical_seed: bytes, pqc_seed: bytes) -> "HybridKeyPair":
        """Reconstruct a hybrid key pair from 32-byte raw seeds; never log them."""
        if not _MLDSA_AVAILABLE:
            raise CryptoUnavailableError(
                "ML-DSA-65 unavailable; refusing classical-only fallback (I10)"
            )
        if type(classical_seed) is not bytes or len(classical_seed) != 32:
            raise CryptoError("classical seed must be 32 bytes")
        if type(pqc_seed) is not bytes or len(pqc_seed) != 32:
            raise CryptoError("PQC seed must be 32 bytes")
        obj = cls.__new__(cls)
        obj._classical = Ed25519PrivateKey.from_private_bytes(classical_seed)
        obj._pqc = SB.pqc_key_from_seed(pqc_seed)
        obj._public = HybridPublicKey(
            obj._classical.public_key().public_bytes_raw(),
            obj._pqc.public_key().public_bytes_raw(),
        )
        return obj

    @property
    def public(self) -> HybridPublicKey:
        return self._public

    def __repr__(self) -> str:
        return "HybridKeyPair(<private material hidden>)"


def _canonical_payload(payload: Any) -> bytes:
    if not isinstance(payload, dict):
        raise CryptoError("statement payload must be a dict")
    return sats_canon.canonical_bytes(payload)


def sign_payload(
    keypair: HybridKeyPair,
    payload: dict[str, Any],
    *,
    era: int,
    suite_id: str = PRODUCTION_SUITE,
) -> dict[str, Any]:
    if not isinstance(keypair, HybridKeyPair):
        raise CryptoError("signer must be a HybridKeyPair")
    encoded = _canonical_payload(payload)
    bundle = SB.bundle_for(
        classical_key=keypair._classical,
        pqc_key=keypair._pqc,
        suite_id=suite_id,
        era=era,
        payload=encoded,
    )
    return {
        "payload": payload,
        "suite_id": suite_id,
        "era": era,
        "classical_signature": bundle.classical_sig.hex(),
        "pqc_signature": bundle.pqc_sig.hex(),
    }


def verify_signed_statement(
    statement: Any,
    public: HybridPublicKey,
    *,
    expected_suite: str = PRODUCTION_SUITE,
    expected_era: int,
) -> bool:
    """Fail-closed verification of a hybrid-signed canonical statement."""
    try:
        if not isinstance(statement, dict) or set(statement) != _STATEMENT_KEYS:
            return False
        if not isinstance(public, HybridPublicKey):
            return False
        if statement["suite_id"] != expected_suite:
            return False
        if (
            isinstance(expected_era, bool)
            or not isinstance(expected_era, int)
            or expected_era < 0
            or statement["era"] != expected_era
        ):
            return False
        payload = statement["payload"]
        if not isinstance(payload, dict):
            return False
        encoded = _canonical_payload(payload)
        classical_sig = bytes.fromhex(statement["classical_signature"])
        pqc_sig = bytes.fromhex(statement["pqc_signature"])
        if not classical_sig or not pqc_sig:
            return False
        if _mldsa is None:
            return False
        ed_pub = Ed25519PublicKey.from_public_bytes(public.classical)
        pqc_pub = _mldsa.MLDSA65PublicKey.from_public_bytes(public.pqc)
        bundle = SB.SignatureBundle(classical_sig, pqc_sig)
        return bool(
            bundle.verify(
                classical_public_key=ed_pub,
                pqc_public_key=pqc_pub,
                suite_id=expected_suite,
                era=expected_era,
                payload=encoded,
            )
        )
    except Exception:
        return False


def payload_digest(payload: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_payload(payload)).hexdigest()
