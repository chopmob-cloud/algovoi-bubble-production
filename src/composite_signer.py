# SPDX-License-Identifier: Apache-2.0
"""Composite hybrid signer facade for PKCS#11 and cloud KMS backends.

The broker sees one ``SignerProvider``. Internally the facade requires two
signing halves, one Ed25519 half and one ML-DSA-65 half, each supplied by a
backend (PKCS#11 token or cloud KMS). Private key material and provider session
handles never cross the half or facade boundary.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
import hashlib
from typing import Any, ClassVar, Protocol

import sats_canon
import sign_binding as SB
import production_common as PC
from signer_adapter import (
    SIGNER_ALGORITHM,
    KeyRef,
    SignerAdapterError,
    SignerProvider,
)


class SigningBackend(Protocol):
    """Low-level provider boundary implemented by PKCS#11 or KMS clients."""

    def capability(self, key_ref: KeyRef, role: str) -> bool:
        ...

    def health(self) -> bool:
        ...

    def public_bytes(self, key_ref: KeyRef) -> bytes:
        ...

    def sign(self, key_ref: KeyRef, message: bytes) -> bytes:
        ...


class SigningHalf(ABC):
    """One half of the hybrid signer; exposes public material and signatures only."""

    role: str

    @property
    @abstractmethod
    def key_ref(self) -> KeyRef:
        ...

    @property
    @abstractmethod
    def public_bytes(self) -> bytes:
        ...

    @abstractmethod
    def health(self) -> bool:
        ...

    @abstractmethod
    def sign(self, message: bytes) -> bytes:
        ...


class BackendSigningHalf(SigningHalf):
    """Signing half backed by a provider client; pins public bytes at construction."""

    expected_bytes: int = 0

    def __init__(self, backend: SigningBackend, key_ref: KeyRef) -> None:
        if not isinstance(key_ref, KeyRef):
            raise SignerAdapterError("half key_ref must be a KeyRef")
        if not hasattr(backend, "capability") or not hasattr(backend, "sign"):
            raise SignerAdapterError("half backend is not a signing backend")
        self._backend = backend
        self._ref = key_ref
        try:
            supported = backend.capability(key_ref, self.role)
        except Exception:
            raise SignerAdapterError("signing provider capability check failed") from None
        if supported is not True:
            raise SignerAdapterError("signing provider does not support the required half")
        try:
            raw = backend.public_bytes(key_ref)
        except Exception:
            raise SignerAdapterError("signing provider public key unavailable") from None
        if type(raw) is not bytes or len(raw) != self.expected_bytes:
            raise SignerAdapterError("signing provider public key has wrong length")
        self._public = raw

    @property
    def key_ref(self) -> KeyRef:
        return self._ref

    @property
    def public_bytes(self) -> bytes:
        return self._public

    def health(self) -> bool:
        try:
            return self._backend.health() is True
        except Exception:
            return False

    def sign(self, message: bytes) -> bytes:
        if type(message) is not bytes or not message:
            raise SignerAdapterError("half signing message must be non-empty bytes")
        try:
            sig = self._backend.sign(self._ref, message)
        except Exception:
            raise SignerAdapterError("signing provider unavailable") from None
        if type(sig) is not bytes or not sig:
            raise SignerAdapterError("signing provider returned no signature")
        return sig

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(<provider hidden>)"


class PKCS11SigningHalf(BackendSigningHalf):
    """PKCS#11 token half; Ed25519 classical or ML-DSA-65 PQC when supported."""

    def __init__(
        self,
        backend: SigningBackend,
        key_ref: KeyRef,
        *,
        role: str = "classical",
    ) -> None:
        if role not in ("classical", "pqc"):
            raise SignerAdapterError("PKCS#11 half role must be classical or pqc")
        self.role = role
        self.expected_bytes = 32 if role == "classical" else 1952
        super().__init__(backend, key_ref)


class KmsSigningHalf(BackendSigningHalf):
    """Cloud KMS half; Ed25519 classical or ML-DSA-65 PQC when supported."""

    def __init__(
        self,
        backend: SigningBackend,
        key_ref: KeyRef,
        *,
        role: str = "pqc",
    ) -> None:
        if role not in ("classical", "pqc"):
            raise SignerAdapterError("KMS half role must be classical or pqc")
        self.role = role
        self.expected_bytes = 32 if role == "classical" else 1952
        super().__init__(backend, key_ref)


class CompositeHybridSigner(SignerProvider):
    """Two-half hybrid signer over selectable PKCS#11/KMS backends."""

    algorithm_id = SIGNER_ALGORITHM

    def __init__(
        self,
        key_id: str,
        classical: SigningHalf,
        pqc: SigningHalf,
        *,
        key_version: str = "1",
    ) -> None:
        self._ref = KeyRef(key_id, key_version)
        if not isinstance(classical, SigningHalf) or not isinstance(pqc, SigningHalf):
            raise SignerAdapterError("both halves must be SigningHalf instances")
        if getattr(classical, "role", None) != "classical":
            raise SignerAdapterError("classical half has the wrong role")
        if getattr(pqc, "role", None) != "pqc":
            raise SignerAdapterError("PQC half has the wrong role")
        try:
            public = PC.HybridPublicKey(classical.public_bytes, pqc.public_bytes)
        except Exception:
            raise SignerAdapterError("hybrid public key is invalid") from None
        if public.classical == public.pqc:
            raise SignerAdapterError("classical and PQC halves must use distinct keys")
        self._classical = classical
        self._pqc = pqc
        self._public = public

    @property
    def key_id(self) -> str:
        return self._ref.key_id

    @property
    def key_ref(self) -> KeyRef:
        return self._ref

    @property
    def public(self) -> PC.HybridPublicKey:
        return self._public

    def health(self) -> bool:
        try:
            return self._classical.health() is True and self._pqc.health() is True
        except Exception:
            return False

    def sign(self, message: bytes) -> dict[str, Any]:
        if type(message) is not bytes or not message:
            raise SignerAdapterError("message must be non-empty bytes")
        if not self.health():
            raise SignerAdapterError("sign provider unavailable")
        payload = {"message_hex": message.hex()}
        try:
            encoded = sats_canon.canonical_bytes(payload)
            context = SB.context_string(suite_id=PC.PRODUCTION_SUITE, era=0).encode()
            signed_message = context + hashlib.sha256(encoded).digest()
            classical_sig = self._classical.sign(signed_message)
            pqc_sig = self._pqc.sign(signed_message)
        except Exception:
            raise SignerAdapterError("signing provider unavailable") from None
        statement = {
            "payload": payload,
            "suite_id": PC.PRODUCTION_SUITE,
            "era": 0,
            "classical_signature": classical_sig.hex(),
            "pqc_signature": pqc_sig.hex(),
        }
        if not PC.verify_signed_statement(statement, self._public, expected_era=0):
            raise SignerAdapterError("signer returned invalid statement")
        return statement

    def __repr__(self) -> str:
        return "CompositeHybridSigner(<provider handles and private material hidden>)"
