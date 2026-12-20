# SPDX-License-Identifier: Apache-2.0
"""Signer provider adapter contract for the production overlays.

An adapter holds or references a hybrid signing key and exposes only public
key material, an opaque key reference, a health check and a sign operation.
Private key material must never cross this boundary. The software adapter is
a reference fixture, not an HSM or custody claim.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
import re
from typing import Any, ClassVar

from production_common import HybridKeyPair, HybridPublicKey, sign_payload

SIGNER_ALGORITHM = "bubble-production-hybrid-v1"
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}\Z")
_KEY_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,31}\Z")


class SignerAdapterError(ValueError):
    """Raised when an adapter input or call violates the signer contract."""


@dataclass(frozen=True)
class KeyRef:
    """Opaque key identifier and version; carries no private material."""

    key_id: str
    version: str = "1"

    def __post_init__(self) -> None:
        if not isinstance(self.key_id, str) or not _KEY_ID_RE.match(self.key_id):
            raise SignerAdapterError("key_id must be a bounded token")
        if not isinstance(self.version, str) or not _KEY_VERSION_RE.match(
            self.version
        ):
            raise SignerAdapterError("key version must be a bounded token")


class SignerProvider(ABC):
    """Minimal boundary between the broker and a signing implementation."""

    algorithm_id: ClassVar[str] = SIGNER_ALGORITHM

    @property
    @abstractmethod
    def key_id(self) -> str:
        """Stable key identifier used in broker policy."""

    @property
    @abstractmethod
    def key_ref(self) -> KeyRef:
        """Opaque key reference; never private key bytes."""

    @property
    @abstractmethod
    def public(self) -> HybridPublicKey:
        """Hybrid public key used by callers to verify statements."""

    @abstractmethod
    def health(self) -> bool:
        """Return True only when the adapter is ready to sign."""

    @abstractmethod
    def sign(self, message: bytes) -> dict[str, Any]:
        """Return a hybrid-signed statement over message."""


class SoftwareSigner(SignerProvider):
    """Software signing-provider fixture; not an HSM or custody claim."""

    algorithm_id = SIGNER_ALGORITHM

    def __init__(
        self,
        key_id: str,
        keypair: HybridKeyPair,
        *,
        key_version: str = "1",
    ) -> None:
        self._ref = KeyRef(key_id, key_version)
        if not isinstance(keypair, HybridKeyPair):
            raise SignerAdapterError("signer keypair must be a HybridKeyPair")
        self._keypair = keypair

    @property
    def key_id(self) -> str:
        return self._ref.key_id

    @property
    def key_ref(self) -> KeyRef:
        return self._ref

    @property
    def public(self) -> HybridPublicKey:
        return self._keypair.public

    def health(self) -> bool:
        return True

    def sign(self, message: bytes) -> dict[str, Any]:
        if not isinstance(message, bytes) or not message:
            raise SignerAdapterError("message must be non-empty bytes")
        return sign_payload(self._keypair, {"message_hex": message.hex()}, era=0)

    def __repr__(self) -> str:
        return "SoftwareSigner(<private material hidden>)"
