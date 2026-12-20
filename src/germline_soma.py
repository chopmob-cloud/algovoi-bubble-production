# SPDX-License-Identifier: Apache-2.0
"""Germline/soma split: governance custody is independent of operational roots.

The germline key signs rotation approvals and can force a new operational
lineage. It has no derivation path to the soma root or any era key. The soma
is the working 32-byte root consumed by unchanged ``bubble_life.key_at``.

Honest limits:
- This is software custody. A caller with access to the germline private key
  can deny service or approve a malicious rotation unless a threshold ceremony
  holds it; the test fixtures use one in-memory key pair.
- A soma compromise exposes every era derivable from that soma root until the
  germline-approved rotation is applied. Old ciphertext remains readable with
  the old root unless re-sealed.
- This module does not change I9 destruction, the seal format or the ERA KDF.
  A rotation approval is additive policy authority, not destruction authority.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import re
import secrets
from typing import Any

import bubble_life as BL
from production_common import (
    PRODUCTION_SUITE,
    CryptoError,
    HybridKeyPair,
    HybridPublicKey,
    payload_digest,
    sign_payload,
    verify_signed_statement,
)

SCHEMA = "bubble-germline-soma-v1"
ROOT_BYTES = 32
MAX_REASON_LEN = 256
ROTATION_TYPE = "germline-soma-rotation-v1"
VETO_TYPE = "germline-soma-veto-v1"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")


class GermlineSomaError(ValueError):
    """Base error for the germline/soma overlay."""


class RotationError(GermlineSomaError):
    """Raised when a rotation approval is invalid for this soma state."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _commitment(root: bytes) -> str:
    return hashlib.sha256(root).hexdigest()


def _require_root(value: Any, *, name: str = "soma root") -> bytes:
    if not isinstance(value, bytes) or len(value) != ROOT_BYTES:
        raise GermlineSomaError(f"{name} must be exactly 32 bytes")
    return value


@dataclass(frozen=True)
class SomaState:
    root: bytes = field(repr=False)
    generation: int = 0
    era: int = 1

    def __post_init__(self) -> None:
        _require_root(self.root)
        if not _is_int(self.generation) or self.generation < 0:
            raise GermlineSomaError("generation must be a non-negative int")
        if not _is_int(self.era) or self.era < 1:
            raise GermlineSomaError("era must be an integer >= 1")

    @property
    def commitment(self) -> str:
        return _commitment(self.root)

    def era_key(self, era: int | None = None) -> bytes:
        target = self.era if era is None else era
        if not _is_int(target) or target < 1:
            raise GermlineSomaError("era must be an integer >= 1")
        return BL.key_at(self.root, target)


class GermlineAuthority:
    """Signing authority only; deliberately exposes no root or era key."""

    def __init__(self, keypair: HybridKeyPair | None = None) -> None:
        self._keypair = keypair if keypair is not None else HybridKeyPair.generate()

    @property
    def public(self) -> HybridPublicKey:
        return self._keypair.public

    def __repr__(self) -> str:
        return "GermlineAuthority(<governance key hidden>)"


def create_germline(keypair: HybridKeyPair | None = None) -> GermlineAuthority:
    return GermlineAuthority(keypair)


def create_soma_root() -> bytes:
    return secrets.token_bytes(ROOT_BYTES)


def create_soma(
    root: bytes | None = None,
    *,
    era: int = 1,
    generation: int = 0,
) -> SomaState:
    if root is None:
        root = create_soma_root()
    return SomaState(root=root, generation=generation, era=era)


def approve_rotation(
    germline: GermlineAuthority,
    soma: SomaState,
    new_soma_root: bytes,
    *,
    reason: str,
) -> dict[str, Any]:
    if not isinstance(germline, GermlineAuthority):
        raise GermlineSomaError("germline must be a GermlineAuthority")
    if not isinstance(soma, SomaState):
        raise GermlineSomaError("soma must be a SomaState")
    new_root = _require_root(new_soma_root, name="new soma root")
    if not isinstance(reason, str) or not reason.strip() or len(reason) > MAX_REASON_LEN:
        raise GermlineSomaError("reason must be a non-empty bounded string")
    payload = {
        "schema": SCHEMA,
        "type": ROTATION_TYPE,
        "generation": soma.generation + 1,
        "old_commitment": soma.commitment,
        "new_commitment": _commitment(new_root),
        "old_era": soma.era,
        "new_era": soma.era + 1,
        "reason": reason,
    }
    return sign_payload(
        germline._keypair,
        payload,
        era=soma.era,
        suite_id=PRODUCTION_SUITE,
    )


def apply_rotation(
    soma: SomaState,
    approval: dict[str, Any],
    new_soma_root: bytes,
    germline_public: HybridPublicKey,
    *,
    expected_type: str = ROTATION_TYPE,
) -> SomaState:
    if not isinstance(soma, SomaState):
        raise RotationError("soma must be a SomaState")
    if expected_type != ROTATION_TYPE:
        raise RotationError("unsupported approval type")
    if not isinstance(germline_public, HybridPublicKey):
        raise RotationError("germline public key is required")
    new_root = _require_root(new_soma_root, name="new soma root")
    if not verify_signed_statement(
        approval,
        germline_public,
        expected_suite=PRODUCTION_SUITE,
        expected_era=soma.era,
    ):
        raise RotationError("rotation approval signature is invalid")
    payload = approval["payload"]
    try:
        if payload.get("schema") != SCHEMA or payload.get("type") != ROTATION_TYPE:
            raise RotationError("wrong approval schema or type")
        if payload.get("generation") != soma.generation + 1:
            raise RotationError("rotation generation is not the next generation")
        if payload.get("old_commitment") != soma.commitment:
            raise RotationError("rotation approval names a different old soma")
        if payload.get("new_commitment") != _commitment(new_root):
            raise RotationError("new soma root does not match approved commitment")
        if payload.get("old_era") != soma.era or payload.get("new_era") != soma.era + 1:
            raise RotationError("rotation era transition is invalid")
        reason = payload.get("reason")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > MAX_REASON_LEN:
            raise RotationError("rotation reason is invalid")
    except RotationError:
        raise
    except Exception as exc:
        raise RotationError("malformed rotation approval payload") from exc
    return SomaState(root=new_root, generation=soma.generation + 1, era=soma.era + 1)


def approval_digest(approval: dict[str, Any]) -> str:
    return payload_digest(approval["payload"])


def sign_veto(
    germline: GermlineAuthority,
    *,
    action_digest: str,
    era: int,
    reason: str,
) -> dict[str, Any]:
    """Sign a governance veto over one action digest; callers must enforce it."""
    if not isinstance(germline, GermlineAuthority):
        raise GermlineSomaError("germline must be a GermlineAuthority")
    if not isinstance(action_digest, str) or not _HEX64_RE.match(action_digest):
        raise GermlineSomaError("action_digest must be 64 lowercase hex characters")
    if not _is_int(era) or era < 1:
        raise GermlineSomaError("era must be an integer >= 1")
    if not isinstance(reason, str) or not reason.strip() or len(reason) > MAX_REASON_LEN:
        raise GermlineSomaError("reason must be a non-empty bounded string")
    payload = {
        "schema": SCHEMA,
        "type": VETO_TYPE,
        "action_digest": action_digest,
        "era": era,
        "reason": reason,
    }
    return sign_payload(
        germline._keypair,
        payload,
        era=era,
        suite_id=PRODUCTION_SUITE,
    )


def verify_veto(
    statement: Any,
    germline_public: HybridPublicKey,
    *,
    expected_action_digest: str | None = None,
    expected_era: int | None = None,
) -> bool:
    try:
        if not isinstance(statement, dict):
            return False
        payload = statement.get("payload")
        if not isinstance(payload, dict):
            return False
        if set(payload) != {"schema", "type", "action_digest", "era", "reason"}:
            return False
        if payload.get("schema") != SCHEMA or payload.get("type") != VETO_TYPE:
            return False
        action_digest = payload.get("action_digest")
        era = payload.get("era")
        reason = payload.get("reason")
        if not isinstance(action_digest, str) or not _HEX64_RE.match(action_digest):
            return False
        if not _is_int(era) or era < 1:
            return False
        if not isinstance(reason, str) or not reason.strip() or len(reason) > MAX_REASON_LEN:
            return False
        if expected_action_digest is not None:
            if (
                not isinstance(expected_action_digest, str)
                or action_digest != expected_action_digest
            ):
                return False
        if expected_era is not None:
            if not _is_int(expected_era) or era != expected_era:
                return False
        return verify_signed_statement(
            statement,
            germline_public,
            expected_suite=PRODUCTION_SUITE,
            expected_era=era,
        )
    except Exception:
        return False
