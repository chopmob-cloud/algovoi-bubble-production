# SPDX-License-Identifier: Apache-2.0
"""Phase 3 resumable rotation re-seal with verify-before-retire.

The old root and new root remain in memory only through the frozen
``era_custody`` split/reconstruct helpers. Persisted state contains plans,
commitments and ciphertexts, never root material. Old shares are retired
logically, not physically destroyed.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
import threading
from typing import Any

import era_custody as EC
import germline_soma as GS
from production_common import HybridPublicKey

STATE_SCHEMA = "bubble-production-rotation-state-v1"
_HEX_RE = "0123456789abcdef"


class RotationError(ValueError):
    """Raised when a rotation plan, state or verification is refused."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) % 2 == 0
        and all(ch in _HEX_RE for ch in value)
    )


@dataclass(frozen=True)
class RotationPlan:
    old_soma: GS.SomaState
    new_root: bytes = field(repr=False)
    approval: dict[str, Any]
    mode: str
    action_digest: str

    @property
    def old_commitment(self) -> str:
        return (self.old_soma).commitment

    @property
    def new_commitment(self) -> str:
        return hashlib.sha256(self.new_root).hexdigest()

    def __repr__(self) -> str:
        return (
            f"RotationPlan(mode={self.mode!r}, old_era={self.old_soma.era!r}, "
            "new_root=<redacted>)"
        )


def plan_rotation(
    old_soma: GS.SomaState,
    new_root: bytes,
    germline: GS.GermlineAuthority,
    *,
    reason: str,
    mode: str = "routine",
) -> RotationPlan:
    if not isinstance(old_soma, GS.SomaState):
        raise RotationError("old_soma must be a SomaState")
    if not isinstance(new_root, bytes) or len(new_root) != 32:
        raise RotationError("new_root must be exactly 32 bytes")
    if not isinstance(germline, GS.GermlineAuthority):
        raise RotationError("germline must be a GermlineAuthority")
    if mode not in ("routine", "revocation"):
        raise RotationError("mode must be routine or revocation")
    try:
        approval = GS.approve_rotation(
            germline, old_soma, new_root, reason=reason
        )
    except GS.GermlineSomaError as exc:
        raise RotationError(str(exc)) from exc
    return RotationPlan(
        old_soma=old_soma,
        new_root=new_root,
        approval=approval,
        mode=mode,
        action_digest=GS.approval_digest(approval),
    )


class RotationManager:
    """Resumable per-item re-seal with mandatory verification before retire."""

    def __init__(
        self,
        plan: RotationPlan,
        *,
        old_shards: list[bytes],
        old_metadata: dict[str, Any],
        new_shards: list[bytes],
        new_metadata: dict[str, Any],
        germline_public: HybridPublicKey,
        state_path: str | os.PathLike[str],
    ) -> None:
        if not isinstance(plan, RotationPlan):
            raise RotationError("plan must be a RotationPlan")
        if not isinstance(germline_public, HybridPublicKey):
            raise RotationError("germline_public is required")
        self._plan = plan
        self._old_shards = list(old_shards)
        self._old_metadata = old_metadata
        self._new_shards = list(new_shards)
        self._new_metadata = new_metadata
        self._germline_public = germline_public
        self._state_path = Path(state_path)
        self._lock = threading.RLock()
        self._state = self._load()

    def __repr__(self) -> str:
        return "RotationManager(<roots hidden>)"

    def _initial_state(self) -> dict[str, Any]:
        return {
            "schema": STATE_SCHEMA,
            "plan_id": self._plan.action_digest,
            "old_commitment": self._plan.old_commitment,
            "new_commitment": self._plan.new_commitment,
            "items": {},
            "finalized": False,
            "retired": False,
        }

    def _load(self) -> dict[str, Any]:
        if not self._state_path.exists():
            return self._initial_state()
        try:
            raw = json.loads(self._state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RotationError("rotation state is unreadable") from exc
        expected = set(self._initial_state())
        if (
            not isinstance(raw, dict)
            or set(raw) != expected
            or raw.get("schema") != STATE_SCHEMA
            or raw.get("plan_id") != self._plan.action_digest
            or raw.get("old_commitment") != self._plan.old_commitment
            or raw.get("new_commitment") != self._plan.new_commitment
            or not isinstance(raw.get("items"), dict)
            or not isinstance(raw.get("finalized"), bool)
            or not isinstance(raw.get("retired"), bool)
        ):
            raise RotationError("rotation state is malformed or for another plan")
        for item_id, entry in raw["items"].items():
            if (
                not isinstance(item_id, str)
                or not isinstance(entry, dict)
                or set(entry) != {"old_blob", "new_blob", "habitat"}
                or not _is_hex(entry["old_blob"])
                or not _is_hex(entry["new_blob"])
                or not _is_hex(entry["habitat"])
            ):
                raise RotationError("rotation state item is malformed")
        return raw

    def _save(self, state: dict[str, Any]) -> None:
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        temp = self._state_path.with_name(self._state_path.name + ".tmp")
        data = json.dumps(state, sort_keys=True, separators=(",", ":")).encode("utf-8")
        with open(temp, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, self._state_path)
        try:
            os.chmod(self._state_path, 0o600)
        except OSError:
            pass

    def reseal_batch(self, data: dict[str, Any], *, batch_size: int = 1) -> list[str]:
        if not isinstance(data, dict):
            raise RotationError("data must be a mapping")
        if not _is_int(batch_size) or batch_size < 1:
            raise RotationError("batch_size must be a positive int")
        with self._lock:
            if self._state["finalized"]:
                raise RotationError("rotation is already finalized")
            if self._state["retired"]:
                raise RotationError("rotation is already retired")
            done: list[str] = []
            for item_id in sorted(data):
                if len(done) >= batch_size:
                    break
                if item_id in self._state["items"]:
                    continue
                entry = data[item_id]
                if (
                    not isinstance(entry, dict)
                    or set(entry) != {"old_blob", "habitat"}
                    or not isinstance(entry["old_blob"], bytes)
                    or not isinstance(entry["habitat"], bytes)
                ):
                    raise RotationError("rotation item is malformed")
                try:
                    plaintext = EC.open_with_shares(
                        entry["old_blob"],
                        shards=self._old_shards,
                        metadata=self._old_metadata,
                        era=self._plan.old_soma.era,
                        habitat=entry["habitat"],
                    )
                    new_blob = EC.seal_with_shares(
                        plaintext,
                        shards=self._new_shards,
                        metadata=self._new_metadata,
                        era=self._plan.old_soma.era + 1,
                        habitat=entry["habitat"],
                    )
                except Exception as exc:
                    raise RotationError("rotation re-seal failed") from exc
                self._state["items"][item_id] = {
                    "old_blob": entry["old_blob"].hex(),
                    "new_blob": new_blob.hex(),
                    "habitat": entry["habitat"].hex(),
                }
                self._save(self._state)
                done.append(item_id)
            return done

    def verify_reseal(self) -> dict[str, int]:
        with self._lock:
            items = self._state["items"]
            if not items:
                raise RotationError("no re-sealed items to verify")
            for entry in items.values():
                try:
                    old_plain = EC.open_with_shares(
                        bytes.fromhex(entry["old_blob"]),
                        shards=self._old_shards,
                        metadata=self._old_metadata,
                        era=self._plan.old_soma.era,
                        habitat=bytes.fromhex(entry["habitat"]),
                    )
                    new_plain = EC.open_with_shares(
                        bytes.fromhex(entry["new_blob"]),
                        shards=self._new_shards,
                        metadata=self._new_metadata,
                        era=self._plan.old_soma.era + 1,
                        habitat=bytes.fromhex(entry["habitat"]),
                    )
                except Exception as exc:
                    raise RotationError("rotation verification failed") from exc
                if old_plain != new_plain:
                    raise RotationError("rotation plaintext mismatch")
            return {"verified": len(items)}

    def _check_vetoes(
        self,
        vetoes: list[dict[str, Any]] | tuple[dict[str, Any], ...],
        *,
        owner_approval: bool,
        revocation_quorum: bool,
    ) -> None:
        valid_vetoes = 0
        for veto in vetoes:
            if not GS.verify_veto(
                veto,
                self._germline_public,
                expected_action_digest=self._plan.action_digest,
                expected_era=self._plan.old_soma.era,
            ):
                raise RotationError("veto signature or binding is invalid")
            valid_vetoes += 1
        if self._plan.mode == "revocation":
            if not owner_approval:
                raise RotationError("revocation requires owner approval")
            if not revocation_quorum:
                raise RotationError("revocation requires quorum authorization")
            return
        if valid_vetoes:
            raise RotationError("rotation vetoed by governance")

    def finalize(
        self,
        *,
        vetoes: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        owner_approval: bool = False,
        revocation_quorum: bool = False,
    ) -> GS.SomaState:
        with self._lock:
            if self._state["finalized"]:
                return GS.SomaState(
                    root=self._plan.new_root,
                    generation=self._plan.old_soma.generation + 1,
                    era=self._plan.old_soma.era + 1,
                )
            if self._state["retired"]:
                raise RotationError("rotation is already retired")
            if not self._state["items"]:
                raise RotationError("rotation has no re-sealed items")
            self._check_vetoes(
                vetoes,
                owner_approval=owner_approval,
                revocation_quorum=revocation_quorum,
            )
            self.verify_reseal()
            try:
                new_soma = GS.apply_rotation(
                    self._plan.old_soma,
                    self._plan.approval,
                    self._plan.new_root,
                    self._germline_public,
                )
            except GS.GermlineSomaError as exc:
                raise RotationError(str(exc)) from exc
            self._state["finalized"] = True
            self._save(self._state)
            return new_soma

    def retire_old_root(self) -> dict[str, Any]:
        with self._lock:
            if not self._state["finalized"]:
                raise RotationError("old root cannot be retired before finalize")
            self.verify_reseal()
            self._state["retired"] = True
            self._save(self._state)
            return {
                "retired": True,
                "old_shards_destroyed": False,
                "old_commitment": self._plan.old_commitment,
            }
