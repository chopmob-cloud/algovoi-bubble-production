# SPDX-License-Identifier: Apache-2.0
"""Phase 3 resumable rotation re-seal with verify-before-retire.

The old root and new root remain in memory only through the frozen
``era_custody`` split/reconstruct helpers. Persisted state contains plans,
commitments and ciphertexts, never root material. Old shares are retired
logically, not physically destroyed.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
import re
import threading
from typing import Any

import era_custody as EC
import era_vault as EV
import germline_soma as GS
from production_common import (
    HybridKeyPair,
    HybridPublicKey,
    fsync_directory,
    sign_payload,
    verify_signed_statement,
)

STATE_SCHEMA = "bubble-production-rotation-state-v1"
REVOCATION_SCHEMA = "bubble-production-revocation-v1"
REVOCATION_OWNER_TYPE = "revocation-owner"
REVOCATION_QUORUM_TYPE = "revocation-quorum"
_HEX_RE = "0123456789abcdef"
_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}\Z")


def _require_bounded_text(value: Any, name: str, max_length: int = 256) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > max_length
        or any(ord(ch) < 32 for ch in value)
    ):
        raise RotationError(f"{name} must be bounded non-empty text")
    return value


@dataclass(frozen=True)
class RevocationPolicy:
    """Owner key plus the distinct quorum signers allowed to authorise revocation."""

    owner_public: HybridPublicKey
    quorum_publics: dict[str, HybridPublicKey]
    quorum_threshold: int

    def __post_init__(self) -> None:
        if not isinstance(self.owner_public, HybridPublicKey):
            raise RotationError("revocation owner_public must be a HybridPublicKey")
        if not isinstance(self.quorum_publics, dict) or not self.quorum_publics:
            raise RotationError("revocation quorum_publics must be a non-empty map")
        for key_id, public in self.quorum_publics.items():
            if not isinstance(key_id, str) or not _TOKEN_RE.match(key_id):
                raise RotationError("revocation quorum signer id is invalid")
            if not isinstance(public, HybridPublicKey):
                raise RotationError("revocation quorum public key is invalid")
        if (
            not _is_int(self.quorum_threshold)
            or self.quorum_threshold < 1
            or self.quorum_threshold > len(self.quorum_publics)
        ):
            raise RotationError("revocation quorum threshold is invalid")
        public_values = [repr(public) for public in self.quorum_publics.values()]
        if len(set(public_values)) != len(public_values):
            raise RotationError("revocation quorum public keys must be distinct")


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


def _revocation_payload(
    plan: RotationPlan,
    *,
    statement_type: str,
    reason: str,
    signer_id: str | None = None,
) -> dict[str, Any]:
    if not isinstance(plan, RotationPlan):
        raise RotationError("plan must be a RotationPlan")
    if plan.mode != "revocation":
        raise RotationError("revocation authorization requires a revocation plan")
    _require_bounded_text(reason, "reason")
    payload: dict[str, Any] = {
        "schema": REVOCATION_SCHEMA,
        "type": statement_type,
        "action_digest": plan.action_digest,
        "old_commitment": plan.old_commitment,
        "new_commitment": plan.new_commitment,
        "mode": "revocation",
        "reason": reason,
    }
    if signer_id is not None:
        if not isinstance(signer_id, str) or not _TOKEN_RE.match(signer_id):
            raise RotationError("revocation signer_id is invalid")
        payload["signer_id"] = signer_id
    return payload


def sign_owner_authorization(
    owner_keypair: HybridKeyPair, plan: RotationPlan, *, reason: str
) -> dict[str, Any]:
    if not isinstance(owner_keypair, HybridKeyPair):
        raise RotationError("owner signer must be a HybridKeyPair")
    return sign_payload(
        owner_keypair,
        _revocation_payload(
            plan, statement_type=REVOCATION_OWNER_TYPE, reason=reason
        ),
        era=0,
    )


def sign_quorum_authorization(
    quorum_keypair: HybridKeyPair,
    plan: RotationPlan,
    *,
    signer_id: str,
    reason: str,
) -> dict[str, Any]:
    if not isinstance(quorum_keypair, HybridKeyPair):
        raise RotationError("quorum signer must be a HybridKeyPair")
    return sign_payload(
        quorum_keypair,
        _revocation_payload(
            plan,
            statement_type=REVOCATION_QUORUM_TYPE,
            reason=reason,
            signer_id=signer_id,
        ),
        era=0,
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
        revocation_policy: RevocationPolicy | None = None,
        state_path: str | os.PathLike[str],
        new_vault_path: str | os.PathLike[str] | None = None,
    ) -> None:
        if not isinstance(plan, RotationPlan):
            raise RotationError("plan must be a RotationPlan")
        if not isinstance(germline_public, HybridPublicKey):
            raise RotationError("germline_public is required")
        if revocation_policy is not None and not isinstance(
            revocation_policy, RevocationPolicy
        ):
            raise RotationError("revocation_policy must be a RevocationPolicy")
        self._plan = plan
        self._old_shards = list(old_shards)
        self._old_metadata = old_metadata
        self._new_shards = list(new_shards)
        self._new_metadata = new_metadata
        self._germline_public = germline_public
        self._revocation_policy = revocation_policy
        self._state_path = Path(state_path)
        self._new_vault_path = (
            Path(new_vault_path)
            if new_vault_path is not None
            else self._state_path.with_name(self._state_path.name + ".vault")
        )
        self._lock = threading.RLock()
        self._state_mac_ok = True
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
            "expected_items": [],
            "expected_mac": "",
            "finalized": False,
            "retired": False,
        }

    def _expected_mac(self, expected_items: list[str]) -> str:
        key = hashlib.sha256(
            b"bubble-production-rotation-expected-v1|"
            + b"|".join(bytes(shard) for shard in self._new_shards)
        ).digest()
        payload = json.dumps(
            {
                "plan_id": self._plan.action_digest,
                "expected_items": sorted(expected_items),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(key, payload, hashlib.sha256).hexdigest()

    def _load(self) -> dict[str, Any]:
        if not self._state_path.exists():
            return self._initial_state()
        try:
            raw = json.loads(self._state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RotationError("rotation state is unreadable") from exc
        expected = set(self._initial_state())
        raw_keys = set(raw) if isinstance(raw, dict) else set()
        if raw_keys == expected - {"expected_items", "expected_mac"}:
            raw["expected_items"] = []
            raw["expected_mac"] = ""
            raw_keys = expected
        elif raw_keys == expected - {"expected_mac"}:
            raw["expected_items"] = []
            raw["expected_mac"] = ""
            raw_keys = expected
        if (
            not isinstance(raw, dict)
            or raw_keys != expected
            or raw.get("schema") != STATE_SCHEMA
            or raw.get("plan_id") != self._plan.action_digest
            or raw.get("old_commitment") != self._plan.old_commitment
            or raw.get("new_commitment") != self._plan.new_commitment
            or not isinstance(raw.get("items"), dict)
            or not isinstance(raw.get("expected_items"), list)
            or any(not isinstance(item, str) for item in raw["expected_items"])
            or len(set(raw["expected_items"])) != len(raw["expected_items"])
            or not isinstance(raw.get("expected_mac"), str)
            or not isinstance(raw.get("finalized"), bool)
            or not isinstance(raw.get("retired"), bool)
        ):
            raise RotationError("rotation state is malformed or for another plan")
        if raw["expected_items"] or raw["expected_mac"]:
            if raw["expected_mac"] != self._expected_mac(raw["expected_items"]):
                self._state_mac_ok = False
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
        state["expected_mac"] = self._expected_mac(state["expected_items"])
        self._state_mac_ok = True
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        temp = self._state_path.with_name(self._state_path.name + ".tmp")
        data = json.dumps(state, sort_keys=True, separators=(",", ":")).encode("utf-8")
        with open(temp, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, self._state_path)
        fsync_directory(self._state_path.parent)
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
            expected_items = sorted(data)
            for item_id in expected_items:
                entry = data[item_id]
                if (
                    not isinstance(entry, dict)
                    or set(entry) != {"old_blob", "habitat"}
                    or not isinstance(entry["old_blob"], bytes)
                    or not isinstance(entry["habitat"], bytes)
                ):
                    raise RotationError("rotation item is malformed")
            merged_expected = sorted(
                set(self._state["expected_items"]) | set(expected_items)
            )
            if merged_expected != self._state["expected_items"]:
                self._state["expected_items"] = merged_expected
                self._save(self._state)
            done: list[str] = []
            for item_id in expected_items:
                if len(done) >= batch_size:
                    break
                if item_id in self._state["items"]:
                    continue
                entry = data[item_id]
                try:
                    plaintext = EC.open_with_shares(
                        entry["old_blob"],
                        shards=self._old_shards,
                        metadata=self._old_metadata,
                        era=self._plan.old_soma.era,
                        habitat=entry["habitat"],
                    )
                    new_blob = EV.seal_with_shares(
                        plaintext,
                        store_path=self._new_vault_path,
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
            if not self._state_mac_ok:
                raise RotationError("rotation expected item set is unauthenticated")
            items = self._state["items"]
            if not items:
                raise RotationError("no re-sealed items to verify")
            expected_items = set(self._state["expected_items"])
            if not expected_items or expected_items != set(items):
                raise RotationError("rotation item set is incomplete or unexpected")
            for entry in items.values():
                try:
                    old_plain = EC.open_with_shares(
                        bytes.fromhex(entry["old_blob"]),
                        shards=self._old_shards,
                        metadata=self._old_metadata,
                        era=self._plan.old_soma.era,
                        habitat=bytes.fromhex(entry["habitat"]),
                    )
                    new_plain = EV.open_with_shares(
                        bytes.fromhex(entry["new_blob"]),
                        store_path=self._new_vault_path,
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

    def _verify_revocation_statement(
        self,
        statement: Any,
        public: HybridPublicKey,
        *,
        statement_type: str,
        signer_id: str | None = None,
    ) -> bool:
        if not verify_signed_statement(statement, public, expected_era=0):
            return False
        payload = statement["payload"]
        expected_keys = {
            "schema",
            "type",
            "action_digest",
            "old_commitment",
            "new_commitment",
            "mode",
            "reason",
        }
        if signer_id is not None:
            expected_keys.add("signer_id")
        if set(payload) != expected_keys:
            return False
        return (
            payload["schema"] == REVOCATION_SCHEMA
            and payload["type"] == statement_type
            and payload["action_digest"] == self._plan.action_digest
            and payload["old_commitment"] == self._plan.old_commitment
            and payload["new_commitment"] == self._plan.new_commitment
            and payload["mode"] == "revocation"
            and (
                signer_id is None
                or payload.get("signer_id") == signer_id
            )
        )

    def _check_revocation_authorization(
        self,
        owner_authorization: Any,
        quorum_authorizations: Any,
    ) -> None:
        policy = self._revocation_policy
        if policy is None:
            raise RotationError("revocation policy is not configured")
        if not self._verify_revocation_statement(
            owner_authorization,
            policy.owner_public,
            statement_type=REVOCATION_OWNER_TYPE,
        ):
            raise RotationError("revocation owner authorization is invalid")
        if not isinstance(quorum_authorizations, (list, tuple)):
            raise RotationError("revocation quorum authorizations must be a sequence")
        seen: set[str] = set()
        for statement in quorum_authorizations:
            payload = statement.get("payload") if isinstance(statement, dict) else None
            signer_id = payload.get("signer_id") if isinstance(payload, dict) else None
            if not isinstance(signer_id, str) or signer_id not in policy.quorum_publics:
                raise RotationError("revocation quorum authorization signer is invalid")
            if signer_id in seen:
                raise RotationError("revocation quorum authorization duplicates a signer")
            if not self._verify_revocation_statement(
                statement,
                policy.quorum_publics[signer_id],
                statement_type=REVOCATION_QUORUM_TYPE,
                signer_id=signer_id,
            ):
                raise RotationError("revocation quorum authorization is invalid")
            seen.add(signer_id)
        if len(seen) < policy.quorum_threshold:
            raise RotationError("revocation quorum authorization threshold not met")

    def _check_vetoes(
        self,
        vetoes: list[dict[str, Any]] | tuple[dict[str, Any], ...],
        *,
        owner_authorization: Any = None,
        quorum_authorizations: Any = (),
        owner_approval: bool = False,
        revocation_quorum: bool = False,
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
            if owner_approval or revocation_quorum:
                raise RotationError(
                    "revocation requires signed owner and quorum proof, "
                    "not caller booleans"
                )
            if owner_authorization is None:
                raise RotationError("revocation requires signed owner authorization")
            if not quorum_authorizations:
                raise RotationError(
                    "revocation requires signed quorum authorizations"
                )
            self._check_revocation_authorization(
                owner_authorization, quorum_authorizations
            )
            return
        if valid_vetoes:
            raise RotationError("rotation vetoed by governance")

    def finalize(
        self,
        *,
        vetoes: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        owner_authorization: Any = None,
        quorum_authorizations: Any = (),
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
                owner_authorization=owner_authorization,
                quorum_authorizations=quorum_authorizations,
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
