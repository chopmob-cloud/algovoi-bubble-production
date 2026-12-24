# SPDX-License-Identifier: Apache-2.0
"""Complete ERA flow wired through the production overlays.

This module is the integration seam between the pinned Bubble v1.0.1 ERA
primitives (``era_destroy``, ``era_custody``, ``bubble_life``, ``era_kdf``,
``epoch_store`` and ``era_verify``) and the additive production overlays
(germline/soma, amphibious quorum, surfacing, and the fail-closed production
profile).

It demonstrates and tests one complete software-only flow:

profile gate -> threshold root split -> custodians and surfacing ->
amphibious quorum -> ERA key derivation and seal/open -> germline-approved
rotation -> new split and re-seal -> old/new domain separation -> ERA store
shred refusal with the disclosed shares-rederive limit.

Pass ``terminal_custodian`` to additionally exercise the custodian-bound
``TerminalEraVault`` path on the rotated era: seal/open, terminal destroy,
refusal after destroy, and refusal after restoring a pre-destroy store-index
backup. Without a real non-exportable custodian that path is a seam check, not
a hardware guarantee.

Honest limits:
- The profile and topology are declarations checked for consistency; they are
  not remote attestation or live filesystem/network probes.
- Software shares and in-memory keys are not hardware non-exportability.
  During reconstruction the root exists in process memory, and k colluding
  custodians or a compromised host can derive every era.
- Shredding the epoch store removes its stored copy and refuses normal opens;
  it does not wipe a copied key or ciphertext, and shares still rederive.
- Old ciphertext remains readable with the old root until re-sealed.
- This does not change the pinned ERA KDF, seal format or I9 destruction path.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
from pathlib import Path
import tempfile
from typing import Any, Callable

import amphibious_quorum as AQ
import bubble_life as BL
import era_custody as EC
import era_destroy as ED
import era_kdf as EK
import era_vault as EVLT
import era_verify as EV
import epoch_store as ES
import germline_soma as GS
import production_profile as PP
import surfacing as SF


class EraFlowError(ValueError):
    """Raised when a complete ERA production flow or profile is refused."""


@dataclass(frozen=True)
class EraFlowReport:
    ok: bool
    checks: tuple[tuple[str, bool], ...]
    initial_generation: int
    rotated_generation: int
    initial_era: int
    rotated_era: int
    threshold: int
    shares: int
    profile_refusals: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checks": [{"name": name, "ok": ok} for name, ok in self.checks],
            "initial_generation": self.initial_generation,
            "rotated_generation": self.rotated_generation,
            "initial_era": self.initial_era,
            "rotated_era": self.rotated_era,
            "threshold": self.threshold,
            "shares": self.shares,
            "profile_refusals": list(self.profile_refusals),
        }


def _anchor(digest: str) -> dict[str, str]:
    return {"anchor_id": "flow-anchor", "digest": digest}


def _check(checks: list[tuple[str, bool]], name: str, condition: bool) -> None:
    checks.append((name, bool(condition)))


def _raises(
    exc_type: type[BaseException] | tuple[type[BaseException], ...],
    action: Callable[[], Any],
) -> bool:
    try:
        action()
    except exc_type:
        return True
    except Exception:
        return False
    return False


def _parse_profile(profile: Any) -> PP.ProductionProfile:
    try:
        return profile if isinstance(profile, PP.ProductionProfile) else PP.ProductionProfile.from_mapping(profile)
    except PP.ProductionPolicyError as exc:
        raise EraFlowError(f"production profile refused: {exc}") from exc


def _build_topology(
    profile: PP.ProductionProfile, split: dict[str, Any]
) -> dict[str, Any]:
    n = profile.threshold.n
    providers = [provider.id for provider in profile.providers]
    commitments = split["commitments"]
    shares = []
    for index in range(n):
        commitment = commitments[index]
        salt = hashlib.sha256(
            f"flow-salt-{index}-{commitment}".encode("utf-8")
        ).hexdigest()
        nonce = hashlib.sha256(
            f"flow-nonce-{index}-{commitment}".encode("utf-8")
        ).hexdigest()[:24]
        shares.append(
            {
                "share_id": f"s{index + 1}",
                "custodian_id": f"c{index + 1}",
                "domain": f"d{index + 1}",
                "host": f"h{index + 1}",
                "provider": providers[index % len(providers)],
                "unlock_factor_id": f"u{index + 1}",
                "envelope": {
                    "version": 1,
                    "kdf": "argon2id",
                    "kdf_floor": 19,
                    "kdf_ceiling": 21,
                    "salt": salt,
                    "nonce": nonce,
                },
            }
        )
    return {
        "schema": PP.TOPOLOGY_SCHEMA,
        "version": 1,
        "domain_aliases": {},
        "shares": shares,
    }


def _custodians(commitments: list[str]) -> list[tuple[SF.Custodian, Any]]:
    entries = []
    for index, commitment in enumerate(commitments):
        custodian, keypair = SF.register_custodian(
            f"c{index + 1}", f"d{index + 1}", commitment
        )
        entries.append((custodian, keypair))
    return entries


def _surface(entries: list[tuple[SF.Custodian, Any]], era: int) -> SF.SurfacingMonitor:
    monitor = SF.SurfacingMonitor(
        {custodian.custodian_id: custodian for custodian, _ in entries}
    )
    for custodian, keypair in entries:
        monitor.submit(
            SF.make_surfacing_record(custodian, keypair, era=era, counter=1),
            anchor=_anchor,
        )
    return monitor


def _quorum(
    *,
    action_digest: str,
    era: int,
    threshold: int,
    count: int,
    request_id: str,
    nonce: str,
) -> tuple[dict[str, Any], Any, bool, bool]:
    entries = []
    for index in range(count):
        phase = "water" if index % 2 == 0 else "air"
        approver, keypair = AQ.register_approver(
            f"ap{index + 1}", f"d{index + 1}", phase
        )
        entries.append((approver, keypair))
    registry = {approver.approver_id: approver for approver, _ in entries}
    request = AQ.create_request(
        request_id=request_id,
        action_digest=action_digest,
        era=era,
        nonce=nonce,
    )
    approvals = [
        AQ.sign_approval(approver, keypair, request)
        for approver, keypair in entries
    ]
    positive = AQ.evaluate_quorum(
        request,
        approvals,
        registry,
        threshold=threshold,
        min_domains=threshold,
    )
    water_entries = [
        (approver, keypair)
        for approver, keypair in entries
        if approver.phase == "water"
    ]
    water_registry = {
        approver.approver_id: approver for approver, _ in water_entries
    }
    water_approvals = [
        AQ.sign_approval(approver, keypair, request)
        for approver, keypair in water_entries
    ]
    negative = AQ.evaluate_quorum(
        request,
        water_approvals,
        water_registry,
        threshold=1,
        min_domains=1,
    )
    phases_bind = negative.ok is False and "missing_phase:air" in negative.reasons
    return request, registry, positive.ok, phases_bind


def run_era_flow(
    profile: Any,
    *,
    habitat: bytes = b"flow-habitat",
    payload: bytes = b"complete ERA production flow payload",
    era: int = 1,
    terminal_custodian: ED.EraDestroyCustodian | None = None,
) -> EraFlowReport:
    if not isinstance(habitat, (bytes, bytearray)) or not habitat:
        raise EraFlowError("habitat must be non-empty bytes")
    if not isinstance(payload, (bytes, bytearray)) or not payload:
        raise EraFlowError("payload must be non-empty bytes")
    habitat = bytes(habitat)
    payload = bytes(payload)
    parsed = _parse_profile(profile)
    if parsed.threshold.k < 2 or parsed.threshold.n < 2:
        raise EraFlowError("complete flow requires threshold and share count >= 2")
    if not isinstance(era, int) or isinstance(era, bool) or era < 1:
        raise EraFlowError("era must be an integer >= 1")
    if era > BL.MAX_EPOCH:
        raise EraFlowError("era exceeds supported maximum")

    vault_dir = None
    rotated_vault_dir = None
    terminal_dir = None
    try:
        checks: list[tuple[str, bool]] = []
        germline = GS.create_germline()
        soma = GS.create_soma(era=era)
        k = parsed.threshold.k
        n = parsed.threshold.n
        split = EC.split_root(soma.root, threshold=k, shares=n)
        topology = _build_topology(parsed, split)
        profile_report = PP.validate_production_profile(parsed, topology)
        if not profile_report.ok:
            raise EraFlowError(
                "production profile refused: " + ", ".join(profile_report.refusals)
            )
        _check(checks, "production_profile_ready", True)

        commitments = split["commitments"]
        shards = split["shards"]
        metadata = split["metadata"]
        _check(
            checks,
            "root_split_matches_metadata",
            split["k"] == k
            and split["n"] == n
            and len(shards) == n
            and len(commitments) == n
            and metadata["k"] == k
            and metadata["n"] == n
            and metadata["root_commitment"] == split["root_commitment"],
        )
        _check(
            checks,
            "below_threshold_refused",
            _raises(
                EC.CustodyValidationError,
                lambda: EC.reconstruct_root(shards[: k - 1], metadata=metadata),
            ),
        )
        tampered = bytearray(shards[0])
        tampered[-1] ^= 1
        _check(
            checks,
            "tampered_shard_refused",
            _raises(
                EC.CustodyValidationError,
                lambda: EC.reconstruct_root(
                    [bytes(tampered)] + list(shards[1:k]), metadata=metadata
                ),
            ),
        )
        reconstructed = EC.reconstruct_root(shards[:k], metadata=metadata)
        _check(checks, "reconstruct_matches_soma_root", bytes(reconstructed) == soma.root)

        kwargs = {
            "suite_id": "bubble-production-flow-v1",
            "era": era,
            "habitat_digest": hashlib.sha256(habitat).digest(),
            "mlkem_ct_digest": hashlib.sha256(b"flow-ct").digest(),
            "purpose": "era",
        }
        with EC.RootCustody(shards[:k], metadata=metadata) as custody:
            era_key = custody.key_at(era)
            _check(
                checks,
                "era_key_matches_soma_and_bubble_life",
                era_key == soma.era_key(era) == BL.key_at(soma.root, era),
            )
            derived = custody.derive_era_key(**kwargs)
            expected_derived = EK.derive_era_key(soma.root, **kwargs)
            altered = [
                {**kwargs, "suite_id": "other-suite"},
                {**kwargs, "era": era + 1},
                {**kwargs, "habitat_digest": hashlib.sha256(b"other-habitat").digest()},
                {**kwargs, "mlkem_ct_digest": hashlib.sha256(b"other-ct").digest()},
                {**kwargs, "purpose": "other-purpose"},
            ]
            _check(
                checks,
                "era_kdf_fields_bound",
                derived == expected_derived
                and all(custody.derive_era_key(**change) != derived for change in altered),
            )

        vault_dir = tempfile.TemporaryDirectory(prefix="bubble-era-flow-vault-")
        vault_store = vault_dir.name
        sealed = EVLT.seal_with_shares(
            payload,
            store_path=vault_store,
            shards=shards[:k],
            metadata=metadata,
            era=era,
            habitat=habitat,
        )
        opened = EVLT.open_with_shares(
            sealed,
            store_path=vault_store,
            shards=shards[:k],
            metadata=metadata,
            era=era,
            habitat=habitat,
        )
        _check(checks, "era_seal_open_round_trip", opened == payload)
        _check(
            checks,
            "wrong_era_and_habitat_refused",
            _raises(
                (BL.LifeError, EVLT.EraVaultError),
                lambda: EVLT.open_with_shares(
                    sealed,
                    store_path=vault_store,
                    shards=shards[:k],
                    metadata=metadata,
                    era=era + 1,
                    habitat=habitat,
                ),
            )
            and _raises(
                (BL.LifeError, EVLT.EraVaultError),
                lambda: EVLT.open_with_shares(
                    sealed,
                    store_path=vault_store,
                    shards=shards[:k],
                    metadata=metadata,
                    era=era,
                    habitat=b"wrong-habitat",
                ),
            ),
        )
        other = EC.split_root(GS.create_soma_root(), threshold=k, shares=n)
        _check(
            checks,
            "cross_root_open_refused",
            _raises(
                (BL.LifeError, EVLT.EraVaultError),
                lambda: EVLT.open_with_shares(
                    sealed,
                    store_path=vault_store,
                    shards=other["shards"][:k],
                    metadata=other["metadata"],
                    era=era,
                    habitat=habitat,
                ),
            ),
        )

        request, registry, quorum_ok, phases_bind = _quorum(
            action_digest=hashlib.sha256(payload).hexdigest(),
            era=era,
            threshold=k,
            count=n,
            request_id="flow-action",
            nonce="flow-action-nonce",
        )
        if not (quorum_ok and phases_bind):
            raise EraFlowError("action quorum refused")
        _check(
            checks,
            "quorum_requires_both_phases",
            quorum_ok and phases_bind and len(registry) == n,
        )

        entries = _custodians(commitments)
        monitor = _surface(entries, era)
        surfacing_report = monitor.evaluate(era=era)
        _check(
            checks,
            "surfacing_complete_for_era",
            surfacing_report.ok is True and surfacing_report.missing == (),
        )
        partial_entries = entries[:-1]
        partial_monitor = SF.SurfacingMonitor(
            {custodian.custodian_id: custodian for custodian, _ in entries}
        )
        for custodian, keypair in partial_entries:
            partial_monitor.submit(
                SF.make_surfacing_record(custodian, keypair, era=era, counter=1),
                anchor=_anchor,
            )
        partial_report = partial_monitor.evaluate(era=era)
        _check(
            checks,
            "missing_surfacing_quarantines_without_destroying",
            partial_report.ok is False
            and partial_report.missing == ("d" + str(n),)
            and partial_report.quarantined == partial_report.missing
            and partial_report.requires_rotation is True
            and partial_report.shares_destroyed is False
            and partial_report.destruction_independent is True
            and not hasattr(partial_monitor, "destroy"),
        )

        new_root = GS.create_soma_root()
        approval = GS.approve_rotation(
            germline, soma, new_root, reason="complete flow rotation"
        )
        _, _, rotation_quorum_ok, rotation_phases_bind = _quorum(
            action_digest=hashlib.sha256(b"rotation:" + new_root).hexdigest(),
            era=soma.era,
            threshold=k,
            count=n,
            request_id="flow-rotation",
            nonce="flow-rotation-nonce",
        )
        if not (rotation_quorum_ok and rotation_phases_bind):
            raise EraFlowError("rotation quorum refused")
        _check(
            checks,
            "rotation_requires_quorum",
            rotation_quorum_ok and rotation_phases_bind,
        )
        _check(
            checks,
            "rotation_approved_by_germline",
            _raises(
                GS.RotationError,
                lambda: GS.apply_rotation(
                    soma, approval, GS.create_soma_root(), germline.public
                ),
            )
            and _raises(
                GS.RotationError,
                lambda: GS.apply_rotation(
                    soma, approval, new_root, GS.create_germline().public
                ),
            ),
        )
        rotated = GS.apply_rotation(soma, approval, new_root, germline.public)
        _check(
            checks,
            "rotation_advances_lineage",
            rotated.generation == soma.generation + 1
            and rotated.era == soma.era + 1
            and rotated.commitment != soma.commitment
            and rotated.era_key(rotated.era) == BL.key_at(rotated.root, rotated.era),
        )

        rotated_split = EC.split_root(rotated.root, threshold=k, shares=n)
        rotated_vault_dir = tempfile.TemporaryDirectory(
            prefix="bubble-era-flow-rotated-vault-"
        )
        rotated_vault_store = rotated_vault_dir.name
        rotated_topology = _build_topology(parsed, rotated_split)
        rotated_profile_report = PP.validate_production_profile(parsed, rotated_topology)
        _check(
            checks,
            "production_profile_ready_after_rotation",
            rotated_profile_report.ok is True,
        )
        rotated_entries = _custodians(rotated_split["commitments"])
        rotated_monitor = _surface(rotated_entries, rotated.era)
        rotated_surfacing = rotated_monitor.evaluate(era=rotated.era)
        rotated_payload = payload + b"|rotated"
        rotated_blob = EVLT.seal_with_shares(
            rotated_payload,
            store_path=rotated_vault_store,
            shards=rotated_split["shards"][:k],
            metadata=rotated_split["metadata"],
            era=rotated.era,
            habitat=habitat,
        )
        rotated_open = EVLT.open_with_shares(
            rotated_blob,
            store_path=rotated_vault_store,
            shards=rotated_split["shards"][:k],
            metadata=rotated_split["metadata"],
            era=rotated.era,
            habitat=habitat,
        )
        _check(
            checks,
            "rotated_split_and_seal_round_trip",
            rotated_surfacing.ok is True
            and rotated_open == rotated_payload
            and rotated_split["root_commitment"] != split["root_commitment"],
        )
        old_opens_new = _raises(
            (BL.LifeError, EVLT.EraVaultError),
            lambda: EVLT.open_with_shares(
                rotated_blob,
                store_path=rotated_vault_store,
                shards=shards[:k],
                metadata=metadata,
                era=rotated.era,
                habitat=habitat,
            ),
        )
        new_opens_old = _raises(
            (BL.LifeError, EVLT.EraVaultError),
            lambda: EVLT.open_with_shares(
                sealed,
                store_path=vault_store,
                shards=rotated_split["shards"][:k],
                metadata=rotated_split["metadata"],
                era=era,
                habitat=habitat,
            ),
        )
        old_opens_old = (
            EVLT.open_with_shares(
                sealed,
                store_path=vault_store,
                shards=shards[:k],
                metadata=metadata,
                era=era,
                habitat=habitat,
            )
            == payload
        )
        _check(
            checks,
            "old_and_new_roots_are_domain_separated",
            old_opens_new and new_opens_old,
        )
        _check(checks, "old_ciphertext_old_root_limit", old_opens_old)

        rotated_request, _, rotated_quorum_ok, _ = _quorum(
            action_digest=hashlib.sha256(rotated_payload).hexdigest(),
            era=rotated.era,
            threshold=k,
            count=n,
            request_id="flow-action-rotated",
            nonce="flow-action-rotated-nonce",
        )
        _check(checks, "rotated_era_quorum_ok", rotated_quorum_ok)

        vault_key = EVLT.vault_key_from_shares(
            shards=rotated_split["shards"][:k],
            metadata=rotated_split["metadata"],
            habitat=habitat,
        )
        record = {
            "format": EV.FORMAT,
            "era": rotated.era,
            "epoch": rotated.era,
            "habitat": habitat.hex(),
            "blob": base64.b64encode(rotated_blob).decode("ascii"),
            "plaintext_sha256": hashlib.sha256(rotated_payload).hexdigest(),
        }
        before = EV.verify_seal(
            record, rotated_vault_store, vault_key=vault_key, window=EVLT.VAULT_WINDOW
        )
        destroyed = EV.shred_era(
            rotated_vault_store, rotated.era, vault_key=vault_key, window=EVLT.VAULT_WINDOW
        )
        after = EV.verify_seal(
            record, rotated_vault_store, vault_key=vault_key, window=EVLT.VAULT_WINDOW
        )
        _check(
            checks,
            "era_store_shred_refuses_open",
            before["status"] == "OPENED"
            and rotated.era in destroyed
            and after["status"] == "REFUSED"
            and "destroyed" in after["reason"].lower(),
        )
        after_shred_refused = _raises(
            (BL.LifeError, EVLT.EraVaultError),
            lambda: EVLT.open_with_shares(
                rotated_blob,
                store_path=rotated_vault_store,
                shards=rotated_split["shards"][:k],
                metadata=rotated_split["metadata"],
                era=rotated.era,
                habitat=habitat,
            ),
        )
        _check(
            checks,
            "shred_removes_store_copy_and_shares_cannot_rederive",
            after_shred_refused,
        )

        if terminal_custodian is not None:
            terminal_dir = tempfile.TemporaryDirectory(
                prefix="bubble-era-flow-terminal-vault-"
            )
            terminal_path = Path(terminal_dir.name)
            try:
                terminal_vault = EVLT.TerminalEraVault(
                    terminal_path,
                    custodian=terminal_custodian,
                    window=EVLT.VAULT_WINDOW,
                )
                terminal_blob = terminal_vault.seal(
                    rotated_payload, era=rotated.era, habitat=habitat
                )
                _check(
                    checks,
                    "terminal_era_custodian_round_trip",
                    terminal_vault.open(
                        terminal_blob, era=rotated.era, habitat=habitat
                    )
                    == rotated_payload,
                )
                index_backup = (terminal_path / "index.json").read_bytes()
                destroyed_terminal = terminal_vault.destroy(rotated.era)
                refused_after_destroy = _raises(
                    EVLT.EraVaultError,
                    lambda: terminal_vault.open(
                        terminal_blob, era=rotated.era, habitat=habitat
                    ),
                )
                _check(
                    checks,
                    "terminal_era_destroy_refused",
                    destroyed_terminal is True
                    and terminal_vault.destroy(rotated.era) is False
                    and refused_after_destroy,
                )
                (terminal_path / "index.json").write_bytes(index_backup)
                restored_terminal = EVLT.TerminalEraVault(
                    terminal_path,
                    custodian=terminal_custodian,
                    window=EVLT.VAULT_WINDOW,
                )
                _check(
                    checks,
                    "terminal_era_backup_cannot_resurrect",
                    _raises(
                        EVLT.EraVaultError,
                        lambda: restored_terminal.open(
                            terminal_blob, era=rotated.era, habitat=habitat
                        ),
                    )
                    and restored_terminal.status(rotated.era)
                    == ED.STATUS_DESTROYED,
                )
            except (EVLT.EraVaultError, ED.EraDestroyError, ED.CustodianError) as exc:
                raise EraFlowError(f"terminal era flow refused: {exc}") from exc

        return EraFlowReport(
            ok=all(ok for _, ok in checks),
            checks=tuple(checks),
            initial_generation=soma.generation,
            rotated_generation=rotated.generation,
            initial_era=era,
            rotated_era=rotated.era,
            threshold=k,
            shares=n,
            profile_refusals=(),
        )
    finally:
        if vault_dir is not None:
            vault_dir.cleanup()
        if rotated_vault_dir is not None:
            rotated_vault_dir.cleanup()
        if terminal_dir is not None:
            terminal_dir.cleanup()


def assert_era_flow(report: EraFlowReport) -> None:
    if not isinstance(report, EraFlowReport) or not report.ok:
        failed = (
            ", ".join(name for name, ok in report.checks if not ok)
            if isinstance(report, EraFlowReport)
            else "invalid report"
        )
        raise EraFlowError(f"ERA production flow refused: {failed or 'not ok'}")
