# SPDX-License-Identifier: Apache-2.0
"""Tests for Phase 3 resumable rotation with verify-before-retire."""
from __future__ import annotations

import json

import pytest

import bubble_life as BL
import era_custody as EC
import era_vault as EV
import germline_soma as GS
import production_common as PC
import rotation as R

HABITAT = b"rotation-habitat"


def _setup(tmp_path, *, mode="routine", items=2):
    germline = GS.create_germline()
    old = GS.create_soma(era=1)
    new_root = GS.create_soma_root()
    owner_key = PC.HybridKeyPair.generate()
    quorum_keys = {
        "q1": PC.HybridKeyPair.generate(),
        "q2": PC.HybridKeyPair.generate(),
        "q3": PC.HybridKeyPair.generate(),
    }
    revocation_policy = R.RevocationPolicy(
        owner_public=owner_key.public,
        quorum_publics={k: v.public for k, v in quorum_keys.items()},
        quorum_threshold=2,
    )
    approval = GS.approve_rotation(germline, old, new_root, reason="rotate")
    old_split = EC.split_root(old.root, threshold=2, shares=3)
    new_split = EC.split_root(new_root, threshold=2, shares=3)
    plan = R.plan_rotation(
        old, new_root, germline, reason="rotate", mode=mode
    )
    assert plan.approval["payload"] == approval["payload"]
    manager = R.RotationManager(
        plan,
        old_shards=old_split["shards"],
        old_metadata=old_split["metadata"],
        new_shards=new_split["shards"],
        new_metadata=new_split["metadata"],
        germline_public=germline.public,
        revocation_policy=revocation_policy,
        state_path=tmp_path / "rotation-state.json",
    )
    data = {}
    plaintexts = {}
    for index in range(items):
        item_id = f"item-{index}"
        plaintext = f"payload-{index}".encode()
        plaintexts[item_id] = plaintext
        blob = BL.seal(
            BL.key_at(old.root, old.era),
            plaintext,
            epoch=old.era,
            habitat=HABITAT,
        )
        data[item_id] = {"old_blob": blob, "habitat": HABITAT}
    return {
        "germline": germline,
        "old": old,
        "new_root": new_root,
        "plan": plan,
        "owner_key": owner_key,
        "quorum_keys": quorum_keys,
        "revocation_policy": revocation_policy,
        "old_split": old_split,
        "new_split": new_split,
        "manager": manager,
        "data": data,
        "plaintexts": plaintexts,
    }


def _new_manager(fixture, tmp_path):
    return R.RotationManager(
        fixture["plan"],
        old_shards=fixture["old_split"]["shards"],
        old_metadata=fixture["old_split"]["metadata"],
        new_shards=fixture["new_split"]["shards"],
        new_metadata=fixture["new_split"]["metadata"],
        germline_public=fixture["germline"].public,
        revocation_policy=fixture["revocation_policy"],
        state_path=tmp_path / "rotation-state.json",
    )


def test_rotation_reseals_in_resumable_batches_and_verifies_before_retire(tmp_path):
    fixture = _setup(tmp_path, items=2)
    fixture["manager"].reseal_batch(fixture["data"], batch_size=1)
    state = json.loads((tmp_path / "rotation-state.json").read_text(encoding="utf-8"))
    assert len(state["items"]) == 1
    # A crash/restart between batches resumes from persisted state.
    resumed = _new_manager(fixture, tmp_path)
    resumed.reseal_batch(fixture["data"], batch_size=1)
    # Repeating a batch is idempotent.
    resumed.reseal_batch(fixture["data"], batch_size=5)
    state = json.loads((tmp_path / "rotation-state.json").read_text(encoding="utf-8"))
    assert set(state["items"]) == {"item-0", "item-1"}
    assert resumed.verify_reseal()["verified"] == 2
    new_soma = resumed.finalize()
    assert new_soma.commitment == fixture["plan"].new_commitment
    assert new_soma.era == fixture["old"].era + 1
    assert new_soma.generation == fixture["old"].generation + 1
    retired = resumed.retire_old_root()
    assert retired["retired"] is True
    assert retired["old_shards_destroyed"] is False

    state_text = (tmp_path / "rotation-state.json").read_text(encoding="utf-8")
    assert fixture["old"].root.hex() not in state_text
    assert fixture["new_root"].hex() not in state_text
    state = json.loads(state_text)
    for item_id, entry in state["items"].items():
        opened = EV.open_with_shares(
            bytes.fromhex(entry["new_blob"]),
            store_path=tmp_path / "rotation-state.json.vault",
            shards=fixture["new_split"]["shards"],
            metadata=fixture["new_split"]["metadata"],
            era=new_soma.era,
            habitat=HABITAT,
        )
        assert opened == fixture["plaintexts"][item_id]


def test_rotation_refuses_forged_partial_expected_items(tmp_path):
    fixture = _setup(tmp_path, items=2)
    fixture["manager"].reseal_batch(fixture["data"], batch_size=1)
    path = tmp_path / "rotation-state.json"
    state = json.loads(path.read_text(encoding="utf-8"))
    state["expected_items"] = ["item-0"]
    path.write_text(json.dumps(state), encoding="utf-8")
    forged = _new_manager(fixture, tmp_path)
    with pytest.raises(R.RotationError, match="unauthenticated"):
        forged.verify_reseal()
    with pytest.raises(R.RotationError, match="unauthenticated"):
        forged.finalize()
    with pytest.raises(R.RotationError):
        forged.retire_old_root()


def test_rotation_refuses_finalize_with_un_resealed_items(tmp_path):
    fixture = _setup(tmp_path, items=2)
    fixture["manager"].reseal_batch(fixture["data"], batch_size=1)
    with pytest.raises(R.RotationError, match="incomplete"):
        fixture["manager"].finalize()


def test_rotation_refuses_retire_before_finalize_and_tampered_reseal(tmp_path):
    fixture = _setup(tmp_path, items=1)
    with pytest.raises(R.RotationError):
        fixture["manager"].retire_old_root()
    with pytest.raises(R.RotationError):
        fixture["manager"].finalize()
    fixture["manager"].reseal_batch(fixture["data"], batch_size=1)
    # Tamper the stored new ciphertext; a fresh manager must refuse it.
    path = tmp_path / "rotation-state.json"
    state = json.loads(path.read_text(encoding="utf-8"))
    raw = bytearray.fromhex(state["items"]["item-0"]["new_blob"])
    raw[-1] ^= 1
    state["items"]["item-0"]["new_blob"] = raw.hex()
    path.write_text(json.dumps(state), encoding="utf-8")
    tampered = _new_manager(fixture, tmp_path)
    with pytest.raises(R.RotationError):
        tampered.verify_reseal()
    with pytest.raises(R.RotationError):
        tampered.finalize()
    with pytest.raises(R.RotationError):
        tampered.retire_old_root()


def test_routine_rotation_is_vetoable_and_revocation_needs_owner_and_quorum(tmp_path):
    routine = _setup(tmp_path / "routine", mode="routine", items=1)
    routine["manager"].reseal_batch(routine["data"], batch_size=1)
    veto = GS.sign_veto(
        routine["germline"],
        action_digest=routine["plan"].action_digest,
        era=routine["old"].era,
        reason="policy veto",
    )
    with pytest.raises(R.RotationError, match="vetoed"):
        routine["manager"].finalize(vetoes=[veto])
    assert routine["manager"].finalize() is not None

    revocation = _setup(tmp_path / "revocation", mode="revocation", items=1)
    revocation["manager"].reseal_batch(revocation["data"], batch_size=1)
    revocation_veto = GS.sign_veto(
        revocation["germline"],
        action_digest=revocation["plan"].action_digest,
        era=revocation["old"].era,
        reason="cannot block revocation",
    )
    with pytest.raises(R.RotationError, match="owner"):
        revocation["manager"].finalize(vetoes=[revocation_veto])
    with pytest.raises(R.RotationError, match="booleans"):
        revocation["manager"].finalize(
            vetoes=[revocation_veto],
            owner_approval=True,
            revocation_quorum=True,
        )

    owner_proof = R.sign_owner_authorization(
        revocation["owner_key"], revocation["plan"], reason="owner approves"
    )
    quorum_proofs = [
        R.sign_quorum_authorization(
            revocation["quorum_keys"][signer],
            revocation["plan"],
            signer_id=signer,
            reason="quorum approves",
        )
        for signer in ("q1", "q2")
    ]
    with pytest.raises(R.RotationError, match="requires signed quorum"):
        revocation["manager"].finalize(
            vetoes=[revocation_veto], owner_authorization=owner_proof
        )
    forged_owner = R.sign_owner_authorization(
        PC.HybridKeyPair.generate(), revocation["plan"], reason="forged"
    )
    with pytest.raises(R.RotationError):
        revocation["manager"].finalize(
            vetoes=[revocation_veto],
            owner_authorization=forged_owner,
            quorum_authorizations=quorum_proofs,
        )
    with pytest.raises(R.RotationError, match="threshold"):
        revocation["manager"].finalize(
            vetoes=[revocation_veto],
            owner_authorization=owner_proof,
            quorum_authorizations=quorum_proofs[:1],
        )
    duplicate_quorum = [quorum_proofs[0], quorum_proofs[0]]
    with pytest.raises(R.RotationError, match="duplicates"):
        revocation["manager"].finalize(
            vetoes=[revocation_veto],
            owner_authorization=owner_proof,
            quorum_authorizations=duplicate_quorum,
        )
    assert (
        revocation["manager"].finalize(
            vetoes=[revocation_veto],
            owner_authorization=owner_proof,
            quorum_authorizations=quorum_proofs,
        )
        is not None
    )
