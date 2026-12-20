# SPDX-License-Identifier: Apache-2.0
import hashlib

import pytest
import bubble_life as BL
import era_custody as EC

import germline_soma as GS


def test_soma_root_is_random_and_has_no_relationship_to_germline_key():
    germline = GS.create_germline()
    soma1 = GS.create_soma()
    soma2 = GS.create_soma()
    assert len(soma1.root) == 32
    assert soma1.root != soma2.root
    assert soma1.commitment == hashlib.sha256(soma1.root).hexdigest()
    assert soma1.era_key(1) == BL.key_at(soma1.root, 1)
    assert not hasattr(germline, "root")
    assert not hasattr(germline, "era_key")
    assert not hasattr(germline, "derive_era_key")
    assert germline.public.classical != soma1.root
    assert germline.public.pqc[:32] != soma1.root


def test_rotation_approval_retires_old_soma_and_starts_new_lineage():
    germline = GS.create_germline()
    old = GS.create_soma(era=7)
    new_root = GS.create_soma_root()
    approval = GS.approve_rotation(
        germline, old, new_root, reason="routine era rotation"
    )
    assert approval["payload"]["generation"] == old.generation + 1
    assert approval["payload"]["old_commitment"] == old.commitment
    assert approval["payload"]["new_commitment"] == hashlib.sha256(new_root).hexdigest()
    new = GS.apply_rotation(old, approval, new_root, germline.public)
    assert new.root == new_root
    assert new.generation == old.generation + 1
    assert new.era == old.era + 1
    assert new.era_key(8) == BL.key_at(new_root, 8)
    assert old.era_key(8) != new.era_key(8)
    assert GS.verify_signed_statement(
        approval,
        germline.public,
        expected_suite=GS.PRODUCTION_SUITE,
        expected_era=old.era,
    )


def test_substituted_new_root_and_wrong_germline_key_are_refused():
    germline = GS.create_germline()
    old = GS.create_soma(era=3)
    new_root = GS.create_soma_root()
    approval = GS.approve_rotation(germline, old, new_root, reason="rotation")
    with pytest.raises(GS.RotationError):
        GS.apply_rotation(old, approval, GS.create_soma_root(), germline.public)
    other = GS.create_germline()
    with pytest.raises(GS.RotationError):
        GS.apply_rotation(old, approval, new_root, other.public)
    tampered = {**approval, "era": approval["era"] + 1}
    with pytest.raises(GS.RotationError):
        GS.apply_rotation(old, tampered, new_root, germline.public)
    wrong_suite = {**approval, "suite_id": "bubble-other-suite-v1"}
    with pytest.raises(GS.RotationError):
        GS.apply_rotation(old, wrong_suite, new_root, germline.public)


def test_replayed_or_cross_soma_approval_is_refused():
    germline = GS.create_germline()
    old = GS.create_soma(era=2)
    new_root = GS.create_soma_root()
    approval = GS.approve_rotation(germline, old, new_root, reason="rotation")
    new = GS.apply_rotation(old, approval, new_root, germline.public)
    with pytest.raises(GS.RotationError):
        GS.apply_rotation(new, approval, GS.create_soma_root(), germline.public)
    other_old = GS.create_soma(era=2)
    with pytest.raises(GS.RotationError):
        GS.apply_rotation(other_old, approval, new_root, germline.public)
    with pytest.raises(GS.RotationError):
        GS.apply_rotation(old, approval, new_root, germline.public, expected_type="operational-sign")


def test_soma_root_can_be_split_with_frozen_era_custody():
    root = GS.create_soma_root()
    parts = EC.split_root(root, threshold=3, shares=5)
    rebuilt = bytes(EC.reconstruct_root(parts["shards"][:3], metadata=parts["metadata"]))
    assert rebuilt == root
    assert BL.key_at(rebuilt, 4) == BL.key_at(root, 4)


def test_germline_veto_is_bound_to_action_era_and_cannot_authorize_rotation():
    germline = GS.create_germline()
    veto = GS.sign_veto(
        germline,
        action_digest="ab" * 32,
        era=7,
        reason="suspicious action",
    )
    assert GS.verify_veto(
        veto,
        germline.public,
        expected_action_digest="ab" * 32,
        expected_era=7,
    ) is True
    assert GS.verify_veto(
        veto, germline.public, expected_action_digest="cd" * 32
    ) is False
    assert GS.verify_veto(veto, germline.public, expected_era=8) is False
    old = GS.create_soma(era=7)
    approval = GS.approve_rotation(
        germline, old, GS.create_soma_root(), reason="rotation"
    )
    assert GS.verify_veto(approval, germline.public) is False
