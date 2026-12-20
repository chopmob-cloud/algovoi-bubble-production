# SPDX-License-Identifier: Apache-2.0
import pytest

import amphibious_quorum as AQ
import bubble_life as BL
import germline_soma as GS
import production_common as PC
import surfacing as SF


def test_germline_rejects_bad_inputs_and_oversized_reason():
    germline = GS.create_germline()
    old = GS.create_soma(era=2)
    new_root = GS.create_soma_root()
    with pytest.raises(GS.GermlineSomaError):
        GS.approve_rotation(germline, old, new_root, reason="x" * (GS.MAX_REASON_LEN + 1))
    with pytest.raises(GS.GermlineSomaError):
        GS.approve_rotation(germline, old, b"\x00" * 31, reason="short")
    with pytest.raises(GS.GermlineSomaError):
        GS.create_soma(root=b"\x00" * 31)
    with pytest.raises(GS.GermlineSomaError):
        GS.create_soma(era=0)
    approval = GS.approve_rotation(germline, old, new_root, reason="valid")
    with pytest.raises(GS.RotationError):
        GS.apply_rotation(old, "not-a-statement", new_root, germline.public)


def test_quorum_rejects_self_reported_phase_and_bad_configuration():
    water, k_water = AQ.register_approver("w1", "d1", "water")
    air, k_air = AQ.register_approver("a1", "d2", "air")
    registry = {water.approver_id: water, air.approver_id: air}
    request = AQ.create_request(
        request_id="req-self", action_digest="12" * 32, era=6, nonce="n-self"
    )
    forged_payload = {
        **request,
        "type": AQ.APPROVAL_TYPE,
        "approver_id": water.approver_id,
        "domain": water.domain,
        "phase": "air",
    }
    forged = PC.sign_payload(
        k_water,
        forged_payload,
        era=request["era"],
        suite_id=AQ.PRODUCTION_SUITE,
    )
    valid_air = AQ.sign_approval(air, k_air, request)
    decision = AQ.evaluate_quorum(
        request, [forged, valid_air], registry, threshold=2
    )
    assert decision.ok is False
    assert "invalid_approval:w1" in decision.reasons

    malformed = AQ.evaluate_quorum(
        {**request, "action_digest": "not-hex"},
        [valid_air],
        registry,
        threshold=1,
    )
    assert malformed.ok is False
    assert malformed.reasons == ("malformed_request",)
    with pytest.raises(AQ.AmphibiousError):
        AQ.evaluate_quorum(request, [], registry, threshold=0)
    with pytest.raises(AQ.AmphibiousError):
        AQ.evaluate_quorum(
            request, [], registry, threshold=1, required_phases=("water", "water")
        )
    with pytest.raises(AQ.AmphibiousError):
        AQ.evaluate_quorum(request, [], registry, threshold=1, required_phases=("steam",))


def test_foam_margin_exact_boundary_and_reason_ordering():
    report = AQ.assess_foam_margin(
        {"d1": 1, "d2": 1},
        threshold=2,
        max_domain_weight=0.5,
        min_margin=2,
        min_domains=2,
    )
    assert report.ok is True
    assert report.margin == 2
    assert report.domains_to_threshold == 2
    one_domain = AQ.assess_foam_margin(
        {"d1": 1, "d2": 1},
        threshold=1,
        max_domain_weight=0.4,
        min_margin=2,
        min_domains=3,
    )
    assert one_domain.ok is False
    assert "coarsened" in one_domain.reasons
    assert "thin_margin" in one_domain.reasons
    assert "too_few_domains" in one_domain.reasons


def test_burst_forged_by_other_custodian_key_is_refused():
    c1, k1 = SF.register_custodian("c1", "d1", "aa" * 32)
    c2, k2 = SF.register_custodian("c2", "d2", "bb" * 32)
    with pytest.raises(SF.SurfacingError):
        SF.make_burst_receipt(c1, k2, era=1, last_counter=1, reason="wrong key")
    forged_payload = {
        "schema": SF.SCHEMA,
        "type": SF.BURST_TYPE,
        "custodian_id": c1.custodian_id,
        "domain": c1.domain,
        "share_commitment": c1.share_commitment,
        "era": 1,
        "last_counter": 1,
        "reason": "forged with another key",
    }
    forged = PC.sign_payload(
        k2, forged_payload, era=1, suite_id=SF.PRODUCTION_SUITE
    )
    assert SF.verify_burst_receipt(forged, c1, expected_era=1) is False


def test_repeated_hybrid_operations_preserve_invariants():
    germline = GS.create_germline()
    soma = GS.create_soma(era=1)
    seen_roots = {soma.root}
    for _ in range(8):
        new_root = GS.create_soma_root()
        approval = GS.approve_rotation(germline, soma, new_root, reason="stress rotation")
        soma = GS.apply_rotation(soma, approval, new_root, germline.public)
        assert soma.root not in seen_roots
        seen_roots.add(soma.root)
    assert soma.generation == 8
    assert soma.era == 9
    assert soma.era_key(9) == BL.key_at(soma.root, 9)

    custodian, key = SF.register_custodian("c1", "d1", "cc" * 32)
    monitor = SF.SurfacingMonitor({custodian.custodian_id: custodian})

    def anchor(digest):
        return {"anchor_id": "stress-anchor", "digest": digest}

    for counter in range(1, 21):
        monitor.submit(
            SF.make_surfacing_record(custodian, key, era=1, counter=counter),
            anchor=anchor,
        )
    assert monitor.evaluate(era=1).ok is True

    water, k_water = AQ.register_approver("w1", "d1", "water")
    air, k_air = AQ.register_approver("a1", "d2", "air")
    registry = {water.approver_id: water, air.approver_id: air}
    request = AQ.create_request(
        request_id="req-stress", action_digest="34" * 32, era=10, nonce="n-stress"
    )
    for _ in range(5):
        approvals = [
            AQ.sign_approval(water, k_water, request),
            AQ.sign_approval(air, k_air, request),
        ]
        assert AQ.evaluate_quorum(
            request, approvals, registry, threshold=2
        ).ok is True
