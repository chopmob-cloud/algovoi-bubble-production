# SPDX-License-Identifier: Apache-2.0
import pytest

import amphibious_quorum as AQ


def _approver(approver_id, domain, phase):
    return AQ.register_approver(approver_id, domain, phase)


def test_two_phases_and_distinct_domains_required():
    water1, k_water1 = _approver("w1", "d1", "water")
    water2, k_water2 = _approver("w2", "d2", "water")
    air1, k_air1 = _approver("a1", "d3", "air")
    registry = {a.approver_id: a for a in (water1, water2, air1)}
    request = AQ.create_request(
        request_id="req-1",
        action_digest="ab" * 32,
        era=2,
        nonce="n-1",
    )
    water_only = [
        AQ.sign_approval(water1, k_water1, request),
        AQ.sign_approval(water2, k_water2, request),
    ]
    decision = AQ.evaluate_quorum(
        request, water_only, registry, threshold=2, min_domains=2
    )
    assert decision.ok is False
    assert "missing_phase:air" in decision.reasons

    all_three = water_only + [AQ.sign_approval(air1, k_air1, request)]
    decision = AQ.evaluate_quorum(
        request, all_three, registry, threshold=3, min_domains=3
    )
    assert decision.ok is True
    assert decision.phases == ("air", "water")
    assert decision.domains == ("d1", "d2", "d3")
    assert decision.reasons == ()


def test_same_domain_approvals_do_not_satisfy_domain_threshold():
    water = AQ.register_approver("w1", "d1", "water")
    air = AQ.register_approver("a1", "d1", "air")
    registry = {water[0].approver_id: water[0], air[0].approver_id: air[0]}
    request = AQ.create_request(
        request_id="req-2", action_digest="cd" * 32, era=3, nonce="n-2"
    )
    approvals = [
        AQ.sign_approval(water[0], water[1], request),
        AQ.sign_approval(air[0], air[1], request),
    ]
    decision = AQ.evaluate_quorum(
        request, approvals, registry, threshold=2, min_domains=2
    )
    assert decision.ok is False
    assert "insufficient_domains:1<2" in decision.reasons


def test_wrong_era_unregistered_and_duplicate_approvals_are_refused():
    w, k_w = _approver("w1", "d1", "water")
    a, k_a = _approver("a1", "d2", "air")
    registry = {w.approver_id: w, a.approver_id: a}
    old_request = AQ.create_request(
        request_id="req-3", action_digest="ef" * 32, era=4, nonce="n-3"
    )
    new_request = AQ.create_request(
        request_id="req-3", action_digest="ef" * 32, era=5, nonce="n-3"
    )
    old_approval = AQ.sign_approval(w, k_w, old_request)
    decision = AQ.evaluate_quorum(
        new_request,
        [old_approval, AQ.sign_approval(a, k_a, new_request)],
        registry,
        threshold=2,
    )
    assert decision.ok is False
    assert "invalid_approval:w1" in decision.reasons

    valid = [
        AQ.sign_approval(w, k_w, new_request),
        AQ.sign_approval(a, k_a, new_request),
    ]
    duplicate = AQ.evaluate_quorum(
        new_request, valid + [valid[0]], registry, threshold=2
    )
    assert duplicate.ok is False
    assert "duplicate_approver:w1" in duplicate.reasons

    unregistered = AQ.evaluate_quorum(
        new_request, valid, {w.approver_id: w}, threshold=2
    )
    assert unregistered.ok is False
    assert "unregistered_approver:a1" in unregistered.reasons

    tampered = {**valid[0], "payload": {**valid[0]["payload"], "action_digest": "00" * 32}}
    bad = AQ.evaluate_quorum(
        new_request, [tampered, valid[1]], registry, threshold=2
    )
    assert bad.ok is False
    assert "invalid_approval:w1" in bad.reasons


def test_foam_margin_balanced_spread_passes_and_coarsening_is_refused():
    good = AQ.assess_foam_margin(
        {"d1": 1, "d2": 1, "d3": 1, "d4": 1, "d5": 1},
        threshold=3,
        max_domain_weight=0.4,
        min_margin=3,
        min_domains=4,
    )
    assert good.ok is True
    assert good.margin == 3
    assert good.domains_to_threshold == 3
    assert good.max_domain_weight == pytest.approx(0.2)
    assert good.reasons == ()

    bad = AQ.assess_foam_margin(
        {"d1": 3, "d2": 1, "d3": 1},
        threshold=3,
        max_domain_weight=0.4,
        min_margin=2,
        min_domains=3,
    )
    assert bad.ok is False
    assert bad.margin == 1
    assert "coarsened" in bad.reasons
    assert "thin_margin" in bad.reasons
    with pytest.raises(AQ.FoamPolicyError):
        AQ.assert_foam_margin(bad)


def test_weighted_margin_supports_fractional_weights_and_refuses_bad_inputs():
    report = AQ.assess_foam_margin(
        {"d1": 0.5, "d2": 0.5, "d3": 1.0, "d4": 1.5},
        threshold=2.0,
        max_domain_weight=0.5,
        min_margin=2,
        min_domains=3,
    )
    assert report.ok is True
    assert report.margin == 2
    assert report.total == pytest.approx(3.5)
    assert report.max_domain_weight == pytest.approx(1.5 / 3.5)

    insufficient = AQ.assess_foam_margin(
        {"d1": 1, "d2": 1}, threshold=3, max_domain_weight=0.9, min_margin=1
    )
    assert insufficient.ok is False
    assert "insufficient_shares" in insufficient.reasons
    assert insufficient.margin == 0

    for weights, threshold in [
        ({}, 1),
        ({"d1": 0}, 1),
        ({"d1": -1}, 1),
        ({"d1": float("nan")}, 1),
        ({"d1": True}, 1),
        ({"d1": 1}, 0),
    ]:
        with pytest.raises(AQ.AmphibiousError):
            AQ.assess_foam_margin(weights, threshold=threshold)


def test_foam_margin_rejects_overflow_and_unrepresentable_numbers():
    with pytest.raises(AQ.AmphibiousError):
        AQ.assess_foam_margin(
            {"d1": 1e308, "d2": 1e308},
            threshold=1e308,
            max_domain_weight=0.4,
            min_margin=1,
            min_domains=2,
        )
    with pytest.raises(AQ.AmphibiousError):
        AQ.assess_foam_margin({"d1": 10**400, "d2": 1}, threshold=1)
    with pytest.raises(AQ.AmphibiousError):
        AQ.assess_foam_margin({"d1": 1, "d2": 1}, threshold=10**400)


def test_malformed_registry_mapping_values_return_malformed_registry():
    request = AQ.create_request(
        request_id="req-bad-registry",
        action_digest="ab" * 32,
        era=2,
        nonce="n-bad-registry",
    )
    for bad in (None, "x", 42, {}, []):
        decision = AQ.evaluate_quorum(
            request, [], {"w1": bad}, threshold=1
        )
        assert decision.ok is False
        assert decision.reasons == ("malformed_registry",)


def test_registry_rejects_duplicate_public_key_across_domains():
    water, key = AQ.register_approver("w1", "d1", "water")
    twin = AQ.Approver(
        approver_id="twin",
        domain="d2",
        phase="air",
        public=water.public,
    )
    request = AQ.create_request(
        request_id="req-twin", action_digest="ab" * 32, era=4, nonce="n-twin"
    )
    approvals = [
        AQ.sign_approval(water, key, request),
        AQ.sign_approval(twin, key, request),
    ]
    decision = AQ.evaluate_quorum(
        request,
        approvals,
        {water.approver_id: water, twin.approver_id: twin},
        threshold=2,
        min_domains=2,
    )
    assert decision.ok is False
    assert decision.reasons == ("malformed_registry",)
