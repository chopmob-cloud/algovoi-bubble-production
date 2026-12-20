# SPDX-License-Identifier: Apache-2.0
import pytest

import production_common as PC
import surfacing as SF


def _custodian(cid, domain, commitment):
    return SF.register_custodian(cid, domain, commitment)


def _anchor(digest):
    return {"anchor_id": "test-anchor-1", "digest": digest}


def test_surfacing_records_are_bound_and_missing_domains_only_quarantine():
    c1, k1 = _custodian("c1", "d1", "11" * 32)
    c2, k2 = _custodian("c2", "d2", "22" * 32)
    monitor = SF.SurfacingMonitor({c1.custodian_id: c1, c2.custodian_id: c2})
    record = SF.make_surfacing_record(c1, k1, era=4, counter=1)
    monitor.submit(record, anchor=_anchor)
    report = monitor.evaluate(era=4)
    assert report.ok is False
    assert report.surfaced == ("d1",)
    assert report.missing == ("d2",)
    assert report.quarantined == ("d2",)
    assert report.requires_rotation is True
    assert report.shares_destroyed is False
    assert report.destruction_independent is True
    assert not hasattr(monitor, "destroy")

    monitor.submit(SF.make_surfacing_record(c2, k2, era=4, counter=1), anchor=_anchor)
    complete = monitor.evaluate(era=4)
    assert complete.ok is True
    assert complete.missing == ()
    assert complete.quarantined == ()
    assert complete.requires_rotation is False


def test_wrong_era_commitment_domain_or_replayed_counter_is_refused():
    c1, k1 = _custodian("c1", "d1", "33" * 32)
    c2, k2 = _custodian("c2", "d2", "44" * 32)
    monitor = SF.SurfacingMonitor({c1.custodian_id: c1, c2.custodian_id: c2})
    record = SF.make_surfacing_record(c1, k1, era=5, counter=7)
    monitor.submit(record, anchor=_anchor)
    with pytest.raises(SF.SurfacingError):
        monitor.submit(record, anchor=_anchor)
    with pytest.raises(SF.SurfacingError):
        monitor.submit(SF.make_surfacing_record(c1, k1, era=5, counter=6), anchor=_anchor)

    wrong_era = SF.make_surfacing_record(c2, k2, era=6, counter=1)
    monitor.submit(wrong_era, anchor=_anchor)
    assert "d2" in monitor.evaluate(era=5).missing
    assert "d2" not in monitor.evaluate(era=6).missing

    tampered = {**record, "payload": {**record["payload"], "share_commitment": "55" * 32}}
    with pytest.raises(SF.SurfacingError):
        monitor.submit(tampered, anchor=_anchor)

    signed_for_other = {
        **record,
        "payload": {**record["payload"], "custodian_id": c2.custodian_id, "domain": c2.domain},
    }
    with pytest.raises(SF.SurfacingError):
        monitor.submit(signed_for_other, anchor=_anchor)


def test_anchor_is_required_and_checked_before_state_is_recorded():
    c1, k1 = _custodian("c1", "d1", "66" * 32)
    monitor = SF.SurfacingMonitor({c1.custodian_id: c1}, require_anchor=True)
    record = SF.make_surfacing_record(c1, k1, era=2, counter=1)
    with pytest.raises(SF.SurfacingError):
        monitor.submit(record)
    with pytest.raises(SF.SurfacingError):
        monitor.submit(record, anchor=lambda digest: {"anchor_id": "x", "digest": "00" * 32})
    assert monitor.evaluate(era=2).ok is False

    def broken_anchor(digest):
        raise RuntimeError("anchor unavailable")

    with pytest.raises(SF.SurfacingError):
        monitor.submit(record, anchor=broken_anchor)
    assert monitor.evaluate(era=2).ok is False
    monitor.submit(record, anchor=_anchor)
    assert monitor.evaluate(era=2).ok is True


def test_burst_receipt_is_signed_and_rejects_tamper_wrong_era_and_wrong_custodian():
    c1, k1 = _custodian("c1", "d1", "77" * 32)
    c2, k2 = _custodian("c2", "d2", "88" * 32)
    receipt = SF.make_burst_receipt(
        c1, k1, era=3, last_counter=9, reason="custodian authority ended"
    )
    assert SF.verify_burst_receipt(receipt, c1, expected_era=3) is True
    assert SF.verify_burst_receipt(receipt, c1, expected_era=4) is False
    assert SF.verify_burst_receipt(receipt, c2) is False
    tampered = {**receipt, "payload": {**receipt["payload"], "era": 4}}
    assert SF.verify_burst_receipt(tampered, c1, expected_era=4) is False
    tampered_commitment = {
        **receipt,
        "payload": {**receipt["payload"], "share_commitment": "99" * 32},
    }
    assert SF.verify_burst_receipt(tampered_commitment, c1, expected_era=3) is False
    with pytest.raises(SF.SurfacingError):
        SF.make_burst_receipt(c1, k1, era=3, last_counter=9, reason="")
    with pytest.raises(SF.SurfacingError):
        SF.make_burst_receipt(c1, k1, era=3, last_counter=9, reason="x" * 257)
    forged_empty = PC.sign_payload(
        k1,
        {**receipt["payload"], "reason": ""},
        era=3,
        suite_id=SF.PRODUCTION_SUITE,
    )
    assert SF.verify_burst_receipt(forged_empty, c1, expected_era=3) is False


def test_malformed_registry_mapping_values_raise_surfacing_error():
    for bad in (None, "x", 42, {}, []):
        with pytest.raises(SF.SurfacingError):
            SF.SurfacingMonitor({"c1": bad})


def test_registry_rejects_duplicate_public_key_across_domains():
    c1, _ = _custodian("c1", "d1", "aa" * 32)
    twin = SF.Custodian(
        custodian_id="twin",
        domain="d2",
        share_commitment="bb" * 32,
        public=c1.public,
    )
    with pytest.raises(SF.SurfacingError):
        SF.SurfacingMonitor({c1.custodian_id: c1, twin.custodian_id: twin})
