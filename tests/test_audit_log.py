# SPDX-License-Identifier: Apache-2.0
"""Tests for the Phase 2 durable signed audit log."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import pytest

import audit_log as AL
import production_common as PC
import production_metrics as PM
import witness as W


def _keypair():
    return PC.HybridKeyPair.generate()


def _witness(tmp_path, keypair=None):
    return W.Witness(
        keypair or _keypair(),
        tmp_path / "witness.json",
        host="h-witness",
        broker_host="h-broker",
        key_id="witness-1",
    )


def _append(log, *, kind="sign", outcome="authorized"):
    return log.append(
        record_type=kind,
        caller="app-a",
        operation="sign",
        key_id="k1",
        algorithm="bubble-production-hybrid-v1",
        request_digest="ab" * 32,
        message_digest="cd" * 32,
        outcome=outcome,
    )


def test_audit_appends_signed_hash_chain_and_anchors_each_record(tmp_path):
    witness = _witness(tmp_path)
    log = AL.AuditLog(
        tmp_path / "audit.jsonl",
        _keypair(),
        anchor=witness.anchor,
        stream_id="broker-audit",
        clock=lambda: 1700000000,
    )
    first = _append(log)
    second = _append(log, kind="public_key")
    assert first["payload"]["sequence"] == 1
    assert first["payload"]["previous_hash"] == AL.GENESIS_HASH
    assert second["payload"]["sequence"] == 2
    assert second["payload"]["previous_hash"] == first["record_hash"]
    assert log.head() == (2, second["record_hash"])
    assert witness.head("broker-audit")["sequence"] == 2
    verified = log.verify()
    assert len(verified) == 2
    assert verified[0]["payload"]["record_type"] == "sign"
    assert PC.verify_signed_statement(
        {k: v for k, v in first.items() if k != "record_hash"},
        log.keypair_public,
        expected_era=0,
    )
    if os.name == "posix":
        assert (tmp_path / "audit.jsonl").stat().st_mode & 0o777 == 0o600


def test_audit_shape_checks_precede_permissive_verifier(tmp_path):
    path = tmp_path / "audit.jsonl"

    def wrong_digest(stream_id, sequence, digest):
        return {
            "stream_id": stream_id,
            "sequence": sequence,
            "digest": "00" * 32,
            "anchor_id": "x",
        }

    log = AL.AuditLog(
        path,
        _keypair(),
        anchor=wrong_digest,
        anchor_verifier=lambda receipt: True,
        clock=lambda: 1700000000,
    )
    with pytest.raises(AL.AuditAnchorError):
        _append(log)
    assert not path.exists() or path.read_bytes() == b""


def test_audit_chmods_log_file_to_0600(tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    calls = []
    real_chmod = AL.os.chmod

    def spy(target, mode):
        calls.append((str(target), mode))
        return real_chmod(target, mode)

    monkeypatch.setattr(AL.os, "chmod", spy)
    log = AL.AuditLog(
        path, _keypair(), anchor=_witness(tmp_path).anchor, clock=lambda: 1700000000
    )
    _append(log)
    assert (str(path), 0o600) in calls


def test_audit_rejects_unsigned_forged_anchor_receipt_and_rolls_back(tmp_path):
    path = tmp_path / "audit.jsonl"

    def forged_anchor(stream_id, sequence, digest):
        return {
            "stream_id": stream_id,
            "sequence": sequence,
            "digest": digest,
            "anchor_id": "forged",
        }

    log = AL.AuditLog(
        path, _keypair(), anchor=forged_anchor, clock=lambda: 1700000000
    )
    with pytest.raises(AL.AuditAnchorError):
        _append(log)
    assert not path.exists() or path.read_bytes() == b""
    assert log.head() == (0, AL.GENESIS_HASH)


def test_audit_witness_wrapper_anchor_derives_public_key(tmp_path):
    witness = _witness(tmp_path)

    def wrapped(stream_id, sequence, digest):
        return witness.anchor(stream_id, sequence, digest)

    log = AL.AuditLog(
        tmp_path / "audit.jsonl",
        _keypair(),
        anchor=wrapped,
        clock=lambda: 1700000000,
    )
    _append(log)
    assert witness.head("broker-audit")["sequence"] == 1


def test_audit_explicit_anchor_public_verifies_witness_receipt(tmp_path):
    witness = _witness(tmp_path)
    log = AL.AuditLog(
        tmp_path / "audit.jsonl",
        _keypair(),
        anchor=witness.anchor,
        anchor_public=witness.public,
        clock=lambda: 1700000000,
    )
    _append(log)
    assert witness.head("broker-audit")["sequence"] == 1
    wrong = AL.AuditLog(
        tmp_path / "wrong.jsonl",
        _keypair(),
        anchor=witness.anchor,
        anchor_public=_keypair().public,
        clock=lambda: 1700000000,
    )
    with pytest.raises(AL.AuditAnchorError):
        _append(wrong)


def test_audit_tamper_and_truncation_are_detected(tmp_path):
    witness = _witness(tmp_path)
    path = tmp_path / "audit.jsonl"
    metrics = PM.ProductionMetrics()
    log = AL.AuditLog(
        path, _keypair(), anchor=witness.anchor, clock=lambda: 1, metrics=metrics
    )
    _append(log)
    _append(log, kind="public_key")
    lines = path.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[0])
    tampered["payload"]["caller"] = "attacker"
    path.write_text("\n".join([json.dumps(tampered), lines[1]]) + "\n", encoding="utf-8")
    with pytest.raises(AL.AuditError):
        log.verify()
    path.write_text(lines[0] + "\n", encoding="utf-8")
    with pytest.raises(AL.AuditError):
        log.verify()
    assert (
        'audit_chain_failures_total{reason="audit_chain_failure"} 2'
        in metrics.render_prometheus()
    )


def test_audit_anchor_failure_rolls_back_and_does_not_advance_head(tmp_path):
    path = tmp_path / "audit.jsonl"
    keypair = _keypair()
    log = AL.AuditLog(path, keypair, anchor=_witness(tmp_path).anchor, clock=lambda: 1)
    _append(log)
    before_bytes = path.read_bytes()
    before_head = log.head()

    def failing_anchor(stream_id, sequence, digest):
        raise W.WitnessError("witness unavailable")

    failing = AL.AuditLog(
        path, keypair, anchor=failing_anchor, clock=lambda: 1, metrics=PM.ProductionMetrics()
    )
    with pytest.raises(AL.AuditAnchorError):
        _append(failing)
    assert path.read_bytes() == before_bytes
    assert log.head() == before_head
    assert 'anchor_failures_total{reason="anchor_failure"} 1' in failing._metrics.render_prometheus()

    wrong_receipt = AL.AuditLog(
        path,
        keypair,
        anchor=lambda stream_id, sequence, digest: {
            "anchor_id": "w1",
            "stream_id": stream_id,
            "sequence": sequence,
            "digest": "00" * 32,
        },
        clock=lambda: 1,
    )
    with pytest.raises(AL.AuditAnchorError):
        _append(wrong_receipt)
    assert path.read_bytes() == before_bytes
    assert log.head() == before_head
    assert not path.with_name(path.name + ".pending").exists()


def test_audit_rejects_malformed_records_and_missing_anchor(tmp_path):
    witness = _witness(tmp_path)
    with pytest.raises(AL.AuditError):
        AL.AuditLog(tmp_path / "a.jsonl", _keypair(), anchor=None)
    log = AL.AuditLog(tmp_path / "a.jsonl", _keypair(), anchor=witness.anchor)
    with pytest.raises(AL.AuditError):
        _append(log, kind="")
    with pytest.raises(AL.AuditError):
        log.append(
            record_type="sign",
            caller="app-a",
            operation="sign",
            key_id="k1",
            algorithm="alg",
            request_digest="bad",
            outcome="authorized",
        )


def test_audit_pending_recovery_accepts_line_already_in_log(tmp_path):
    witness = _witness(tmp_path)
    keypair = _keypair()
    path = tmp_path / "audit.jsonl"
    log = AL.AuditLog(path, keypair, anchor=witness.anchor, clock=lambda: 1)
    record = _append(log)
    digest = record["record_hash"]
    line = path.read_text(encoding="utf-8")
    pending = path.with_name(path.name + ".pending")
    pending.write_text(
        __import__("json").dumps(
            {"sequence": 1, "digest": digest, "line": line},
            sort_keys=True,
            separators=(",", ":"),
        ),
        encoding="utf-8",
    )
    restarted = AL.AuditLog(path, keypair, anchor=witness.anchor, clock=lambda: 1)
    assert not pending.exists()
    assert restarted.head() == (1, digest)
    assert len(restarted.verify()) == 1
