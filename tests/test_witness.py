# SPDX-License-Identifier: Apache-2.0
"""Tests for the Phase 3 separate-host witness anchor."""
from __future__ import annotations

import pytest

import production_common as PC
import production_metrics as PM
import witness as W


def test_witness_conflicts_increment_metrics(tmp_path):
    m = PM.ProductionMetrics()
    w = W.Witness(
        PC.HybridKeyPair.generate(),
        tmp_path / "witness.json",
        host="h-witness",
        broker_host="h-broker",
        key_id="witness-1",
        metrics=m,
    )
    w.anchor("broker-audit", 1, "11" * 32)
    with pytest.raises(W.WitnessConflictError):
        w.anchor("broker-audit", 1, "22" * 32)
    with pytest.raises(W.WitnessRollbackError):
        w.anchor("broker-audit", 3, "33" * 32)
    rendered = m.render_prometheus()
    assert 'witness_conflicts_total{reason="witness_conflict"} 1' in rendered
    assert 'witness_conflicts_total{reason="head_conflict"} 1' in rendered


def _witness(tmp_path, keypair=None):
    return W.Witness(
        keypair or PC.HybridKeyPair.generate(),
        tmp_path / "witness.json",
        host="h-witness",
        broker_host="h-broker",
        key_id="witness-1",
    )


def test_witness_anchors_ordered_heads_and_returns_verifiable_receipt(tmp_path):
    keypair = PC.HybridKeyPair.generate()
    witness = _witness(tmp_path, keypair)
    first = witness.anchor("broker-audit", 1, "11" * 32)
    second = witness.anchor("broker-audit", 2, "22" * 32)
    assert first["sequence"] == 1 and first["digest"] == "11" * 32
    assert second["sequence"] == 2
    assert W.verify_receipt(first, witness.public)
    assert W.verify_receipt(second, witness.public)
    assert witness.head("broker-audit")["digest"] == "22" * 32
    # A retry of the same head is idempotent and does not advance state.
    retry = witness.anchor("broker-audit", 2, "22" * 32)
    assert retry == second
    assert witness.head("broker-audit")["sequence"] == 2


def test_witness_refuses_rollback_gap_conflict_and_receipt_tamper(tmp_path):
    witness = _witness(tmp_path)
    witness.anchor("broker-audit", 1, "11" * 32)
    witness.anchor("broker-audit", 2, "22" * 32)
    with pytest.raises(W.WitnessRollbackError):
        witness.anchor("broker-audit", 1, "11" * 32)
    with pytest.raises(W.WitnessRollbackError):
        witness.anchor("broker-audit", 4, "44" * 32)
    with pytest.raises(W.WitnessConflictError):
        witness.anchor("broker-audit", 2, "33" * 32)
    receipt = witness.anchor("broker-audit", 2, "22" * 32)
    tampered = {**receipt, "digest": "99" * 32}
    assert W.verify_receipt(tampered, witness.public) is False
    other = PC.HybridKeyPair.generate()
    assert W.verify_receipt(receipt, other.public) is False


def test_witness_requires_separate_host_and_persists_heads(tmp_path):
    with pytest.raises(W.WitnessError):
        W.Witness(
            PC.HybridKeyPair.generate(),
            tmp_path / "w.json",
            host="h-broker",
            broker_host="h-broker",
            key_id="w1",
        )
    with pytest.raises(W.WitnessError):
        W.Witness(
            PC.HybridKeyPair.generate(),
            tmp_path / "w-case.json",
            host="H-BROKER",
            broker_host="h-broker",
            key_id="w1",
        )
    with pytest.raises(W.WitnessError):
        W.Witness(
            PC.HybridKeyPair.generate(),
            tmp_path / "w-dot.json",
            host="h-broker.",
            broker_host="h-broker",
            key_id="w1",
        )
    keypair = PC.HybridKeyPair.generate()
    path = tmp_path / "w.json"
    first = W.Witness(
        keypair, path, host="h-witness", broker_host="h-broker", key_id="w1"
    )
    first.anchor("s", 1, "aa" * 32)
    second = W.Witness(
        keypair, path, host="h-witness", broker_host="h-broker", key_id="w1"
    )
    assert second.head("s")["sequence"] == 1
    with pytest.raises(W.WitnessConflictError):
        second.anchor("s", 1, "bb" * 32)


def test_stale_witness_instance_reloads_and_cannot_overwrite_head(tmp_path):
    keypair = PC.HybridKeyPair.generate()
    path = tmp_path / "w.json"
    live = W.Witness(
        keypair, path, host="h-witness", broker_host="h-broker", key_id="w1"
    )
    live.anchor("s", 1, "11" * 32)
    stale = W.Witness(
        keypair, path, host="h-witness", broker_host="h-broker", key_id="w1"
    )
    live.anchor("s", 2, "22" * 32)
    with pytest.raises(W.WitnessConflictError):
        stale.anchor("s", 2, "33" * 32)
    fresh = W.Witness(
        keypair, path, host="h-witness", broker_host="h-broker", key_id="w1"
    )
    head = fresh.head("s")
    assert head is not None
    assert head["sequence"] == 2
    assert head["digest"] == "22" * 32


def test_witness_rejects_malformed_inputs(tmp_path):
    witness = _witness(tmp_path)
    with pytest.raises(W.WitnessError):
        witness.anchor("", 1, "11" * 32)
    with pytest.raises(W.WitnessError):
        witness.anchor("s", 0, "11" * 32)
    with pytest.raises(W.WitnessError):
        witness.anchor("s", 1, "not-a-digest")
