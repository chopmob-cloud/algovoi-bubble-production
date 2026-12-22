# SPDX-License-Identifier: Apache-2.0
"""Tests for the Phase 3 transient ceremony coordinator and worker."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile

import pytest

import bubble_life as BL
import ceremony as CE
import production_metrics as PM
import era_custody as EC
import era_kdf as EK
import era_vault as EV
import germline_soma as GS
import production_common as PC

NOW = 1700000000
NONCE = "ab" * 32
SUITE = "bubble-production-ceremony-v1"


def _domains():
    keys = [PC.HybridKeyPair.generate() for _ in range(3)]
    return keys, {"d1": keys[0].public, "d2": keys[1].public, "d3": keys[2].public}


def _policy(domain_keys, *, k=2, n=3):
    return CE.CeremonyPolicy(
        k=k,
        n=n,
        domain_keys=domain_keys,
        allowed_actions=("derive_era_key", "seal", "open"),
        max_clock_skew=60,
        max_era=BL.MAX_EPOCH,
    )


def _request(root_commitment="11" * 32, **overrides):
    values = {
        "action": "derive_era_key",
        "root_commitment": root_commitment,
        "target_era": 4,
        "purpose": "era-use",
        "suite_id": SUITE,
        "certificate_id": "cert-1",
        "topology": {"k": 2, "n": 3, "domains": ["d1", "d2", "d3"]},
        "nonce": NONCE,
        "created_at": NOW,
    }
    values.update(overrides)
    return CE.make_ceremony_request(**values)


def _approvals(request, keys, domains=("d1", "d2")):
    return [
        CE.sign_ceremony_approval(keys[index], request, domain)
        for index, domain in enumerate(domains)
    ]


def _split():
    root = GS.create_soma_root()
    split = EC.split_root(root, threshold=2, shares=3)
    return root, split


def _operation(split, request, *, plaintext=b"ceremony-secret", blob=None):
    habitat = b"ceremony-habitat"
    vault_store = os.path.join(
        tempfile.gettempdir(),
        "bubble-ceremony-vault-" + request["root_commitment"][:16],
    )
    return {
        "shards": [base64.b64encode(shard).decode("ascii") for shard in split["shards"]],
        "metadata": split["metadata"],
        "habitat": habitat.hex(),
        "habitat_digest": hashlib.sha256(habitat).digest().hex(),
        "mlkem_ct_digest": hashlib.sha256(b"ct").digest().hex(),
        "purpose": request["purpose"],
        "plaintext": plaintext.hex(),
        "blob": blob.hex() if blob is not None else "",
        "vault_store": vault_store,
    }


def _coordinator(tmp_path, domain_keys, *, k=2, clock=lambda: NOW, metrics=None):
    return CE.CeremonyCoordinator(
        _policy(domain_keys, k=k),
        tmp_path / "ceremony-state.json",
        clock=clock,
        metrics=metrics,
    )


def test_ceremony_open_reads_legacy_root_derived_blob(tmp_path):
    root, split = _split()
    keys, domain_keys = _domains()
    request = _request(
        action="open",
        root_commitment=split["metadata"]["root_commitment"],
        certificate_id="cert-legacy-open",
        nonce="cd" * 32,
    )
    habitat = b"ceremony-habitat"
    legacy_blob = BL.seal(
        BL.key_at(root, request["target_era"]),
        b"legacy-ceremony-secret",
        epoch=request["target_era"],
        habitat=habitat,
    )
    coordinator = _coordinator(tmp_path, domain_keys)
    operation = _operation(split, request, blob=legacy_blob)
    opened = coordinator.execute(request, _approvals(request, keys), operation=operation)
    assert bytes.fromhex(opened["plaintext"]) == b"legacy-ceremony-secret"


def test_ceremony_derives_era_key_in_subprocess_without_returning_root(tmp_path):
    root, split = _split()
    keys, domain_keys = _domains()
    request = _request(root_commitment=split["metadata"]["root_commitment"])
    coordinator = _coordinator(tmp_path, domain_keys, metrics=PM.ProductionMetrics())
    result = coordinator.execute(
        request,
        _approvals(request, keys),
        operation=_operation(split, request),
    )
    expected = EK.derive_era_key(
        root,
        suite_id=SUITE,
        era=request["target_era"],
        habitat_digest=hashlib.sha256(b"ceremony-habitat").digest(),
        mlkem_ct_digest=hashlib.sha256(b"ct").digest(),
        purpose=request["purpose"],
    )
    assert bytes.fromhex(result["era_key"]) == expected
    serialized = json.dumps(result)
    assert root.hex() not in serialized
    rendered = coordinator._metrics.render_prometheus()
    assert "ceremony_latency_seconds " in rendered
    assert "root" not in result


def test_ceremony_seal_and_open_are_scoped_and_round_trip(tmp_path):
    root, split = _split()
    keys, domain_keys = _domains()
    request = _request(
        action="seal",
        root_commitment=split["metadata"]["root_commitment"],
        certificate_id="cert-seal",
    )
    coordinator = _coordinator(tmp_path, domain_keys)
    operation = _operation(split, request, plaintext=b"sealed-by-ceremony")
    sealed = coordinator.execute(request, _approvals(request, keys), operation=operation)
    # The sealed blob opens through the production era vault with the same shares.
    opened = EV.open_with_shares(
        bytes.fromhex(sealed["blob"]),
        store_path=coordinator.vault_store_path,
        shards=split["shards"],
        metadata=split["metadata"],
        era=request["target_era"],
        habitat=bytes.fromhex(operation["habitat"]),
    )
    assert opened == b"sealed-by-ceremony"
    assert root.hex() not in json.dumps(sealed)

    open_request = _request(
        action="open",
        root_commitment=split["metadata"]["root_commitment"],
        certificate_id="cert-open",
        nonce="cd" * 32,
    )
    open_operation = _operation(split, open_request, blob=bytes.fromhex(sealed["blob"]))
    opened_result = coordinator.execute(
        open_request, _approvals(open_request, keys), operation=open_operation
    )
    assert bytes.fromhex(opened_result["plaintext"]) == b"sealed-by-ceremony"


def test_ceremony_refuses_duplicate_certificate_nonce_bad_topology_and_stale(tmp_path):
    _root, split = _split()
    keys, domain_keys = _domains()
    coordinator = _coordinator(tmp_path, domain_keys)
    request = _request(root_commitment=split["metadata"]["root_commitment"])
    coordinator.execute(request, _approvals(request, keys), operation=_operation(split, request))
    duplicate_cert = _request(
        root_commitment=split["metadata"]["root_commitment"], nonce="cd" * 32
    )
    with pytest.raises(CE.CeremonyReplayError):
        coordinator.execute(
            duplicate_cert,
            _approvals(duplicate_cert, keys),
            operation=_operation(split, duplicate_cert),
        )
    duplicate_nonce = _request(
        root_commitment=split["metadata"]["root_commitment"], certificate_id="cert-2"
    )
    with pytest.raises(CE.CeremonyReplayError):
        coordinator.execute(
            duplicate_nonce,
            _approvals(duplicate_nonce, keys),
            operation=_operation(split, duplicate_nonce),
        )
    bad_topology = _request(
        root_commitment=split["metadata"]["root_commitment"],
        certificate_id="cert-3",
        nonce="ef" * 32,
    )
    bad_topology["topology"] = {"k": 1, "n": 3, "domains": ["d1", "d2", "d3"]}
    with pytest.raises(CE.CeremonyPolicyError):
        coordinator.execute(
            bad_topology,
            _approvals(bad_topology, keys),
            operation=_operation(split, bad_topology),
        )
    stale = _request(
        root_commitment=split["metadata"]["root_commitment"],
        certificate_id="cert-4",
        nonce="12" * 32,
        created_at=NOW - 61,
    )
    with pytest.raises(CE.CeremonyPolicyError):
        coordinator.execute(stale, _approvals(stale, keys), operation=_operation(split, stale))


def test_ceremony_requires_distinct_registered_domains_and_valid_approvals(tmp_path):
    _root, split = _split()
    keys, domain_keys = _domains()
    coordinator = _coordinator(tmp_path, domain_keys, k=2)
    request = _request(
        root_commitment=split["metadata"]["root_commitment"]
    )
    with pytest.raises(CE.CeremonyPolicyError):
        coordinator.execute(
            request,
            [CE.sign_ceremony_approval(keys[0], request, "d1")],
            operation=_operation(split, request),
        )
    duplicate_domain = [
        CE.sign_ceremony_approval(keys[0], request, "d1"),
        CE.sign_ceremony_approval(keys[0], request, "d1"),
    ]
    with pytest.raises(CE.CeremonyPolicyError):
        coordinator.execute(
            request, duplicate_domain, operation=_operation(split, request)
        )
    unregistered = [
        CE.sign_ceremony_approval(keys[0], request, "d1"),
        CE.sign_ceremony_approval(keys[1], request, "d9"),
    ]
    with pytest.raises(CE.CeremonyPolicyError):
        coordinator.execute(
            request, unregistered, operation=_operation(split, request)
        )
    wrong_request = _request(
        root_commitment=split["metadata"]["root_commitment"],
        certificate_id="cert-other",
    )
    wrong_approval = [
        CE.sign_ceremony_approval(keys[0], wrong_request, "d1"),
        CE.sign_ceremony_approval(keys[1], request, "d2"),
    ]
    with pytest.raises(CE.CeremonyPolicyError):
        coordinator.execute(
            request, wrong_approval, operation=_operation(split, request)
        )


def test_ceremony_refuses_below_threshold_bad_root_and_root_return_action(tmp_path):
    root, split = _split()
    keys, domain_keys = _domains()
    coordinator = _coordinator(tmp_path, domain_keys, k=2)
    request = _request(root_commitment=split["metadata"]["root_commitment"])
    below = _operation(split, request)
    below["shards"] = below["shards"][:1]
    with pytest.raises(CE.CeremonyWorkerError):
        coordinator.execute(request, _approvals(request, keys), operation=below)
    wrong_root = _request(
        root_commitment="00" * 32,
        certificate_id="cert-wrong-root",
        nonce="22" * 32,
    )
    with pytest.raises(CE.CeremonyWorkerError):
        coordinator.execute(
            wrong_root,
            _approvals(wrong_root, keys),
            operation=_operation(split, wrong_root),
        )
    root_request = _request(
        action="root",
        root_commitment=split["metadata"]["root_commitment"],
        certificate_id="cert-root",
        nonce="33" * 32,
    )
    with pytest.raises(CE.CeremonyPolicyError):
        coordinator.execute(
            root_request,
            _approvals(root_request, keys),
            operation=_operation(split, root_request),
        )


def test_worker_refuses_root_operation_and_invalid_operation_payload():
    payload = {"request": {"action": "root"}, "operation": {}}
    result = subprocess.run(
        [sys.executable, "-m", "ceremony_worker"],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=CE.worker_environment(),
        timeout=30,
    )
    output = json.loads(result.stdout.strip().splitlines()[-1])
    assert output["ok"] is False
    assert "action" in output["error"]


def test_ceremony_cross_coordinator_replay_is_refused(tmp_path):
    root, split = _split()
    keys, domain_keys = _domains()
    request = _request(
        root_commitment=split["metadata"]["root_commitment"],
        certificate_id="cert-race",
        nonce="cd" * 32,
    )
    approvals = _approvals(request, keys)
    operation = _operation(split, request)
    first = _coordinator(tmp_path, domain_keys)
    second = _coordinator(tmp_path, domain_keys)
    first.execute(request, approvals, operation=operation)
    with pytest.raises(CE.CeremonyReplayError):
        second.execute(request, approvals, operation=operation)


def test_ceremony_deleted_state_after_use_is_refused(tmp_path):
    root, split = _split()
    keys, domain_keys = _domains()
    request = _request(
        root_commitment=split["metadata"]["root_commitment"],
        certificate_id="cert-deleted",
        nonce="ef" * 32,
    )
    approvals = _approvals(request, keys)
    operation = _operation(split, request)
    coordinator = _coordinator(tmp_path, domain_keys)
    coordinator.execute(request, approvals, operation=operation)
    (tmp_path / "ceremony-state.json").unlink()
    with pytest.raises(CE.CeremonyError):
        coordinator.execute(request, approvals, operation=operation)


def test_ceremony_worker_environment_is_allowlisted(monkeypatch):
    monkeypatch.setenv("BUBBLE_TEST_SECRET", "must-not-leak")
    env = CE.worker_environment()
    assert "BUBBLE_TEST_SECRET" not in env
    from pathlib import Path as _Path

    expected = {
        str(_Path(CE.__file__).resolve().parent),
        str(_Path(BL.__file__).resolve().parent),
    }
    assert set(env["PYTHONPATH"].split(CE.os.pathsep)) == expected
