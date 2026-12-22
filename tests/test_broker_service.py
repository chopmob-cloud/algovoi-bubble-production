# SPDX-License-Identifier: Apache-2.0
"""Tests for the Phase 2 out-of-process broker engine and Unix transport."""
from __future__ import annotations

import hashlib
import json
import os
import socket
import threading

import pytest

import audit_log as AL
import broker_client as BC
import broker_service as BS
import production_common as PC
import sats_canon
import witness as W


NOW = 1700000000
NONCE = "ab" * 32


def _witness(tmp_path, keypair=None):
    return W.Witness(
        keypair or PC.HybridKeyPair.generate(),
        tmp_path / "witness.json",
        host="h-witness",
        broker_host="h-broker",
        key_id="witness-1",
    )


def _setup(tmp_path, *, rate_limit=10, clock=lambda: NOW, anchor=None, state_path=None):
    broker_key = PC.HybridKeyPair.generate()
    caller_key = PC.HybridKeyPair.generate()
    signer = BS.SoftwareSigner("k1", PC.HybridKeyPair.generate())
    witness = _witness(tmp_path)
    audit_path = tmp_path / "audit.jsonl"
    audit = AL.AuditLog(
        audit_path,
        PC.HybridKeyPair.generate(),
        anchor=anchor or witness.anchor,
        clock=clock,
    )
    caller = BS.CallerPolicy(
        caller_id="app-a",
        public_key=caller_key.public,
        operations=("public_key", "sign", "health"),
        algorithms=(BS.SIGN_ALGORITHM,),
        key_ids=("k1",),
    )
    engine = BS.BrokerEngine(
        broker_key,
        [caller],
        audit=audit,
        state_path=state_path or tmp_path / "state.json",
        signers={"k1": signer},
        rate_limit=rate_limit,
        rate_window=60,
        max_clock_skew=30,
        clock=clock,
    )
    client = BC.BrokerClient(
        caller_id="app-a",
        caller_keypair=caller_key,
        broker_public=broker_key.public,
        pinned_fingerprint=BS.key_fingerprint(broker_key.public),
        transport=BC.DirectTransport(engine),
        clock=clock,
    )
    return engine, client, audit, caller_key, signer, broker_key, witness


def _request(
    caller_key,
    *,
    caller_id="app-a",
    operation="sign",
    key_id="k1",
    algorithm=BS.SIGN_ALGORITHM,
    nonce=NONCE,
    created_at=NOW,
    body=None,
):
    body = {"message_hex": b"hello".hex()} if body is None else body
    payload = {
        "protocol": BS.PROTOCOL,
        "caller_id": caller_id,
        "operation": operation,
        "key_id": key_id,
        "algorithm": algorithm,
        "nonce": nonce,
        "created_at": created_at,
        "body": body,
        "body_digest": hashlib.sha256(sats_canon.canonical_bytes(body)).hexdigest(),
    }
    return PC.sign_payload(caller_key, payload, era=0)


def test_signed_sign_request_verifies_response_and_audits_before_authority(tmp_path):
    engine, client, audit, caller_key, signer, broker_key, witness = _setup(tmp_path)
    response = client.request("sign", key_id="k1", body={"message_hex": b"hello".hex()})
    assert response["ok"] is True
    assert response["error"] == ""
    statement = response["result"]["statement"]
    assert PC.verify_signed_statement(statement, signer.public, expected_era=0)
    assert statement["payload"]["message_hex"] == b"hello".hex()
    records = audit.verify()
    assert len(records) == 1
    payload = records[0]["payload"]
    assert payload["record_type"] == "sign"
    assert payload["outcome"] == "authorized"
    assert payload["caller"] == "app-a"
    assert witness.head("broker-audit")["sequence"] == 1


def test_public_key_and_health_operations_are_signed_and_audited(tmp_path):
    engine, client, audit, caller_key, signer, broker_key, witness = _setup(tmp_path)
    public = client.request("public_key", key_id="k1", body={})
    assert public["ok"] is True
    assert public["result"]["public_key"] == signer.public.to_dict()
    health = client.request("health", key_id="k1", body={})
    assert health["ok"] is True
    assert health["result"]["status"] == "ok"
    assert [r["payload"]["record_type"] for r in audit.verify()] == [
        "public_key",
        "capability_request",
    ]


def test_auth_and_policy_refusals_fail_closed_and_are_audited(tmp_path):
    engine, client, audit, caller_key, signer, broker_key, witness = _setup(tmp_path)
    other_key = PC.HybridKeyPair.generate()
    cases = [
        (_request(caller_key, caller_id="ghost"), "unknown caller"),
        (_request(other_key), "invalid request signature"),
        (_request(caller_key, operation="ceremony"), "operation not allowed"),
        (_request(caller_key, algorithm="other-alg"), "algorithm not allowed"),
        (_request(caller_key, key_id="missing"), "unknown key"),
        (_request(caller_key, body={"message_hex": "zz"}), "invalid sign body"),
        (_request(caller_key, nonce="bad"), "nonce"),
        (_request(caller_key, created_at=NOW - 31), "stale request"),
        (_request(caller_key, body={"x": "a" * 40000}), "request body too large"),
    ]
    for request, fragment in cases:
        response = engine.handle_request(request)
        assert response["payload"]["ok"] is False, fragment
        assert fragment in response["payload"]["error"], response["payload"]["error"]
        assert PC.verify_signed_statement(
            response, broker_key.public, expected_era=0
        )
    records = audit.verify()
    assert records
    assert all(r["payload"]["outcome"] == "refused" for r in records)


def test_replay_nonce_and_rate_limit_persist_across_restart(tmp_path):
    engine, client, audit, caller_key, signer, broker_key, witness = _setup(
        tmp_path, rate_limit=2
    )
    state_path = tmp_path / "state.json"
    first = _request(caller_key, nonce="11" * 32, created_at=NOW)
    assert engine.handle_request(first)["payload"]["ok"] is True
    replay = engine.handle_request(first)
    assert replay["payload"]["ok"] is False
    assert "replayed nonce" in replay["payload"]["error"]
    second = _request(caller_key, nonce="22" * 32, created_at=NOW)
    third = _request(caller_key, nonce="33" * 32, created_at=NOW)
    assert engine.handle_request(second)["payload"]["ok"] is True
    limited = engine.handle_request(third)
    assert limited["payload"]["ok"] is False
    assert "rate limit exceeded" in limited["payload"]["error"]

    # A fresh engine with the same state path must remember nonce and rate.
    broker_key2 = broker_key
    engine2 = BS.BrokerEngine(
        broker_key2,
        [BS.CallerPolicy("app-a", caller_key.public, ("public_key", "sign", "health"), (BS.SIGN_ALGORITHM,), ("k1",))],
        audit=audit,
        state_path=state_path,
        signers={"k1": signer},
        rate_limit=2,
        rate_window=60,
        max_clock_skew=30,
        clock=lambda: NOW,
    )
    replay_after = engine2.handle_request(first)
    assert replay_after["payload"]["ok"] is False
    assert "replayed nonce" in replay_after["payload"]["error"] or "rate limit" in replay_after["payload"]["error"]


def test_audit_or_anchor_failure_blocks_authority(tmp_path):
    class FailingAnchor:
        def __call__(self, stream_id, sequence, digest):
            raise RuntimeError("anchor down")

    engine, client, audit, caller_key, signer, broker_key, witness = _setup(
        tmp_path, anchor=FailingAnchor()
    )
    request = _request(caller_key)
    with pytest.raises(AL.AuditAnchorError):
        engine.handle_request(request)
    assert audit.head() == (0, AL.GENESIS_HASH)
    audit_path = tmp_path / "audit.jsonl"
    assert not audit_path.exists() or audit_path.stat().st_size == 0


def test_unix_socket_end_to_end(tmp_path):
    if not hasattr(socket, "AF_UNIX"):
        pytest.skip("AF_UNIX unavailable on this host")
    engine, client, audit, caller_key, signer, broker_key, witness = _setup(tmp_path)
    socket_path = tmp_path / "broker.sock"
    server = BS.BrokerUnixServer(engine, socket_path)
    server.start()
    try:
        sock_client = BC.BrokerClient(
            caller_id="app-a",
            caller_keypair=caller_key,
            broker_public=broker_key.public,
            pinned_fingerprint=BS.key_fingerprint(broker_key.public),
            endpoint=f"unix://{socket_path}",
            clock=lambda: NOW,
        )
        response = sock_client.request(
            "sign", key_id="k1", body={"message_hex": b"socket".hex()}
        )
        assert response["ok"] is True
        statement = response["result"]["statement"]
        assert PC.verify_signed_statement(statement, signer.public, expected_era=0)
    finally:
        server.stop()
        if socket_path.exists():
            socket_path.unlink()


def test_caller_key_ids_are_enforced(tmp_path):
    engine, client, audit, caller_key, signer, broker_key, witness = _setup(tmp_path)
    extra_signer = BS.SoftwareSigner("k2", PC.HybridKeyPair.generate())
    restricted = BS.BrokerEngine(
        broker_key,
        [BS.CallerPolicy("app-a", caller_key.public, ("public_key", "sign"), (BS.SIGN_ALGORITHM,), ("k1",))],
        audit=audit,
        state_path=tmp_path / "restricted-state.json",
        signers={"k1": signer, "k2": extra_signer},
        clock=lambda: NOW,
    )
    response = restricted.handle_request(
        _request(caller_key, key_id="k2", nonce="aa" * 32)
    )
    assert response["payload"]["ok"] is False
    assert response["payload"]["error"] == "key not allowed"


def test_non_string_body_digest_is_refused_without_exception(tmp_path):
    engine, client, audit, caller_key, signer, broker_key, witness = _setup(tmp_path)
    body = {"message_hex": b"hello".hex()}
    payload = {
        "protocol": BS.PROTOCOL,
        "caller_id": "app-a",
        "operation": "sign",
        "key_id": "k1",
        "algorithm": BS.SIGN_ALGORITHM,
        "nonce": "bb" * 32,
        "created_at": NOW,
        "body": body,
        "body_digest": 123,
    }
    response = engine.handle_request(PC.sign_payload(caller_key, payload, era=0))
    assert response["payload"]["ok"] is False
    assert response["payload"]["error"] == "body digest mismatch"
