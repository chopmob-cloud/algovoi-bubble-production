# SPDX-License-Identifier: Apache-2.0
"""Tests for broker client pinning and response substitution refusal."""
from __future__ import annotations

import pytest

import audit_log as AL
import broker_client as BC
import broker_service as BS
import production_common as PC
import production_metrics as PM
import witness as W


NOW = 1700000000


def _engine(tmp_path, metrics=None):
    broker_key = PC.HybridKeyPair.generate()
    caller_key = PC.HybridKeyPair.generate()
    signer = BS.SoftwareSigner("k1", PC.HybridKeyPair.generate())
    witness = W.Witness(
        PC.HybridKeyPair.generate(),
        tmp_path / "w.json",
        host="h-witness",
        broker_host="h-broker",
    )
    audit = AL.AuditLog(
        tmp_path / "audit.jsonl",
        PC.HybridKeyPair.generate(),
        anchor=witness.anchor,
        clock=lambda: NOW,
    )
    engine = BS.BrokerEngine(
        broker_key,
        [BS.CallerPolicy("app-a", caller_key.public, ("public_key", "sign"), (BS.SIGN_ALGORITHM,), ("k1",))],
        audit=audit,
        state_path=tmp_path / "state.json",
        signers={"k1": signer},
        clock=lambda: NOW,
        metrics=metrics,
    )
    return engine, broker_key, caller_key, signer


def test_broker_refusal_increments_metrics(tmp_path):
    metrics = PM.ProductionMetrics()
    engine, _, _, _ = _engine(tmp_path, metrics)
    response = engine.handle_request("not-an-object")
    assert isinstance(response, dict)
    rendered = metrics.render_prometheus()
    assert 'broker_refusals_total{reason="bad_policy"} 1' in rendered


def test_client_refuses_wrong_pinned_broker_key_and_bad_response_signature(tmp_path):
    engine, broker_key, caller_key, signer = _engine(tmp_path)
    wrong_pin = BS.key_fingerprint(PC.HybridKeyPair.generate().public)
    with pytest.raises(BC.BrokerClientError):
        BC.BrokerClient(
            caller_id="app-a",
            caller_keypair=caller_key,
            broker_public=broker_key.public,
            pinned_fingerprint=wrong_pin,
            transport=BC.DirectTransport(engine),
            clock=lambda: NOW,
        )

    class RogueTransport:
        def exchange(self, request):
            response = engine.handle_request(request)
            # Re-sign the response with a different broker key.
            rogue = PC.HybridKeyPair.generate()
            return PC.sign_payload(rogue, response["payload"], era=0)

    client = BC.BrokerClient(
        caller_id="app-a",
        caller_keypair=caller_key,
        broker_public=broker_key.public,
        pinned_fingerprint=BS.key_fingerprint(broker_key.public),
        transport=RogueTransport(),
        clock=lambda: NOW,
    )
    with pytest.raises(BC.BrokerAuthError):
        client.request("sign", key_id="k1", body={"message_hex": b"x".hex()})


def test_client_refuses_response_bound_to_another_request(tmp_path):
    engine, broker_key, caller_key, signer = _engine(tmp_path)

    class MisdirectingTransport:
        def exchange(self, request):
            other = engine.handle_request(
                {
                    **request,
                    "payload": {
                        **request["payload"],
                        "nonce": "cc" * 32,
                    },
                }
            )
            return other

    client = BC.BrokerClient(
        caller_id="app-a",
        caller_keypair=caller_key,
        broker_public=broker_key.public,
        pinned_fingerprint=BS.key_fingerprint(broker_key.public),
        transport=MisdirectingTransport(),
        clock=lambda: NOW,
    )
    with pytest.raises(BC.BrokerAuthError):
        client.request("sign", key_id="k1", body={"message_hex": b"x".hex()})


def test_client_refuses_invalid_transport_payload(tmp_path):
    engine, broker_key, caller_key, signer = _engine(tmp_path)

    class BrokenTransport:
        def exchange(self, request):
            return {"not": "a-statement"}

    client = BC.BrokerClient(
        caller_id="app-a",
        caller_keypair=caller_key,
        broker_public=broker_key.public,
        pinned_fingerprint=BS.key_fingerprint(broker_key.public),
        transport=BrokenTransport(),
        clock=lambda: NOW,
    )
    with pytest.raises(BC.BrokerAuthError):
        client.request("health", key_id="k1", body={})
