# SPDX-License-Identifier: Apache-2.0
"""Contract tests for the production signer adapter boundary."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

import audit_log as AL
import broker_client as BC
import broker_service as BS
import production_common as PC
import signer_adapter as SA
import witness as W


NOW = 1700000000


def _setup_with_signer(tmp_path, signer):
    broker_key = PC.HybridKeyPair.generate()
    caller_key = PC.HybridKeyPair.generate()
    witness = W.Witness(
        PC.HybridKeyPair.generate(),
        tmp_path / "status.json",
        host="h-witness",
        broker_host="h-broker",
        key_id="witness-1",
    )
    audit = AL.AuditLog(
        tmp_path / "audit.jsonl",
        PC.HybridKeyPair.generate(),
        anchor=witness.anchor,
        clock=lambda: NOW,
    )
    engine = BS.BrokerEngine(
        broker_key,
        [
            BS.CallerPolicy(
                "app-a",
                caller_key.public,
                ("public_key", "sign"),
                (BS.SIGN_ALGORITHM,),
            )
        ],
        audit=audit,
        state_path=tmp_path / "state.json",
        signers={"k1": signer},
        clock=lambda: NOW,
        max_clock_skew=30,
    )
    client = BC.BrokerClient(
        caller_id="app-a",
        caller_keypair=caller_key,
        broker_public=broker_key.public,
        pinned_fingerprint=BS.key_fingerprint(broker_key.public),
        transport=BC.DirectTransport(engine),
        clock=lambda: NOW,
    )
    return engine, client, audit


class RecordingSigner(SA.SignerProvider):
    """First-party test adapter proving the broker is not tied to one class."""

    algorithm_id = BS.SIGN_ALGORITHM

    def __init__(
        self,
        key_id,
        keypair,
        *,
        key_version="1",
        healthy=True,
        corrupt_statement=False,
    ):
        self._ref = SA.KeyRef(key_id, key_version)
        self._keypair = keypair
        self._healthy = healthy
        self._corrupt_statement = corrupt_statement
        self.calls = []

    @property
    def key_id(self):
        return self._ref.key_id

    @property
    def key_ref(self):
        return self._ref

    @property
    def public(self):
        return self._keypair.public

    def health(self):
        if isinstance(self._healthy, Exception):
            raise self._healthy
        return self._healthy

    def sign(self, message):
        self.calls.append(message)
        statement = PC.sign_payload(
            self._keypair, {"message_hex": message.hex()}, era=0
        )
        if self._corrupt_statement:
            statement = {
                **statement,
                "payload": {"message_hex": "00"},
            }
        return statement


def test_software_signer_contract_signs_and_hides_private_material():
    keypair = PC.HybridKeyPair.generate()
    signer = BS.SoftwareSigner("k1", keypair, key_version="2026-01")
    assert isinstance(signer, SA.SignerProvider)
    assert signer.algorithm_id == BS.SIGN_ALGORITHM
    assert signer.key_id == "k1"
    assert signer.key_ref == SA.KeyRef("k1", "2026-01")
    assert signer.public == keypair.public
    assert signer.health() is True
    statement = signer.sign(b"hello")
    assert PC.verify_signed_statement(
        statement, signer.public, expected_era=0
    )
    assert statement["payload"] == {"message_hex": b"hello".hex()}
    assert "private" in repr(signer)
    with pytest.raises(SA.SignerAdapterError):
        signer.sign(b"")
    with pytest.raises(SA.SignerAdapterError):
        signer.sign("not bytes")


@pytest.mark.parametrize("bad", ["", "has space", "x" * 65, "bad\n", None])
def test_key_ref_refuses_malformed_key_ids(bad):
    with pytest.raises(SA.SignerAdapterError):
        SA.KeyRef(bad)


@pytest.mark.parametrize("bad", ["", "v 1", "x" * 33, "bad\n", None])
def test_key_ref_refuses_malformed_versions(bad):
    with pytest.raises(SA.SignerAdapterError):
        SA.KeyRef("k1", bad)


def test_broker_accepts_custom_signer_adapter_and_verifies_response(tmp_path):
    adapter = RecordingSigner("k1", PC.HybridKeyPair.generate())
    _engine, client, audit = _setup_with_signer(tmp_path, adapter)
    response = client.request(
        "sign", key_id="k1", body={"message_hex": b"hello".hex()}
    )
    assert response["ok"] is True
    assert response["error"] == ""
    statement = response["result"]["statement"]
    assert PC.verify_signed_statement(
        statement, adapter.public, expected_era=0
    )
    assert adapter.calls == [b"hello"]
    assert audit.verify()[0]["payload"]["record_type"] == "sign"


def test_broker_refuses_non_adapter_or_mismatched_signer(tmp_path):
    keypair = PC.HybridKeyPair.generate()
    duck = SimpleNamespace(
        key_id="k1",
        algorithm_id=BS.SIGN_ALGORITHM,
        key_ref=SA.KeyRef("k1", "1"),
        public=keypair.public,
        health=lambda: True,
        sign=lambda message: PC.sign_payload(
            keypair, {"message_hex": message.hex()}, era=0
        ),
    )
    with pytest.raises(BS.BrokerPolicyError):
        _setup_with_signer(tmp_path / "duck", duck)

    wrong_key = RecordingSigner("other", keypair)
    with pytest.raises(BS.BrokerPolicyError):
        _setup_with_signer(tmp_path / "key", wrong_key)

    class WrongAlgorithmSigner(RecordingSigner):
        algorithm_id = "other-algorithm"

    wrong_algorithm = WrongAlgorithmSigner("k1", keypair)
    with pytest.raises(BS.BrokerPolicyError):
        _setup_with_signer(tmp_path / "algorithm", wrong_algorithm)

    class BadKeyRefSigner(RecordingSigner):
        @property
        def key_ref(self):
            return "k1"

    bad_key_ref = BadKeyRefSigner("k1", keypair)
    with pytest.raises(BS.BrokerPolicyError):
        _setup_with_signer(tmp_path / "key-ref", bad_key_ref)


def test_broker_refuses_unhealthy_adapter_without_calling_sign(tmp_path):
    unhealthy = RecordingSigner("k1", PC.HybridKeyPair.generate(), healthy=False)
    _engine, client, audit = _setup_with_signer(tmp_path / "down", unhealthy)
    response = client.request(
        "sign", key_id="k1", body={"message_hex": b"hello".hex()}
    )
    assert response["ok"] is False
    assert "sign provider unavailable" in response["error"]
    assert unhealthy.calls == []
    assert audit.verify()[-1]["payload"]["outcome"] == "refused"

    raising = RecordingSigner(
        "k1",
        PC.HybridKeyPair.generate(),
        healthy=RuntimeError("provider unavailable"),
    )
    _engine2, client2, audit2 = _setup_with_signer(tmp_path / "raise", raising)
    response2 = client2.request(
        "public_key", key_id="k1", body={}
    )
    assert response2["ok"] is False
    assert "sign provider unavailable" in response2["error"]
    assert audit2.verify()[-1]["payload"]["outcome"] == "refused"

    truthy = RecordingSigner("k1", PC.HybridKeyPair.generate(), healthy=1)
    _engine3, client3, _audit3 = _setup_with_signer(tmp_path / "truthy", truthy)
    response3 = client3.request(
        "sign", key_id="k1", body={"message_hex": b"hello".hex()}
    )
    assert response3["ok"] is False
    assert "sign provider unavailable" in response3["error"]
    assert truthy.calls == []


def test_broker_refuses_adapter_returning_invalid_statement(tmp_path):
    adapter = RecordingSigner(
        "k1",
        PC.HybridKeyPair.generate(),
        corrupt_statement=True,
    )
    _engine, client, audit = _setup_with_signer(tmp_path, adapter)
    response = client.request(
        "sign", key_id="k1", body={"message_hex": b"hello".hex()}
    )
    assert response["ok"] is False
    assert "invalid statement" in response["error"]
    assert response["error"] != "sign provider failed"
    assert adapter.calls == [b"hello"]
    assert audit.verify()[-1]["payload"]["outcome"] == "refused"
