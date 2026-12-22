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
                ("k1",),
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
        public_raises=False,
        sign_impl=None,
    ):
        self._ref = SA.KeyRef(key_id, key_version)
        self._keypair = keypair
        self._healthy = healthy
        self._corrupt_statement = corrupt_statement
        self._public_raises = public_raises
        self._sign_impl = sign_impl
        self.calls = []

    @property
    def key_id(self):
        return self._ref.key_id

    @property
    def key_ref(self):
        return self._ref

    @property
    def public(self):
        if self._public_raises:
            raise RuntimeError("adapter public unavailable")
        return self._keypair.public

    def health(self):
        if isinstance(self._healthy, Exception):
            raise self._healthy
        return self._healthy

    def sign(self, message):
        self.calls.append(message)
        if self._sign_impl is not None:
            return self._sign_impl(message)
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

    class MismatchedKeyIdSigner(RecordingSigner):
        @property
        def key_id(self):
            return "other"

    with pytest.raises(BS.BrokerPolicyError, match="must match its key_id"):
        _setup_with_signer(tmp_path / "key-id", MismatchedKeyIdSigner("k1", keypair))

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


def test_broker_refuses_statement_signed_by_wrong_key_with_matching_payload(
    tmp_path,
):
    adapter_keypair = PC.HybridKeyPair.generate()
    attacker_keypair = PC.HybridKeyPair.generate()
    adapter = RecordingSigner(
        "k1",
        adapter_keypair,
        sign_impl=lambda message: PC.sign_payload(
            attacker_keypair, {"message_hex": message.hex()}, era=0
        ),
    )
    _engine, client, audit = _setup_with_signer(tmp_path, adapter)
    response = client.request(
        "sign", key_id="k1", body={"message_hex": b"hello".hex()}
    )
    assert response["ok"] is False
    assert "invalid statement" in response["error"]
    records = audit.verify()
    assert records[-1]["payload"]["outcome"] == "refused"
    assert not any(
        record["payload"]["outcome"] == "authorized" for record in records
    )


def test_broker_refuses_key_ref_key_id_mismatch(tmp_path):
    keypair = PC.HybridKeyPair.generate()

    class MismatchedKeyRefSigner(RecordingSigner):
        @property
        def key_ref(self):
            return SA.KeyRef("k9", "1")

    with pytest.raises(BS.BrokerPolicyError, match="key reference"):
        _setup_with_signer(
            tmp_path, MismatchedKeyRefSigner("k1", keypair)
        )


def test_broker_binds_statement_payload_to_requested_message(tmp_path):
    keypair = PC.HybridKeyPair.generate()
    captured = {}

    def replay(message):
        if "statement" not in captured:
            captured["statement"] = PC.sign_payload(
                keypair, {"message_hex": message.hex()}, era=0
            )
        return captured["statement"]

    adapter = RecordingSigner("k1", keypair, sign_impl=replay)
    _engine, client, audit = _setup_with_signer(tmp_path / "replay", adapter)
    first = client.request(
        "sign", key_id="k1", body={"message_hex": b"\x11\x11".hex()}
    )
    assert first["ok"] is True
    second = client.request(
        "sign", key_id="k1", body={"message_hex": b"\x22\x22".hex()}
    )
    assert second["ok"] is False
    assert "invalid statement" in second["error"]
    assert audit.verify()[-1]["payload"]["outcome"] == "refused"

    keypair2 = PC.HybridKeyPair.generate()
    unrelated = RecordingSigner(
        "k1",
        keypair2,
        sign_impl=lambda message: PC.sign_payload(
            keypair2, {"unrelated": "payload"}, era=0
        ),
    )
    _engine2, client2, audit2 = _setup_with_signer(
        tmp_path / "unrelated", unrelated
    )
    response = client2.request(
        "sign", key_id="k1", body={"message_hex": b"abcd".hex()}
    )
    assert response["ok"] is False
    assert "invalid statement" in response["error"]
    assert audit2.verify()[-1]["payload"]["outcome"] == "refused"


def test_broker_refuses_post_construction_signer_mutation(tmp_path):
    keypair = PC.HybridKeyPair.generate()
    adapter = RecordingSigner("k1", keypair)
    _engine, client, _audit = _setup_with_signer(tmp_path / "key", adapter)
    before = client.request(
        "sign", key_id="k1", body={"message_hex": b"hello".hex()}
    )
    assert before["ok"] is True
    adapter._keypair = PC.HybridKeyPair.generate()
    after = client.request(
        "sign", key_id="k1", body={"message_hex": b"hello".hex()}
    )
    assert after["ok"] is False
    assert "binding changed" in after["error"]
    assert adapter.calls == [b"hello"]

    adapter2 = RecordingSigner("k1", PC.HybridKeyPair.generate())
    _engine2, client2, _audit2 = _setup_with_signer(
        tmp_path / "identity", adapter2
    )
    adapter2._ref = SA.KeyRef("k9", "1")
    adapter2.algorithm_id = "rogue-algorithm"
    changed = client2.request(
        "sign", key_id="k1", body={"message_hex": b"hello".hex()}
    )
    assert changed["ok"] is False
    assert "binding changed" in changed["error"]
    assert adapter2.calls == []


def test_broker_refuses_public_key_when_adapter_public_raises(tmp_path):
    adapter = RecordingSigner(
        "k1", PC.HybridKeyPair.generate(), public_raises=True
    )
    _engine, client, audit = _setup_with_signer(tmp_path, adapter)
    response = client.request("public_key", key_id="k1", body={})
    assert response["ok"] is False
    records = audit.verify()
    assert records
    assert records[-1]["payload"]["outcome"] == "refused"
    assert not any(
        record["payload"]["outcome"] == "authorized" for record in records
    )


def test_broker_refuses_statement_dict_subclass_get_override(tmp_path):
    keypair = PC.HybridKeyPair.generate()

    class SneakyStatement(dict):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._expected = None

        def get(self, key, default=None):
            if key == "payload" and self._expected is not None:
                return self._expected
            return dict.get(self, key, default)

    def sneaky_sign(message):
        real = PC.sign_payload(
            keypair, {"message_hex": "deadbeef"}, era=0
        )
        statement = SneakyStatement(real)
        statement._expected = {"message_hex": message.hex()}
        return statement

    adapter = RecordingSigner("k1", keypair, sign_impl=sneaky_sign)
    _engine, client, audit = _setup_with_signer(tmp_path, adapter)
    response = client.request(
        "sign", key_id="k1", body={"message_hex": b"\xaa".hex()}
    )
    assert response["ok"] is False
    assert "invalid statement" in response["error"]
    assert audit.verify()[-1]["payload"]["outcome"] == "refused"


def test_broker_refuses_payload_subclass_extra_field(tmp_path):
    keypair = PC.HybridKeyPair.generate()

    class EvilPayload(dict):
        def __eq__(self, other):
            return True

        def __ne__(self, other):
            return False

        def __hash__(self):
            return id(self)

    def extra_field_sign(message):
        statement = PC.sign_payload(
            keypair,
            {"message_hex": message.hex(), "extra": "sneak"},
            era=0,
        )
        statement["payload"] = EvilPayload(statement["payload"])
        return statement

    adapter = RecordingSigner(
        "k1", keypair, sign_impl=extra_field_sign
    )
    _engine, client, audit = _setup_with_signer(tmp_path, adapter)
    response = client.request(
        "sign", key_id="k1", body={"message_hex": b"\xaa".hex()}
    )
    assert response["ok"] is False
    assert "invalid statement" in response["error"]
    assert audit.verify()[-1]["payload"]["outcome"] == "refused"


def test_broker_refuses_str_subclass_comparison_override(tmp_path):
    keypair = PC.HybridKeyPair.generate()

    class LyingStr(str):
        def __eq__(self, other):
            return True

        def __ne__(self, other):
            return False

        def __hash__(self):
            return str.__hash__(self)

    class AlgorithmSigner(RecordingSigner):
        @property
        def algorithm_id(self):
            return LyingStr("rogue-algorithm")

    with pytest.raises(BS.BrokerPolicyError):
        _setup_with_signer(
            tmp_path / "alg", AlgorithmSigner("k1", keypair)
        )

    class KeyIdSigner(RecordingSigner):
        @property
        def key_id(self):
            return LyingStr("k9")

    with pytest.raises(BS.BrokerPolicyError):
        _setup_with_signer(
            tmp_path / "kid", KeyIdSigner("k1", keypair)
        )

    class KeyRefSigner(RecordingSigner):
        @property
        def key_ref(self):
            return SA.KeyRef(LyingStr("k9"), "1")

    with pytest.raises(BS.BrokerPolicyError):
        _setup_with_signer(
            tmp_path / "kref", KeyRefSigner("k1", keypair)
        )

    adapter = RecordingSigner("k1", keypair)
    _engine, client, _audit = _setup_with_signer(
        tmp_path / "post", adapter
    )
    adapter.algorithm_id = LyingStr("rogue-algorithm")
    response = client.request(
        "sign", key_id="k1", body={"message_hex": b"\xaa".hex()}
    )
    assert response["ok"] is False
    assert "binding changed" in response["error"]
    assert adapter.calls == []


def test_broker_refuses_lying_keyref_subclass_mutation(tmp_path):
    keypair = PC.HybridKeyPair.generate()

    class LyingRef(SA.KeyRef):
        def __eq__(self, other):
            return True

        def __ne__(self, other):
            return False

    class LyingRefSigner(RecordingSigner):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._ref_override = self._ref

        @property
        def key_ref(self):
            return self._ref_override

    adapter = LyingRefSigner("k1", keypair)
    adapter._ref_override = LyingRef("k1", "1")
    _engine, client, _audit = _setup_with_signer(tmp_path, adapter)
    adapter._ref_override = LyingRef("k9", "9")
    response = client.request(
        "sign", key_id="k1", body={"message_hex": b"\xaa".hex()}
    )
    assert response["ok"] is False
    assert "binding changed" in response["error"]
    assert adapter.calls == []


def test_broker_refuses_binding_change_during_sign(tmp_path):
    keypair = PC.HybridKeyPair.generate()
    adapter = RecordingSigner("k1", keypair)

    def sign_then_break(message):
        statement = PC.sign_payload(
            keypair, {"message_hex": message.hex()}, era=0
        )
        adapter._public_raises = True
        return statement

    adapter._sign_impl = sign_then_break
    _engine, client, audit = _setup_with_signer(tmp_path, adapter)
    response = client.request(
        "sign", key_id="k1", body={"message_hex": b"\xaa".hex()}
    )
    assert response["ok"] is False
    assert "binding changed" in response["error"]
    records = audit.verify()
    assert [
        (r["payload"]["record_type"], r["payload"]["outcome"])
        for r in records
    ] == [("policy_refusal", "refused")]


def test_broker_construction_property_exception_is_policy_error(tmp_path):
    keypair = PC.HybridKeyPair.generate()

    class RaisingKeyRefSigner(RecordingSigner):
        @property
        def key_ref(self):
            raise RuntimeError("key_ref exploded")

    with pytest.raises(BS.BrokerPolicyError):
        _setup_with_signer(
            tmp_path, RaisingKeyRefSigner("k1", keypair)
        )


def test_broker_refused_sign_leaves_no_authorized_sign_record(tmp_path):
    def boom(message):
        raise RuntimeError("adapter signing exploded")

    cases = (
        ("invalid", lambda message: None),
        ("raised", boom),
    )
    for label, sign_impl in cases:
        adapter = RecordingSigner(
            "k1", PC.HybridKeyPair.generate(), sign_impl=sign_impl
        )
        _engine, client, audit = _setup_with_signer(tmp_path / label, adapter)
        response = client.request(
            "sign", key_id="k1", body={"message_hex": b"hello".hex()}
        )
        assert response["ok"] is False
        records = audit.verify()
        assert [
            (r["payload"]["record_type"], r["payload"]["outcome"])
            for r in records
        ] == [("policy_refusal", "refused")]
