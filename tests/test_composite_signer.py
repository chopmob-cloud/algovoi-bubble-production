# SPDX-License-Identifier: Apache-2.0
"""Tests for the composite PKCS#11/KMS hybrid signer facade."""
from __future__ import annotations

import sign_binding as SB
import production_common as PC
from signer_adapter import KeyRef, SignerAdapterError
import composite_signer as CS


class FakeBackend:
    def __init__(
        self,
        key,
        *,
        supported=True,
        healthy=True,
        sign_fail=False,
        sign_override=None,
    ):
        self.key = key
        self.supported = supported
        self.healthy = healthy
        self.sign_fail = sign_fail
        self.sign_override = sign_override
        self.sign_calls = 0

    def capability(self, key_ref, role):
        return self.supported

    def health(self):
        return self.healthy

    def public_bytes(self, key_ref):
        return self.key.public_key().public_bytes_raw()

    def sign(self, key_ref, message):
        self.sign_calls += 1
        if self.sign_fail:
            raise RuntimeError("TOP-SECRET-PROVIDER-TOKEN")
        if self.sign_override is not None:
            return self.sign_override
        return self.key.sign(message)


def _half(backend, key_id, *, kind=CS.PKCS11SigningHalf, role="classical"):
    return kind(backend, KeyRef(key_id, "1"), role=role)


def _signer(*, classical=None, pqc=None):
    classical_backend = FakeBackend(classical or SB.new_key())
    pqc_backend = FakeBackend(pqc or SB.new_pqc_key())
    return CS.CompositeHybridSigner(
        "hybrid-k1",
        _half(classical_backend, "ed-k1", role="classical"),
        _half(pqc_backend, "pqc-k1", kind=CS.KmsSigningHalf, role="pqc"),
    )


def test_composite_pkcs11_classical_and_kms_pqc_sign_and_verify():
    signer = _signer()
    statement = signer.sign(b"hello")
    assert statement["suite_id"] == "bubble-production-v1"
    assert statement["era"] == 0
    assert statement["payload"] == {"message_hex": b"hello".hex()}
    assert PC.verify_signed_statement(statement, signer.public, expected_era=0)
    assert signer.key_id == "hybrid-k1"
    assert signer.key_ref == KeyRef("hybrid-k1", "1")


def test_composite_can_use_kms_classical_and_pkcs11_pqc():
    signer = CS.CompositeHybridSigner(
        "hybrid-k2",
        _half(FakeBackend(SB.new_key()), "ed-kms", kind=CS.KmsSigningHalf, role="classical"),
        _half(FakeBackend(SB.new_pqc_key()), "pqc-token", kind=CS.PKCS11SigningHalf, role="pqc"),
    )
    statement = signer.sign(b"mixed")
    assert PC.verify_signed_statement(statement, signer.public, expected_era=0)


def test_composite_refuses_capability_missing():
    try:
        _half(
            FakeBackend(SB.new_key(), supported=False),
            "ed-k1",
            role="classical",
        )
    except SignerAdapterError as exc:
        assert "does not support" in str(exc)
    else:
        raise AssertionError("missing capability accepted")


def test_composite_refuses_wrong_role_and_public_length():
    backend = FakeBackend(SB.new_key())
    with_raises = []
    try:
        CS.CompositeHybridSigner(
            "hybrid-k1",
            _half(backend, "ed-k1", role="classical"),
            _half(backend, "ed-k2", role="classical"),
        )
    except SignerAdapterError as exc:
        with_raises.append(str(exc))
    assert with_raises
    try:
        CS.PKCS11SigningHalf(backend, KeyRef("ed-k1", "1"), role="classical")
        CS.PKCS11SigningHalf(
            FakeBackend(SB.new_pqc_key()), KeyRef("pqc-k1", "1"), role="classical"
        )
    except SignerAdapterError as exc:
        assert "wrong length" in str(exc) or "capability" in str(exc)
    else:
        raise AssertionError("wrong public length or role accepted")


def test_composite_unhealthy_half_refuses_without_signing():
    classical_backend = FakeBackend(SB.new_key())
    pqc_backend = FakeBackend(SB.new_pqc_key(), healthy=False)
    signer = CS.CompositeHybridSigner(
        "hybrid-k1",
        _half(classical_backend, "ed-k1", role="classical"),
        _half(pqc_backend, "pqc-k1", kind=CS.KmsSigningHalf, role="pqc"),
    )
    assert signer.health() is False
    try:
        signer.sign(b"hello")
    except SignerAdapterError as exc:
        assert "unavailable" in str(exc)
    else:
        raise AssertionError("unhealthy signer signed")
    assert classical_backend.sign_calls == 0
    assert pqc_backend.sign_calls == 0


def test_composite_provider_exception_is_wrapped_without_leaking_secret():
    backend = FakeBackend(SB.new_key(), sign_fail=True)
    signer = CS.CompositeHybridSigner(
        "hybrid-k1",
        _half(backend, "ed-k1", role="classical"),
        _half(FakeBackend(SB.new_pqc_key()), "pqc-k1", kind=CS.KmsSigningHalf, role="pqc"),
    )
    try:
        signer.sign(b"hello")
    except SignerAdapterError as exc:
        assert "TOP-SECRET" not in str(exc)
        assert "unavailable" in str(exc)
    else:
        raise AssertionError("provider exception was not wrapped")


def test_composite_malformed_half_signature_is_refused():
    signer = CS.CompositeHybridSigner(
        "hybrid-k1",
        _half(FakeBackend(SB.new_key(), sign_override=b"bad"), "ed-k1", role="classical"),
        _half(FakeBackend(SB.new_pqc_key()), "pqc-k1", kind=CS.KmsSigningHalf, role="pqc"),
    )
    try:
        signer.sign(b"hello")
    except SignerAdapterError as exc:
        assert "invalid statement" in str(exc)
    else:
        raise AssertionError("malformed signature accepted")


def test_composite_detects_key_rotation_after_construction():
    classical_backend = FakeBackend(SB.new_key())
    signer = CS.CompositeHybridSigner(
        "hybrid-k1",
        _half(classical_backend, "ed-k1", role="classical"),
        _half(FakeBackend(SB.new_pqc_key()), "pqc-k1", kind=CS.KmsSigningHalf, role="pqc"),
    )
    classical_backend.key = SB.new_key()
    try:
        signer.sign(b"hello")
    except SignerAdapterError as exc:
        assert "invalid statement" in str(exc)
    else:
        raise AssertionError("rotated key accepted")


def test_composite_validates_message_and_hides_handles():
    signer = _signer()
    for message in (b"", "hello", None, 1, bytearray(b"x")):
        try:
            signer.sign(message)
        except SignerAdapterError as exc:
            assert "message" in str(exc)
        else:
            raise AssertionError(f"bad message accepted: {message!r}")
    assert "hidden" in repr(signer)
    assert "TOP-SECRET" not in repr(signer)
