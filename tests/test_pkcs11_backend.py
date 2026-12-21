# SPDX-License-Identifier: Apache-2.0
"""Tests for the PKCS#11 token backend using a fake token library."""
from __future__ import annotations

import pkcs11
import pytest

import sign_binding as SB
import production_common as PC
from signer_adapter import KeyRef, SignerAdapterError
import composite_signer as CS
import pkcs11_backend as PB


class FakeObject:
    def __init__(self, point, backend=None):
        self.point = point
        self.backend = backend

    def __getitem__(self, attr):
        if attr == pkcs11.Attribute.EC_POINT:
            return self.point
        raise KeyError(attr)

    def sign(self, message, mechanism=None):
        if self.backend is None:
            raise RuntimeError("no backend")
        return self.backend.do_sign(message)


class FakeSession:
    def __init__(self, backend, token):
        self.backend = backend
        self.token = token
        self.closed = False

    def get_mechanisms(self):
        return self.backend.mechanisms

    def get_objects(self, attrs):
        key = (attrs[pkcs11.Attribute.CLASS], attrs[pkcs11.Attribute.LABEL], attrs[pkcs11.Attribute.ID])
        obj = self.backend.objects.get(key)
        if obj is None:
            return iter(())
        return iter([obj])

    def sign(self, obj, message, mechanism=None):
        self.backend.sign_calls += 1
        if self.backend.sign_fail:
            raise RuntimeError("PIN=1234 TOP-SECRET")
        if self.backend.signer is not None:
            return self.backend.signer.sign(message)
        return self.backend.signature

    def close(self):
        self.closed = True


class FakeSlot:
    def __init__(self, backend):
        self.backend = backend

    def get_mechanisms(self):
        return self.backend.mechanisms


class FakeToken:
    def __init__(self, backend):
        self.backend = backend
        self.slot = FakeSlot(backend)

    def open(self, user_pin, rw=False):
        if user_pin != "1234":
            raise RuntimeError("bad pin")
        self.backend.opened += 1
        return FakeSession(self.backend, self)


class FakeLib:
    def __init__(self, backend):
        self.backend = backend

    def get_tokens(self, token_label=None):
        if self.backend.no_token:
            return iter(())
        if token_label != "bubble":
            return iter(())
        return iter([FakeToken(self.backend)])


class FakeBackendForToken:
    def __init__(self, point, *, signer=None):
        self.mechanisms = [pkcs11.Mechanism.EDDSA]
        self.objects = {}
        self.signer = signer
        self.no_token = False
        self.sign_fail = False
        self.signature = b"sig"
        self.sign_calls = 0
        self.opened = 0
        self.point = point

    def do_sign(self, message):
        self.sign_calls += 1
        if self.sign_fail:
            raise RuntimeError("PIN=1234 TOP-SECRET")
        if self.signer is not None:
            return self.signer.sign(message)
        return self.signature


def _backend(point=b"\x04\x20" + b"\x11" * 32, *, label="ed", obj_id=b"\x01", signer=None):
    fake = FakeBackendForToken(point, signer=signer)
    fake.objects[(pkcs11.ObjectClass.PUBLIC_KEY, label, obj_id)] = FakeObject(point, fake)
    fake.objects[(pkcs11.ObjectClass.PRIVATE_KEY, label, obj_id)] = FakeObject(point, fake)
    spec = PB.PKCS11KeySpec(
        label=label,
        object_id=obj_id,
        role="classical",
        mechanism=int(pkcs11.Mechanism.EDDSA.value),
    )
    backend = PB.PKCS11TokenBackend(
        module_path="/fake.so",
        token_label="bubble",
        user_pin="1234",
        key_specs={KeyRef("ed-k1", "1"): spec},
        lib_loader=lambda path: FakeLib(fake),
    )
    return backend, fake


def test_pkcs11_capability_and_public_bytes_decode():
    backend, fake = _backend()
    ref = KeyRef("ed-k1", "1")
    assert backend.capability(ref, "classical") is True
    assert backend.capability(ref, "pqc") is False
    assert backend.health() is True
    assert backend.public_bytes(ref) == b"\x11" * 32


def test_pkcs11_capability_requires_objects():
    backend, fake = _backend()
    ref = KeyRef("ed-k1", "1")
    fake.objects.clear()
    assert backend.capability(ref, "classical") is False


def test_pkcs11_capability_requires_mechanism():
    backend, fake = _backend()
    ref = KeyRef("ed-k1", "1")
    fake.mechanisms = []
    assert backend.capability(ref, "classical") is False


def test_pkcs11_composite_signs_with_fake_pqc_half():
    classical_key = SB.new_key()
    point = b"\x04\x20" + classical_key.public_key().public_bytes_raw()
    backend, fake = _backend(point=point, signer=classical_key)
    classical = CS.PKCS11SigningHalf(backend, KeyRef("ed-k1", "1"), role="classical")
    pqc_backend = _pq(_pqc_key())
    pqc = CS.KmsSigningHalf(pqc_backend, KeyRef("pqc-k1", "1"), role="pqc")
    signer = CS.CompositeHybridSigner("hybrid-k1", classical, pqc)
    statement = signer.sign(b"hello")
    assert PC.verify_signed_statement(statement, signer.public, expected_era=0)
    assert fake.sign_calls == 1


class _PQCBackend:
    def __init__(self, key):
        self.key = key

    def capability(self, ref, role):
        return role == "pqc"

    def health(self):
        return True

    def public_bytes(self, ref):
        return self.key.public_key().public_bytes_raw()

    def sign(self, ref, message):
        return self.key.sign(message)


def _pqc_key():
    import sign_binding as SB
    return SB.new_pqc_key()


def _pq(key):
    return _PQCBackend(key)


def test_pkcs11_missing_token_fails_closed():
    backend, fake = _backend()
    fake.no_token = True
    ref = KeyRef("ed-k1", "1")
    assert backend.health() is False
    assert backend.capability(ref, "classical") is False


def test_pkcs11_sign_failure_wraps_without_leaking_pin():
    backend, fake = _backend()
    fake.sign_fail = True
    with pytest.raises(SignerAdapterError) as excinfo:
        backend.sign(KeyRef("ed-k1", "1"), b"message")
    assert "TOP-SECRET" not in str(excinfo.value)
    assert "1234" not in str(excinfo.value)
    assert "PKCS#11 signing failed" in str(excinfo.value)


def test_pkcs11_repr_hides_pin_and_handles():
    backend, _ = _backend()
    assert "hidden" in repr(backend)
    assert "1234" not in repr(backend)


def test_pkcs11_malformed_point_and_wrong_ref_rejected():
    backend, fake = _backend(point=b"\x01\x02")
    ref = KeyRef("ed-k1", "1")
    with pytest.raises(SignerAdapterError):
        backend.public_bytes(ref)
    assert backend.capability(KeyRef("other", "1"), "classical") is False
    fake.point = b"\x04\x20" + b"\x22" * 32


def test_pkcs11_spec_validation_and_pqc_requires_mechanism():
    with pytest.raises(SignerAdapterError):
        PB.PKCS11KeySpec("", b"\x01", "classical", 4183)
    with pytest.raises(SignerAdapterError):
        PB.PKCS11KeySpec("lbl", b"", "classical", 4183)
    with pytest.raises(SignerAdapterError):
        PB.PKCS11KeySpec("lbl", b"\x01", "other", 4183)
    backend, _ = _backend()
    ref = KeyRef("ed-k1", "1")
    # The provisioned classical spec has no PQC role.
    assert backend.capability(ref, "pqc") is False
