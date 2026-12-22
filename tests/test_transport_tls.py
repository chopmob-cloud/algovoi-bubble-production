# SPDX-License-Identifier: Apache-2.0
"""Tests for the TLS 1.3 mutual-authentication broker transport."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import pytest

import audit_log as AL
import broker_client as BC
import broker_service as BS
import production_common as PC
import sats_canon
import signer_adapter as SA
import transport_tls as TT
import tls_revocation as TR
import witness as W


NOW = 1700000000


def _write_private_key(path: Path, key) -> None:
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    path.chmod(0o600)


def _write_cert(path: Path, cert) -> None:
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _write_crl(path: Path, ca_key, ca_cert, revoked=()) -> None:
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now - timedelta(minutes=1))
        .next_update(now + timedelta(days=1))
    )
    for serial in revoked:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(now)
            .build()
        )
    crl = builder.sign(ca_key, hashes.SHA256())
    path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))


def _issue_ca(common_name: str):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _issue_leaf(
    common_name: str | None,
    ca_key,
    ca_cert,
    *,
    extended_usage,
    server_ip: str | None = None,
    extra_common_name: str | None = None,
    expired: bool = False,
):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    attributes = []
    if common_name is not None:
        attributes.append(x509.NameAttribute(NameOID.COMMON_NAME, common_name))
    if extra_common_name is not None:
        attributes.append(x509.NameAttribute(NameOID.COMMON_NAME, extra_common_name))
    if not attributes:
        attributes.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, "No CN"))
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name(attributes))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=2 if expired else 0, hours=1))
        .not_valid_after(now - timedelta(days=1) if expired else now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([extended_usage]), critical=False)
    )
    if server_ip is not None:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(server_ip))]),
            critical=False,
        )
    cert = builder.sign(ca_key, hashes.SHA256())
    return key, cert


def _pki(tmp_path: Path):
    ca_key, ca_cert = _issue_ca("Bubble Broker Test CA")
    server_key, server_cert = _issue_leaf(
        "broker.test",
        ca_key,
        ca_cert,
        extended_usage=ExtendedKeyUsageOID.SERVER_AUTH,
        server_ip="127.0.0.1",
    )
    client_key, client_cert = _issue_leaf(
        "app-a", ca_key, ca_cert, extended_usage=ExtendedKeyUsageOID.CLIENT_AUTH
    )
    client_b_key, client_b_cert = _issue_leaf(
        "app-b", ca_key, ca_cert, extended_usage=ExtendedKeyUsageOID.CLIENT_AUTH
    )
    rogue_ca_key, rogue_ca_cert = _issue_ca("Rogue CA")
    rogue_client_key, rogue_client_cert = _issue_leaf(
        "app-a",
        rogue_ca_key,
        rogue_ca_cert,
        extended_usage=ExtendedKeyUsageOID.CLIENT_AUTH,
    )
    wrong_eku_client_key, wrong_eku_client_cert = _issue_leaf(
        "app-a",
        ca_key,
        ca_cert,
        extended_usage=ExtendedKeyUsageOID.SERVER_AUTH,
    )
    no_cn_client_key, no_cn_client_cert = _issue_leaf(
        None, ca_key, ca_cert, extended_usage=ExtendedKeyUsageOID.CLIENT_AUTH
    )
    multi_cn_client_key, multi_cn_client_cert = _issue_leaf(
        "app-a",
        ca_key,
        ca_cert,
        extended_usage=ExtendedKeyUsageOID.CLIENT_AUTH,
        extra_common_name="app-b",
    )
    client_only_server_key, client_only_server_cert = _issue_leaf(
        "broker.test",
        ca_key,
        ca_cert,
        extended_usage=ExtendedKeyUsageOID.CLIENT_AUTH,
        server_ip="127.0.0.1",
    )
    expired_server_key, expired_server_cert = _issue_leaf(
        "broker.test",
        ca_key,
        ca_cert,
        extended_usage=ExtendedKeyUsageOID.SERVER_AUTH,
        server_ip="127.0.0.1",
        expired=True,
    )
    expired_client_key, expired_client_cert = _issue_leaf(
        "app-a",
        ca_key,
        ca_cert,
        extended_usage=ExtendedKeyUsageOID.CLIENT_AUTH,
        expired=True,
    )
    paths = {
        "ca_cert": tmp_path / "ca.pem",
        "ca_key": tmp_path / "ca.key",
        "server_cert": tmp_path / "server.pem",
        "server_key": tmp_path / "server.key",
        "client_cert": tmp_path / "client-a.pem",
        "client_key": tmp_path / "client-a.key",
        "client_b_cert": tmp_path / "client-b.pem",
        "client_b_key": tmp_path / "client-b.key",
        "rogue_ca_cert": tmp_path / "rogue-ca.pem",
        "rogue_client_cert": tmp_path / "rogue-client.pem",
        "rogue_client_key": tmp_path / "rogue-client.key",
        "wrong_eku_client_cert": tmp_path / "wrong-eku-client.pem",
        "wrong_eku_client_key": tmp_path / "wrong-eku-client.key",
        "no_cn_client_cert": tmp_path / "no-cn-client.pem",
        "no_cn_client_key": tmp_path / "no-cn-client.key",
        "multi_cn_client_cert": tmp_path / "multi-cn-client.pem",
        "multi_cn_client_key": tmp_path / "multi-cn-client.key",
        "client_only_server_cert": tmp_path / "client-only-server.pem",
        "client_only_server_key": tmp_path / "client-only-server.key",
        "expired_server_cert": tmp_path / "expired-server.pem",
        "expired_server_key": tmp_path / "expired-server.key",
        "expired_client_cert": tmp_path / "expired-client.pem",
        "expired_client_key": tmp_path / "expired-client.key",
    }
    _write_cert(paths["ca_cert"], ca_cert)
    _write_private_key(paths["ca_key"], ca_key)
    _write_crl(tmp_path / "ca.pem.crl", ca_key, ca_cert)
    _write_cert(paths["server_cert"], server_cert)
    _write_private_key(paths["server_key"], server_key)
    _write_cert(paths["client_cert"], client_cert)
    _write_private_key(paths["client_key"], client_key)
    _write_cert(paths["client_b_cert"], client_b_cert)
    _write_private_key(paths["client_b_key"], client_b_key)
    _write_cert(paths["rogue_ca_cert"], rogue_ca_cert)
    _write_crl(tmp_path / "rogue-ca.pem.crl", rogue_ca_key, rogue_ca_cert)
    _write_cert(paths["rogue_client_cert"], rogue_client_cert)
    _write_private_key(paths["rogue_client_key"], rogue_client_key)
    _write_cert(paths["wrong_eku_client_cert"], wrong_eku_client_cert)
    _write_private_key(paths["wrong_eku_client_key"], wrong_eku_client_key)
    _write_cert(paths["no_cn_client_cert"], no_cn_client_cert)
    _write_private_key(paths["no_cn_client_key"], no_cn_client_key)
    _write_cert(paths["multi_cn_client_cert"], multi_cn_client_cert)
    _write_private_key(paths["multi_cn_client_key"], multi_cn_client_key)
    _write_cert(paths["client_only_server_cert"], client_only_server_cert)
    _write_private_key(paths["client_only_server_key"], client_only_server_key)
    _write_cert(paths["expired_server_cert"], expired_server_cert)
    _write_private_key(paths["expired_server_key"], expired_server_key)
    _write_cert(paths["expired_client_cert"], expired_client_cert)
    _write_private_key(paths["expired_client_key"], expired_client_key)
    return paths


def _engine(tmp_path: Path, *, broker_key=None):
    if broker_key is None:
        broker_key = PC.HybridKeyPair.generate()
    caller_key = PC.HybridKeyPair.generate()
    signer = BS.SoftwareSigner("k1", PC.HybridKeyPair.generate())
    witness = W.Witness(
        PC.HybridKeyPair.generate(),
        tmp_path / "witness.json",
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
        [
            BS.CallerPolicy(
                "app-a",
                caller_key.public,
                ("health", "public_key", "sign"),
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
    return engine, broker_key, caller_key, audit


def _signed_request(caller_key, *, nonce: str = "aa" * 32):
    body = {}
    body_bytes = sats_canon.canonical_bytes(body)
    payload = {
        "protocol": BS.PROTOCOL,
        "caller_id": "app-a",
        "operation": "health",
        "key_id": "k1",
        "algorithm": BS.SIGN_ALGORITHM,
        "nonce": nonce,
        "created_at": NOW,
        "body": body,
        "body_digest": hashlib.sha256(body_bytes).hexdigest(),
    }
    return PC.sign_payload(caller_key, payload, era=0)


def _raw_tls_attempt(
    pki,
    payload: bytes,
    *,
    client_cert=None,
    client_key=None,
    minimum=ssl.TLSVersion.TLSv1_3,
    maximum=ssl.TLSVersion.TLSv1_3,
    server_hostname: str = "127.0.0.1",
    port: int,
    ca_file=None,
) -> bytes:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = minimum
    context.maximum_version = maximum
    context.load_verify_locations(cafile=str(ca_file or pki["ca_cert"]))
    if client_cert is not None:
        context.load_cert_chain(str(client_cert), str(client_key))
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as raw:
            with context.wrap_socket(raw, server_hostname=server_hostname) as tls:
                tls.settimeout(3)
                tls.sendall(payload)
                return tls.recv(65536)
    except (ssl.SSLError, OSError):
        return b""


def _revoke_peer_in_crl(pki, cert_path) -> None:
    ca_key = serialization.load_pem_private_key(
        Path(pki["ca_key"]).read_bytes(), password=None
    )
    ca_cert = x509.load_pem_x509_certificate(Path(pki["ca_cert"]).read_bytes())
    peer_cert = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
    _write_crl(
        Path(str(pki["ca_cert"]) + ".crl"),
        ca_key,
        ca_cert,
        (peer_cert.serial_number,),
    )


def _server(engine, pki, **kwargs):
    return TT.BrokerTLSServer(
        engine,
        "127.0.0.1",
        0,
        certfile=pki["server_cert"],
        keyfile=pki["server_key"],
        client_ca_file=pki["ca_cert"],
        **kwargs,
    )


def test_tls_transport_authenticates_mutual_tls_and_round_trips_signed_request(
    tmp_path,
):
    pki = _pki(tmp_path)
    engine, broker_key, caller_key, audit = _engine(tmp_path)
    server = _server(engine, pki)
    server.start()
    try:
        transport = TT.BrokerTLSClientTransport(
            "127.0.0.1",
            server.port,
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile=pki["client_key"],
        )
        client = BC.BrokerClient(
            caller_id="app-a",
            caller_keypair=caller_key,
            broker_public=broker_key.public,
            pinned_fingerprint=BS.key_fingerprint(broker_key.public),
            transport=transport,
            clock=lambda: NOW,
        )
        response = client.request(
            "sign", key_id="k1", body={"message_hex": b"hello".hex()}
        )
        assert response["ok"] is True
        assert response["result"]["statement"]["payload"] == {
            "message_hex": b"hello".hex()
        }
        records = audit.verify()
        assert records[-1]["payload"]["record_type"] == "sign"
        assert records[-1]["payload"]["outcome"] == "authorized"
    finally:
        server.stop()


def test_tls_server_refuses_plaintext_request(tmp_path):
    pki = _pki(tmp_path)
    engine, _broker_key, caller_key, audit = _engine(tmp_path)
    payload = sats_canon.canonical_bytes(_signed_request(caller_key)) + b"\n"
    server = _server(engine, pki)
    server.start()
    try:
        try:
            with socket.create_connection(("127.0.0.1", server.port), timeout=3) as sock:
                sock.settimeout(3)
                sock.sendall(payload)
                answer = sock.recv(65536)
        except OSError:
            answer = b""
        assert answer == b""
        assert audit.verify() == []
    finally:
        server.stop()


def test_tls_server_requires_client_certificate(tmp_path):
    pki = _pki(tmp_path)
    engine, _broker_key, caller_key, audit = _engine(tmp_path)
    payload = sats_canon.canonical_bytes(_signed_request(caller_key)) + b"\n"
    server = _server(engine, pki)
    server.start()
    try:
        assert _raw_tls_attempt(pki, payload, port=server.port) == b""
        assert audit.verify() == []
    finally:
        server.stop()


def test_tls_server_refuses_client_certificate_from_untrusted_ca(tmp_path):
    pki = _pki(tmp_path)
    engine, _broker_key, caller_key, audit = _engine(tmp_path)
    payload = sats_canon.canonical_bytes(_signed_request(caller_key)) + b"\n"
    server = _server(engine, pki)
    server.start()
    try:
        assert (
            _raw_tls_attempt(
                pki,
                payload,
                client_cert=pki["rogue_client_cert"],
                client_key=pki["rogue_client_key"],
                port=server.port,
            )
            == b""
        )
        assert audit.verify() == []
    finally:
        server.stop()


def test_tls_server_refuses_tls12_client(tmp_path):
    pki = _pki(tmp_path)
    engine, _broker_key, caller_key, audit = _engine(tmp_path)
    payload = sats_canon.canonical_bytes(_signed_request(caller_key)) + b"\n"
    server = _server(engine, pki)
    server.start()
    try:
        assert (
            _raw_tls_attempt(
                pki,
                payload,
                client_cert=pki["client_cert"],
                client_key=pki["client_key"],
                minimum=ssl.TLSVersion.TLSv1_2,
                maximum=ssl.TLSVersion.TLSv1_2,
                port=server.port,
            )
            == b""
        )
        assert audit.verify() == []
    finally:
        server.stop()


def test_tls_server_refuses_client_certificate_cn_mismatch_with_caller(tmp_path):
    pki = _pki(tmp_path)
    engine, broker_key, caller_key, audit = _engine(tmp_path)
    server = _server(engine, pki)
    server.start()
    try:
        transport = TT.BrokerTLSClientTransport(
            "127.0.0.1",
            server.port,
            ca_file=pki["ca_cert"],
            certfile=pki["client_b_cert"],
            keyfile=pki["client_b_key"],
        )
        client = BC.BrokerClient(
            caller_id="app-a",
            caller_keypair=caller_key,
            broker_public=broker_key.public,
            pinned_fingerprint=BS.key_fingerprint(broker_key.public),
            transport=transport,
            clock=lambda: NOW,
        )
        with pytest.raises(BC.BrokerClientError):
            client.request("health", key_id="k1", body={})
        assert audit.verify() == []
    finally:
        server.stop()


def test_tls_client_refuses_wrong_server_name_even_with_valid_ca(tmp_path):
    pki = _pki(tmp_path)
    engine, _broker_key, caller_key, audit = _engine(tmp_path)
    server = _server(engine, pki)
    server.start()
    try:
        transport = TT.BrokerTLSClientTransport(
            "127.0.0.1",
            server.port,
            server_name="broker.invalid",
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile=pki["client_key"],
        )
        with pytest.raises(BC.BrokerClientError):
            transport.exchange(_signed_request(caller_key))
        assert audit.verify() == []
    finally:
        server.stop()


def test_tls_client_refuses_untrusted_server_ca(tmp_path):
    pki = _pki(tmp_path)
    engine, _broker_key, caller_key, audit = _engine(tmp_path)
    server = _server(engine, pki)
    server.start()
    try:
        transport = TT.BrokerTLSClientTransport(
            "127.0.0.1",
            server.port,
            ca_file=pki["rogue_ca_cert"],
            certfile=pki["client_cert"],
            keyfile=pki["client_key"],
        )
        with pytest.raises(BC.BrokerClientError) as excinfo:
            transport.exchange(_signed_request(caller_key))
        assert isinstance(excinfo.value.__cause__, ssl.SSLCertVerificationError)
        assert audit.verify() == []
    finally:
        server.stop()


def test_tls_server_enforces_request_size_bound(tmp_path):
    pki = _pki(tmp_path)
    engine, _broker_key, _caller_key, audit = _engine(tmp_path)
    payload = b'{"payload":{"caller_id":"app-a"}}\n'
    assert len(payload) > 32
    server = _server(engine, pki, max_request_bytes=32)
    server.start()
    try:
        assert (
            _raw_tls_attempt(
                pki,
                payload,
                client_cert=pki["client_cert"],
                client_key=pki["client_key"],
                port=server.port,
            )
            == b""
        )
        assert audit.verify() == []
    finally:
        server.stop()


def test_tls_server_refuses_ca_certificate_as_client_certificate(tmp_path):
    pki = _pki(tmp_path)
    engine, _broker_key, caller_key, audit = _engine(tmp_path)
    payload = sats_canon.canonical_bytes(_signed_request(caller_key)) + b"\n"
    server = _server(engine, pki)
    server.start()
    try:
        assert (
            _raw_tls_attempt(
                pki,
                payload,
                client_cert=pki["ca_cert"],
                client_key=pki["ca_key"],
                port=server.port,
            )
            == b""
        )
        assert audit.verify() == []
    finally:
        server.stop()


def test_tls_server_refuses_client_certificate_without_client_auth_eku(tmp_path):
    pki = _pki(tmp_path)
    engine, _broker_key, caller_key, audit = _engine(tmp_path)
    payload = sats_canon.canonical_bytes(_signed_request(caller_key)) + b"\n"
    server = _server(engine, pki)
    server.start()
    try:
        assert (
            _raw_tls_attempt(
                pki,
                payload,
                client_cert=pki["wrong_eku_client_cert"],
                client_key=pki["wrong_eku_client_key"],
                port=server.port,
            )
            == b""
        )
        assert audit.verify() == []
    finally:
        server.stop()


def test_tls_server_refuses_client_certificate_without_common_name(tmp_path):
    pki = _pki(tmp_path)
    engine, _broker_key, caller_key, audit = _engine(tmp_path)
    payload = sats_canon.canonical_bytes(_signed_request(caller_key)) + b"\n"
    server = _server(engine, pki)
    server.start()
    try:
        assert (
            _raw_tls_attempt(
                pki,
                payload,
                client_cert=pki["no_cn_client_cert"],
                client_key=pki["no_cn_client_key"],
                port=server.port,
            )
            == b""
        )
        assert audit.verify() == []
    finally:
        server.stop()


def test_tls_server_refuses_client_certificate_with_multiple_common_names(tmp_path):
    pki = _pki(tmp_path)
    engine, _broker_key, caller_key, audit = _engine(tmp_path)
    payload = sats_canon.canonical_bytes(_signed_request(caller_key)) + b"\n"
    server = _server(engine, pki)
    server.start()
    try:
        assert (
            _raw_tls_attempt(
                pki,
                payload,
                client_cert=pki["multi_cn_client_cert"],
                client_key=pki["multi_cn_client_key"],
                port=server.port,
            )
            == b""
        )
        assert audit.verify() == []
    finally:
        server.stop()


def test_tls_client_refuses_server_certificate_with_client_only_eku(tmp_path):
    pki = _pki(tmp_path)
    engine, broker_key, caller_key, audit = _engine(tmp_path)
    server = TT.BrokerTLSServer(
        engine,
        "127.0.0.1",
        0,
        certfile=pki["client_only_server_cert"],
        keyfile=pki["client_only_server_key"],
        client_ca_file=pki["ca_cert"],
    )
    server.start()
    try:
        transport = TT.BrokerTLSClientTransport(
            "127.0.0.1",
            server.port,
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile=pki["client_key"],
        )
        with pytest.raises(BC.BrokerClientError):
            transport.exchange(_signed_request(caller_key))
        assert audit.verify() == []
    finally:
        server.stop()


def test_tls_client_refuses_expired_server_certificate(tmp_path):
    pki = _pki(tmp_path)
    engine, broker_key, caller_key, audit = _engine(tmp_path)
    server = TT.BrokerTLSServer(
        engine,
        "127.0.0.1",
        0,
        certfile=pki["expired_server_cert"],
        keyfile=pki["expired_server_key"],
        client_ca_file=pki["ca_cert"],
    )
    server.start()
    try:
        transport = TT.BrokerTLSClientTransport(
            "127.0.0.1",
            server.port,
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile=pki["client_key"],
        )
        client = BC.BrokerClient(
            caller_id="app-a",
            caller_keypair=caller_key,
            broker_public=broker_key.public,
            pinned_fingerprint=BS.key_fingerprint(broker_key.public),
            transport=transport,
            clock=lambda: NOW,
        )
        with pytest.raises(BC.BrokerClientError):
            client.request("health", key_id="k1", body={})
        assert audit.verify() == []
    finally:
        server.stop()


def test_tls_server_refuses_expired_client_certificate(tmp_path):
    pki = _pki(tmp_path)
    engine, _broker_key, caller_key, audit = _engine(tmp_path)
    payload = sats_canon.canonical_bytes(_signed_request(caller_key)) + b"\n"
    server = _server(engine, pki)
    server.start()
    try:
        assert (
            _raw_tls_attempt(
                pki,
                payload,
                client_cert=pki["expired_client_cert"],
                client_key=pki["expired_client_key"],
                port=server.port,
            )
            == b""
        )
        assert audit.verify() == []
    finally:
        server.stop()


def test_tls_client_refuses_response_signed_by_substituted_broker_key(tmp_path):
    pki = _pki(tmp_path)
    real_broker_key = PC.HybridKeyPair.generate()
    rogue_dir = tmp_path / "rogue"
    rogue_dir.mkdir()
    server_engine, rogue_broker_key, caller_key, _rogue_audit = _engine(
        rogue_dir, broker_key=PC.HybridKeyPair.generate()
    )
    assert BS.key_fingerprint(rogue_broker_key.public) != BS.key_fingerprint(
        real_broker_key.public
    )
    server = _server(server_engine, pki)
    server.start()
    try:
        transport = TT.BrokerTLSClientTransport(
            "127.0.0.1",
            server.port,
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile=pki["client_key"],
        )
        client = BC.BrokerClient(
            caller_id="app-a",
            caller_keypair=caller_key,
            broker_public=real_broker_key.public,
            pinned_fingerprint=BS.key_fingerprint(real_broker_key.public),
            transport=transport,
            clock=lambda: NOW,
        )
        with pytest.raises(BC.BrokerAuthError):
            client.request("health", key_id="k1", body={})
    finally:
        server.stop()


def _one_shot_tls_responder(
    pki,
    response: bytes,
    *,
    minimum=ssl.TLSVersion.TLSv1_3,
    maximum=ssl.TLSVersion.TLSv1_3,
    require_client: bool = True,
):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = minimum
    context.maximum_version = maximum
    if require_client:
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cafile=str(pki["ca_cert"]))
    context.load_cert_chain(str(pki["server_cert"]), str(pki["server_key"]))
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(3)
    port = listener.getsockname()[1]
    errors = []

    def run():
        try:
            conn, _addr = listener.accept()
            conn.settimeout(3)
            with context.wrap_socket(conn, server_side=True) as tls:
                tls.settimeout(3)
                data = b""
                while b"\n" not in data:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                tls.sendall(response)
        except Exception as exc:  # test helper records peer-close errors
            errors.append(exc)
        finally:
            listener.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return port, thread, errors


def _assert_client_refuses_response(tmp_path, response: bytes):
    pki = _pki(tmp_path)
    port, thread, _errors = _one_shot_tls_responder(pki, response)
    transport = TT.BrokerTLSClientTransport(
        "127.0.0.1",
        port,
        ca_file=pki["ca_cert"],
        certfile=pki["client_cert"],
        keyfile=pki["client_key"],
    )
    with pytest.raises(BC.BrokerAuthError):
        transport.exchange({"probe": True})
    thread.join(timeout=3)


def test_tls_client_refuses_oversized_response(tmp_path):
    _assert_client_refuses_response(
        tmp_path,
        b'{"a":1}'
        + b" " * BC.MAX_RESPONSE_BYTES
        + b"\n",
    )


def test_tls_client_refuses_non_json_response(tmp_path):
    _assert_client_refuses_response(tmp_path, b"not-json\n")


def test_tls_client_refuses_non_object_json_response(tmp_path):
    _assert_client_refuses_response(tmp_path, b"[]\n")


def test_tls_client_refuses_empty_response(tmp_path):
    _assert_client_refuses_response(tmp_path, b"\n")


def test_tls_server_serializes_engine_requests(tmp_path):
    pki = _pki(tmp_path)
    broker_key = PC.HybridKeyPair.generate()
    caller_key = PC.HybridKeyPair.generate()
    signer_key = PC.HybridKeyPair.generate()
    state = {"active": 0, "peak": 0}
    state_lock = threading.Lock()

    class SlowSigner(SA.SignerProvider):
        algorithm_id = BS.SIGN_ALGORITHM
        key_id = "k1"
        key_ref = SA.KeyRef("k1", "1")

        @property
        def public(self):
            return signer_key.public

        def health(self):
            return True

        def sign(self, message):
            with state_lock:
                state["active"] += 1
                state["peak"] = max(state["peak"], state["active"])
            try:
                time.sleep(0.15)
                return PC.sign_payload(
                    signer_key, {"message_hex": message.hex()}, era=0
                )
            finally:
                with state_lock:
                    state["active"] -= 1

    witness = W.Witness(
        PC.HybridKeyPair.generate(),
        tmp_path / "witness.json",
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
        [
            BS.CallerPolicy(
                "app-a",
                caller_key.public,
                ("sign",),
                (BS.SIGN_ALGORITHM,),
                ("k1",),
            )
        ],
        audit=audit,
        state_path=tmp_path / "state.json",
        signers={"k1": SlowSigner()},
        clock=lambda: NOW,
        max_clock_skew=30,
    )
    server = _server(engine, pki)
    server.start()
    try:
        transport = TT.BrokerTLSClientTransport(
            "127.0.0.1",
            server.port,
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile=pki["client_key"],
        )
        client = BC.BrokerClient(
            caller_id="app-a",
            caller_keypair=caller_key,
            broker_public=broker_key.public,
            pinned_fingerprint=BS.key_fingerprint(broker_key.public),
            transport=transport,
            clock=lambda: NOW,
        )
        start = threading.Barrier(3)
        errors = []

        def call(index: int) -> None:
            try:
                start.wait(timeout=3)
                response = client.request(
                    "sign",
                    key_id="k1",
                    body={"message_hex": bytes([index]).hex()},
                )
                assert response["ok"] is True
            except Exception as exc:  # recorded for the main thread to assert
                errors.append(exc)

        workers = [threading.Thread(target=call, args=(i,)) for i in (1, 2)]
        for worker in workers:
            worker.start()
        start.wait(timeout=3)
        for worker in workers:
            worker.join(timeout=5)
        assert errors == []
        assert state["peak"] == 1
        assert len(audit.verify()) == 2
    finally:
        server.stop()


def test_tls_server_can_restart_after_stop(tmp_path):
    pki = _pki(tmp_path)
    engine, broker_key, caller_key, _audit = _engine(tmp_path)
    server = _server(engine, pki)
    server.start()
    first_port = server.port
    server.stop()
    server.start()
    try:
        assert server.port > 0
        assert first_port > 0
        transport = TT.BrokerTLSClientTransport(
            "127.0.0.1",
            server.port,
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile=pki["client_key"],
        )
        client = BC.BrokerClient(
            caller_id="app-a",
            caller_keypair=caller_key,
            broker_public=broker_key.public,
            pinned_fingerprint=BS.key_fingerprint(broker_key.public),
            transport=transport,
            clock=lambda: NOW,
        )
        assert client.request("health", key_id="k1", body={})["ok"] is True
    finally:
        server.stop()


def test_tls_contexts_disable_session_resumption(tmp_path):
    pki = _pki(tmp_path)
    engine, _broker_key, _caller_key, _audit = _engine(tmp_path)
    server = _server(engine, pki)
    transport = TT.BrokerTLSClientTransport(
        "127.0.0.1",
        443,
        ca_file=pki["ca_cert"],
        certfile=pki["client_cert"],
        keyfile=pki["client_key"],
    )
    assert server._context.num_tickets == 0


def test_tls_server_enforces_replay_refusal_over_tls(tmp_path):
    pki = _pki(tmp_path)
    engine, _broker_key, caller_key, audit = _engine(tmp_path)
    payload = (
        sats_canon.canonical_bytes(_signed_request(caller_key, nonce="bb" * 32))
        + b"\n"
    )
    server = _server(engine, pki)
    server.start()
    try:
        first_raw = _raw_tls_attempt(
            pki,
            payload,
            client_cert=pki["client_cert"],
            client_key=pki["client_key"],
            port=server.port,
        )
        second_raw = _raw_tls_attempt(
            pki,
            payload,
            client_cert=pki["client_cert"],
            client_key=pki["client_key"],
            port=server.port,
        )
        first = json.loads(first_raw.decode("utf-8").splitlines()[0])["payload"]
        second = json.loads(second_raw.decode("utf-8").splitlines()[0])["payload"]
        assert first["ok"] is True
        assert second["ok"] is False
        assert second["error"] == "replayed nonce"
        records = audit.verify()
        assert [r["payload"]["outcome"] for r in records] == [
            "authorized",
            "refused",
        ]
    finally:
        server.stop()


def test_tls_client_refuses_tls12_only_server(tmp_path):
    pki = _pki(tmp_path)
    port, thread, _errors = _one_shot_tls_responder(
        pki,
        b"{}\n",
        minimum=ssl.TLSVersion.TLSv1_2,
        maximum=ssl.TLSVersion.TLSv1_2,
        require_client=False,
    )
    transport = TT.BrokerTLSClientTransport(
        "127.0.0.1",
        port,
        ca_file=pki["ca_cert"],
        certfile=pki["client_cert"],
        keyfile=pki["client_key"],
    )
    with pytest.raises(BC.BrokerClientError):
        transport.exchange({"probe": True})
    thread.join(timeout=3)


def test_tls_client_refuses_non_owner_only_private_key(tmp_path, monkeypatch):
    pki = _pki(tmp_path)
    assert TT._mode_is_owner_only(0o600) is True
    assert TT._mode_is_owner_only(0o400) is True
    assert TT._mode_is_owner_only(0o640) is False
    assert TT._mode_is_owner_only(0o644) is False
    loose_client = tmp_path / "loose-client.key"
    loose_client.write_bytes(Path(pki["client_key"]).read_bytes())
    loose_client.chmod(0o644)
    original = TT._private_key_mode_ok

    def fake(path):
        if Path(path).name.startswith("loose-"):
            return False
        return original(path)

    monkeypatch.setattr(TT, "_private_key_mode_ok", fake)
    with pytest.raises(TT.BrokerTLSConfigError):
        TT.BrokerTLSClientTransport(
            "127.0.0.1",
            443,
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile=loose_client,
        )


def test_tls_server_refuses_non_owner_only_private_key(tmp_path, monkeypatch):
    pki = _pki(tmp_path)
    engine, _broker_key, _caller_key, _audit = _engine(tmp_path)
    loose_server = tmp_path / "loose-server.key"
    loose_server.write_bytes(Path(pki["server_key"]).read_bytes())
    loose_server.chmod(0o644)
    original = TT._private_key_mode_ok

    def fake(path):
        if Path(path).name.startswith("loose-"):
            return False
        return original(path)

    monkeypatch.setattr(TT, "_private_key_mode_ok", fake)
    with pytest.raises(TT.BrokerTLSConfigError):
        TT.BrokerTLSServer(
            engine,
            "127.0.0.1",
            0,
            certfile=pki["server_cert"],
            keyfile=loose_server,
            client_ca_file=pki["ca_cert"],
        )


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits required")
def test_tls_transport_refuses_world_readable_private_key_on_posix(tmp_path):
    pki = _pki(tmp_path)
    engine, _broker_key, _caller_key, _audit = _engine(tmp_path)
    loose_client = tmp_path / "loose-client.key"
    loose_client.write_bytes(Path(pki["client_key"]).read_bytes())
    loose_client.chmod(0o644)
    loose_server = tmp_path / "loose-server.key"
    loose_server.write_bytes(Path(pki["server_key"]).read_bytes())
    loose_server.chmod(0o644)
    with pytest.raises(TT.BrokerTLSConfigError):
        TT.BrokerTLSClientTransport(
            "127.0.0.1",
            443,
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile=loose_client,
        )
    with pytest.raises(TT.BrokerTLSConfigError):
        TT.BrokerTLSServer(
            engine,
            "127.0.0.1",
            0,
            certfile=pki["server_cert"],
            keyfile=loose_server,
            client_ca_file=pki["ca_cert"],
        )


def test_tls_transport_refuses_hostile_configuration_values(tmp_path):
    pki = _pki(tmp_path)
    engine, _broker_key, _caller_key, _audit = _engine(tmp_path)

    class HostilePath:
        def __fspath__(self):
            raise RuntimeError("fspath boom")

    with pytest.raises(TT.BrokerTLSConfigError):
        TT.BrokerTLSClientTransport(
            "127.0.0.1\n",
            443,
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile=pki["client_key"],
        )
    with pytest.raises(TT.BrokerTLSConfigError):
        TT.BrokerTLSClientTransport(
            "127.0.0.1",
            443,
            server_name="broker.test\x00",
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile=pki["client_key"],
        )
    with pytest.raises(TT.BrokerTLSConfigError):
        TT.BrokerTLSClientTransport(
            "127.0.0.1",
            443,
            ca_file=HostilePath(),
            certfile=pki["client_cert"],
            keyfile=pki["client_key"],
        )
    with pytest.raises(TT.BrokerTLSConfigError):
        TT.BrokerTLSClientTransport(
            "127.0.0.1",
            443,
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile=pki["client_key"],
            timeout=True,
        )
    with pytest.raises(TT.BrokerTLSConfigError):
        TT.BrokerTLSClientTransport(
            "127.0.0.1",
            443,
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile=pki["client_key"],
            timeout=float("nan"),
        )
    with pytest.raises(TT.BrokerTLSConfigError):
        _server(engine, pki, max_request_bytes=BS.MAX_REQUEST_BYTES + 1)
    with pytest.raises(TT.BrokerTLSConfigError):
        _server(engine, pki, max_connections=0)
    with pytest.raises(TT.BrokerTLSConfigError):
        _server(engine, pki, max_connections=True)
    with pytest.raises(BS.BrokerPolicyError):
        TT.BrokerTLSServer(
            object(),  # type: ignore[arg-type]
            "127.0.0.1",
            0,
            certfile=pki["server_cert"],
            keyfile=pki["server_key"],
            client_ca_file=pki["ca_cert"],
        )


def test_tls_transport_refuses_incomplete_or_invalid_configuration(tmp_path):
    pki = _pki(tmp_path)
    engine, _broker_key, _caller_key, _audit = _engine(tmp_path)
    with pytest.raises(TT.BrokerTLSConfigError):
        TT.BrokerTLSClientTransport(
            "127.0.0.1",
            443,
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile="",
        )
    with pytest.raises(TT.BrokerTLSConfigError):
        TT.BrokerTLSServer(
            engine,
            "127.0.0.1",
            0,
            certfile=pki["server_cert"],
            keyfile=pki["server_key"],
            client_ca_file=str(tmp_path / "missing.pem"),
        )
    with pytest.raises(TT.BrokerError):
        TT.BrokerTLSClientTransport(
            "127.0.0.1",
            True,
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile=pki["client_key"],
        )


def _trickle_tls_responder(pki, payload: bytes, *, interval: float):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=str(pki["ca_cert"]))
    context.load_cert_chain(str(pki["server_cert"]), str(pki["server_key"]))
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(3)
    port = listener.getsockname()[1]
    errors = []

    def run():
        try:
            conn, _addr = listener.accept()
            conn.settimeout(3)
            with context.wrap_socket(conn, server_side=True) as tls:
                tls.settimeout(3)
                for index in range(len(payload)):
                    tls.sendall(payload[index : index + 1])
                    time.sleep(interval)
        except Exception as exc:  # test helper records peer-close errors
            errors.append(exc)
        finally:
            listener.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return port, thread, errors


def _slow_ocsp_url():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(5)
    port = listener.getsockname()[1]

    def run():
        try:
            conn, _addr = listener.accept()
            with conn:
                conn.settimeout(3)
                try:
                    conn.recv(4096)
                except OSError:
                    pass
                time.sleep(3)
        except Exception:
            pass
        finally:
            listener.close()

    threading.Thread(target=run, daemon=True).start()
    return f"http://127.0.0.1:{port}/ocsp"


def _slow_ocsp_policy(pki):
    return TR.TLSRevocationPolicy(
        crl_file=Path(str(pki["ca_cert"]) + ".crl"),
        issuer_cert_file=pki["ca_cert"],
        ocsp_url=_slow_ocsp_url(),
        ocsp_timeout=3.0,
    )


def test_tls_client_refuses_revoked_server_certificate(tmp_path):
    pki = _pki(tmp_path)
    engine, broker_key, caller_key, audit = _engine(tmp_path)
    _revoke_peer_in_crl(pki, pki["server_cert"])
    server = _server(engine, pki)
    server.start()
    try:
        transport = TT.BrokerTLSClientTransport(
            "127.0.0.1",
            server.port,
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile=pki["client_key"],
        )
        client = BC.BrokerClient(
            caller_id="app-a",
            caller_keypair=caller_key,
            broker_public=broker_key.public,
            pinned_fingerprint=BS.key_fingerprint(broker_key.public),
            transport=transport,
            clock=lambda: NOW,
        )
        with pytest.raises(BC.BrokerClientError):
            client.request("health", key_id="k1", body={})
        assert audit.verify() == []
    finally:
        server.stop()


def test_tls_server_refuses_revoked_client_certificate(tmp_path):
    pki = _pki(tmp_path)
    engine, broker_key, caller_key, audit = _engine(tmp_path)
    _revoke_peer_in_crl(pki, pki["client_cert"])
    server = _server(engine, pki)
    server.start()
    try:
        transport = TT.BrokerTLSClientTransport(
            "127.0.0.1",
            server.port,
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile=pki["client_key"],
        )
        client = BC.BrokerClient(
            caller_id="app-a",
            caller_keypair=caller_key,
            broker_public=broker_key.public,
            pinned_fingerprint=BS.key_fingerprint(broker_key.public),
            transport=transport,
            clock=lambda: NOW,
        )
        with pytest.raises(BC.BrokerClientError):
            client.request("health", key_id="k1", body={})
        assert audit.verify() == []
    finally:
        server.stop()


def test_tls_client_deadline_bounds_slow_ocsp_lookup(tmp_path):
    pki = _pki(tmp_path)
    engine, broker_key, caller_key, audit = _engine(tmp_path)
    server = _server(engine, pki)
    server.start()
    try:
        transport = TT.BrokerTLSClientTransport(
            "127.0.0.1",
            server.port,
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile=pki["client_key"],
            timeout=0.5,
            revocation=_slow_ocsp_policy(pki),
        )
        started = time.monotonic()
        with pytest.raises(BC.BrokerClientError):
            transport.exchange(_signed_request(caller_key))
        assert time.monotonic() - started < 1.2
        assert audit.verify() == []
    finally:
        server.stop()


def test_tls_server_request_deadline_bounds_slow_ocsp_lookup(tmp_path):
    pki = _pki(tmp_path)
    engine, broker_key, caller_key, audit = _engine(tmp_path)
    server = _server(
        engine,
        pki,
        request_timeout=0.5,
        max_connections=1,
        revocation=_slow_ocsp_policy(pki),
    )
    server.start()
    try:
        transport = TT.BrokerTLSClientTransport(
            "127.0.0.1",
            server.port,
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile=pki["client_key"],
        )
        client = BC.BrokerClient(
            caller_id="app-a",
            caller_keypair=caller_key,
            broker_public=broker_key.public,
            pinned_fingerprint=BS.key_fingerprint(broker_key.public),
            transport=transport,
            clock=lambda: NOW,
        )
        started = time.monotonic()
        with pytest.raises(BC.BrokerClientError):
            client.request("health", key_id="k1", body={})
        assert time.monotonic() - started < 1.2
        assert audit.verify() == []
    finally:
        server.stop()


def test_tls_transport_requires_and_validates_revocation_policy(tmp_path):
    pki = _pki(tmp_path)
    engine, _broker_key, _caller_key, _audit = _engine(tmp_path)
    Path(str(pki["ca_cert"]) + ".crl").unlink()
    with pytest.raises(TT.BrokerTLSConfigError):
        TT.BrokerTLSClientTransport(
            "127.0.0.1",
            443,
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile=pki["client_key"],
        )
    with pytest.raises(TT.BrokerTLSConfigError):
        _server(engine, pki)
    with pytest.raises(TT.BrokerTLSConfigError):
        TT.BrokerTLSClientTransport(
            "127.0.0.1",
            443,
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile=pki["client_key"],
            revocation=object(),  # type: ignore[arg-type]
        )


def test_tls_client_enforces_total_exchange_deadline(tmp_path):
    pki = _pki(tmp_path)
    port, thread, _errors = _trickle_tls_responder(
        pki, b'{"a":1}\n', interval=0.2
    )
    transport = TT.BrokerTLSClientTransport(
        "127.0.0.1",
        port,
        ca_file=pki["ca_cert"],
        certfile=pki["client_cert"],
        keyfile=pki["client_key"],
        timeout=0.3,
    )
    started = time.monotonic()
    with pytest.raises(BC.BrokerClientError):
        transport.exchange({"probe": True})
    elapsed = time.monotonic() - started
    assert elapsed < 0.8
    thread.join(timeout=3)


def test_tls_server_enforces_total_request_deadline_and_releases_slot(tmp_path):
    pki = _pki(tmp_path)
    engine, broker_key, caller_key, audit = _engine(tmp_path)
    server = _server(
        engine,
        pki,
        request_timeout=0.5,
        max_connections=1,
    )
    server.start()
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.check_hostname = False
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cafile=str(pki["ca_cert"]))
        context.load_cert_chain(
            str(pki["client_cert"]), str(pki["client_key"])
        )
        with socket.create_connection(
            ("127.0.0.1", server.port), timeout=3
        ) as raw:
            with context.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                tls.settimeout(3)
                started = time.monotonic()
                sent = 0
                for index in range(3):
                    try:
                        tls.sendall(b"x")
                        sent += 1
                    except OSError:
                        break
                    if index < 2:
                        time.sleep(0.3)
                tls.settimeout(2)
                data = b""
                try:
                    while True:
                        chunk = tls.recv(1024)
                        if not chunk:
                            break
                        data += chunk
                except OSError:
                    pass
                elapsed = time.monotonic() - started
        assert sent >= 1
        assert data == b""
        assert elapsed < 0.9
        assert audit.verify() == []
        transport = TT.BrokerTLSClientTransport(
            "127.0.0.1",
            server.port,
            ca_file=pki["ca_cert"],
            certfile=pki["client_cert"],
            keyfile=pki["client_key"],
            timeout=2.0,
        )
        client = BC.BrokerClient(
            caller_id="app-a",
            caller_keypair=caller_key,
            broker_public=broker_key.public,
            pinned_fingerprint=BS.key_fingerprint(broker_key.public),
            transport=transport,
            clock=lambda: NOW,
        )
        response = client.request("health", key_id="k1", body={})
        assert response["ok"] is True
    finally:
        server.stop()


def test_remaining_timeout_refuses_expired_deadline():
    with pytest.raises(TimeoutError):
        TT._remaining_timeout(time.monotonic() - 0.01)
    remaining = TT._remaining_timeout(time.monotonic() + 1.0)
    assert 0.0 < remaining <= 1.0
