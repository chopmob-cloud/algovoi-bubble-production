# SPDX-License-Identifier: Apache-2.0
"""Tests for the authenticated remote witness client and TLS service."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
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
import production_common as PC
import sats_canon
import witness as W
import witness_client as WC
import witness_service as WS
import tls_revocation as TR

NOW = 1700000000
D1 = "11" * 32
D2 = "22" * 32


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
    ca_key, ca_cert = _issue_ca("Bubble Witness Test CA")
    server_key, server_cert = _issue_leaf(
        "witness.test",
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
    expired_client_key, expired_client_cert = _issue_leaf(
        "app-a", ca_key, ca_cert, extended_usage=ExtendedKeyUsageOID.CLIENT_AUTH, expired=True
    )
    wrong_eku_server_key, wrong_eku_server_cert = _issue_leaf(
        "witness.test",
        ca_key,
        ca_cert,
        extended_usage=ExtendedKeyUsageOID.CLIENT_AUTH,
        server_ip="127.0.0.1",
    )
    expired_server_key, expired_server_cert = _issue_leaf(
        "witness.test",
        ca_key,
        ca_cert,
        extended_usage=ExtendedKeyUsageOID.SERVER_AUTH,
        server_ip="127.0.0.1",
        expired=True,
    )
    wrong_san_server_key, wrong_san_server_cert = _issue_leaf(
        "witness.test",
        ca_key,
        ca_cert,
        extended_usage=ExtendedKeyUsageOID.SERVER_AUTH,
        server_ip="127.0.0.2",
    )
    names = {
        "ca_cert": ("ca.pem", ca_cert, None),
        "server_cert": ("server.pem", server_cert, None),
        "server_key": ("server.key", None, server_key),
        "client_cert": ("client-a.pem", client_cert, None),
        "client_key": ("client-a.key", None, client_key),
        "client_b_cert": ("client-b.pem", client_b_cert, None),
        "client_b_key": ("client-b.key", None, client_b_key),
        "rogue_ca_cert": ("rogue-ca.pem", rogue_ca_cert, None),
        "rogue_client_cert": ("rogue-client.pem", rogue_client_cert, None),
        "rogue_client_key": ("rogue-client.key", None, rogue_client_key),
        "wrong_eku_client_cert": ("wrong-eku-client.pem", wrong_eku_client_cert, None),
        "wrong_eku_client_key": ("wrong-eku-client.key", None, wrong_eku_client_key),
        "expired_client_cert": ("expired-client.pem", expired_client_cert, None),
        "expired_client_key": ("expired-client.key", None, expired_client_key),
        "wrong_eku_server_cert": ("wrong-eku-server.pem", wrong_eku_server_cert, None),
        "wrong_eku_server_key": ("wrong-eku-server.key", None, wrong_eku_server_key),
        "expired_server_cert": ("expired-server.pem", expired_server_cert, None),
        "expired_server_key": ("expired-server.key", None, expired_server_key),
        "wrong_san_server_cert": ("wrong-san-server.pem", wrong_san_server_cert, None),
        "wrong_san_server_key": ("wrong-san-server.key", None, wrong_san_server_key),
    }
    paths = {}
    for name, (filename, cert, key) in names.items():
        path = tmp_path / filename
        if cert is not None:
            _write_cert(path, cert)
        if key is not None:
            _write_private_key(path, key)
        paths[name] = path
    _write_private_key(tmp_path / "ca.key", ca_key)
    paths["ca_key"] = tmp_path / "ca.key"
    _write_crl(tmp_path / "ca.pem.crl", ca_key, ca_cert)
    _write_crl(tmp_path / "rogue-ca.pem.crl", rogue_ca_key, rogue_ca_cert)
    return paths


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


def _witness(tmp_path: Path):
    return W.Witness(
        PC.HybridKeyPair.generate(),
        tmp_path / "witness.json",
        host="witness.test",
        broker_host="broker.test",
    )


def _server(witness, pki, *, allowed=("app-a",), **kwargs):
    kwargs.setdefault(
        "stream_grants",
        {caller: ("broker-audit", "stream-" + "a" * 40, "other-stream") for caller in allowed},
    )
    return WS.WitnessTLSServer(
        witness,
        "127.0.0.1",
        0,
        certfile=pki["server_cert"],
        keyfile=pki["server_key"],
        client_ca_file=pki["ca_cert"],
        allowed_callers=allowed,
        **kwargs,
    )


def _client(pki, port, anchor_public, **kwargs):
    return WC.WitnessClient(
        "127.0.0.1",
        port,
        ca_file=kwargs.pop("ca_file", pki["ca_cert"]),
        certfile=kwargs.pop("certfile", pki["client_cert"]),
        keyfile=kwargs.pop("keyfile", pki["client_key"]),
        anchor_public=anchor_public,
        caller_id=kwargs.pop("caller_id", "app-a"),
        **kwargs,
    )


def _one_shot_tls_responder(
    pki,
    response: bytes,
    *,
    minimum=ssl.TLSVersion.TLSv1_3,
    maximum=ssl.TLSVersion.TLSv1_3,
    require_client: bool = True,
    server_cert=None,
    server_key=None,
):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = minimum
    context.maximum_version = maximum
    if require_client:
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cafile=str(pki["ca_cert"]))
    context.load_cert_chain(
        str(server_cert or pki["server_cert"]),
        str(server_key or pki["server_key"]),
    )
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(3)
    port = listener.getsockname()[1]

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
        except Exception:
            pass
        finally:
            listener.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return port, thread


def _raw_tls_attempt(
    pki,
    payload: bytes,
    *,
    client_cert=None,
    client_key=None,
    ca_file=None,
    server_hostname: str = "127.0.0.1",
    port: int,
    minimum=ssl.TLSVersion.TLSv1_3,
    maximum=ssl.TLSVersion.TLSv1_3,
) -> bytes:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = minimum
    context.maximum_version = maximum
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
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


def _request(op: str, *, stream_id: str = "broker-audit", caller_id: str = "app-a", sequence=None, digest=None):
    payload = {
        "schema": WC.WITNESS_RPC_SCHEMA,
        "operation": op,
        "caller_id": caller_id,
        "stream_id": stream_id,
    }
    if op == "anchor":
        payload["sequence"] = sequence
        payload["digest"] = digest
    return payload


def test_witness_tls_round_trip_anchors_and_checks_checkpoint(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    server = _server(witness, pki)
    server.start()
    try:
        client = _client(pki, server.port, witness.public)
        assert client.checkpoint("broker-audit") is None
        receipt = client.anchor("broker-audit", 1, D1)
        assert receipt["digest"] == D1
        assert W.verify_receipt(receipt, witness.public)
        head = client.checkpoint("broker-audit")
        assert head["sequence"] == 1
        assert head["digest"] == D1
        assert witness.head("broker-audit")["receipt"] == receipt
    finally:
        server.stop()


def test_witness_client_is_an_audit_log_anchor(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    server = _server(witness, pki)
    server.start()
    try:
        client = _client(pki, server.port, witness.public)
        audit = AL.AuditLog(
            tmp_path / "audit.jsonl",
            PC.HybridKeyPair.generate(),
            anchor=client.anchor,
            anchor_public=witness.public,
            clock=lambda: NOW,
        )
        audit.append(
            record_type="sign",
            caller="app-a",
            operation="health",
            key_id="k1",
            algorithm="bubble-production-hybrid-v1",
            request_digest="ab" * 32,
            outcome="authorized",
        )
        assert len(audit.verify()) == 1
        assert witness.head("broker-audit")["sequence"] == 1
    finally:
        server.stop()


def test_witness_server_refuses_plaintext_request(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    server = _server(witness, pki)
    server.start()
    try:
        payload = sats_canon.canonical_bytes(
            _request("anchor", sequence=1, digest=D1)
        ) + b"\n"
        try:
            with socket.create_connection(("127.0.0.1", server.port), timeout=3) as sock:
                sock.settimeout(3)
                sock.sendall(payload)
                answer = sock.recv(65536)
        except OSError:
            answer = b""
        assert answer == b""
        assert witness.head("broker-audit") is None
    finally:
        server.stop()


def test_witness_server_requires_client_certificate(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    server = _server(witness, pki)
    server.start()
    try:
        payload = sats_canon.canonical_bytes(_request("anchor", sequence=1, digest=D1)) + b"\n"
        assert _raw_tls_attempt(pki, payload, port=server.port) == b""
        assert witness.head("broker-audit") is None
    finally:
        server.stop()


def test_witness_server_refuses_untrusted_client_ca(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    server = _server(witness, pki)
    server.start()
    try:
        payload = sats_canon.canonical_bytes(_request("anchor", sequence=1, digest=D1)) + b"\n"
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
        assert witness.head("broker-audit") is None
    finally:
        server.stop()


def test_witness_server_refuses_client_not_in_allowlist(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    server = _server(witness, pki, allowed=("app-a",))
    server.start()
    try:
        payload = sats_canon.canonical_bytes(
            _request("anchor", caller_id="app-b", sequence=1, digest=D1)
        ) + b"\n"
        assert (
            _raw_tls_attempt(
                pki,
                payload,
                client_cert=pki["client_b_cert"],
                client_key=pki["client_b_key"],
                port=server.port,
            )
            == b""
        )
        assert witness.head("broker-audit") is None
    finally:
        server.stop()


def test_witness_server_refuses_caller_id_mismatch(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    server = _server(
        witness,
        pki,
        allowed=("app-a", "app-b"),
        stream_grants={
            "app-a": ("broker-audit",),
            "app-b": ("broker-audit",),
        },
    )
    server.start()
    try:
        client = _client(
            pki, server.port, witness.public, caller_id="app-b"
        )
        with pytest.raises(WC.WitnessClientError):
            client.checkpoint("broker-audit")
        assert witness.head("broker-audit") is None
    finally:
        server.stop()


def test_witness_server_refuses_wrong_eku_and_expired_client_certs(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    server = _server(witness, pki)
    server.start()
    try:
        payload = sats_canon.canonical_bytes(_request("anchor", sequence=1, digest=D1)) + b"\n"
        for cert_name, key_name in (
            ("wrong_eku_client_cert", "wrong_eku_client_key"),
            ("expired_client_cert", "expired_client_key"),
        ):
            assert (
                _raw_tls_attempt(
                    pki,
                    payload,
                    client_cert=pki[cert_name],
                    client_key=pki[key_name],
                    port=server.port,
                )
                == b""
            )
        assert witness.head("broker-audit") is None
    finally:
        server.stop()


def test_witness_server_refuses_bad_protocol_and_bad_requests(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    server = _server(witness, pki)
    server.start()
    try:
        bad_payloads = [
            b"not-json\n",
            b"[]\n",
            json.dumps({"schema": "wrong", "operation": "checkpoint", "caller_id": "app-a", "stream_id": "broker-audit"}).encode() + b"\n",
            json.dumps({"schema": WC.WITNESS_RPC_SCHEMA, "operation": "unknown", "caller_id": "app-a", "stream_id": "broker-audit"}).encode() + b"\n",
            json.dumps({"schema": WC.WITNESS_RPC_SCHEMA, "operation": "anchor", "caller_id": "app-a", "stream_id": "broker-audit", "sequence": True, "digest": D1}).encode() + b"\n",
            json.dumps({"schema": WC.WITNESS_RPC_SCHEMA, "operation": "anchor", "caller_id": "app-a", "stream_id": "broker-audit", "sequence": 1, "digest": "zz"}).encode() + b"\n",
            json.dumps({"schema": WC.WITNESS_RPC_SCHEMA, "operation": "checkpoint", "caller_id": "app-a", "stream_id": "broker-audit", "extra": 1}).encode() + b"\n",
            b"{" + b" " * 5000 + b"}\n",
        ]
        for payload in bad_payloads:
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
        assert witness.head("broker-audit") is None
    finally:
        server.stop()


def test_witness_client_refuses_substituted_witness_key(tmp_path):
    pki = _pki(tmp_path)
    real = _witness(tmp_path)
    rogue = W.Witness(
        PC.HybridKeyPair.generate(),
        tmp_path / "rogue-witness.json",
        host="witness.test",
        broker_host="broker.test",
    )
    receipt = rogue.anchor("broker-audit", 1, D1)
    response = sats_canon.canonical_bytes(
        {
            "schema": WC.WITNESS_RPC_SCHEMA,
            "ok": True,
            "receipt": receipt,
        }
    ) + b"\n"
    port, thread = _one_shot_tls_responder(pki, response)
    client = _client(pki, port, real.public)
    with pytest.raises(WC.WitnessClientError):
        client.checkpoint("broker-audit")
    thread.join(timeout=3)


def test_witness_client_refuses_receipt_not_bound_to_request(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    receipt = witness.anchor("broker-audit", 1, D1)
    response = sats_canon.canonical_bytes(
        {
            "schema": WC.WITNESS_RPC_SCHEMA,
            "ok": True,
            "receipt": receipt,
        }
    ) + b"\n"
    port, thread = _one_shot_tls_responder(pki, response)
    client = _client(pki, port, witness.public)
    with pytest.raises(WC.WitnessClientError):
        client.anchor("broker-audit", 1, D2)
    thread.join(timeout=3)


def test_witness_client_refuses_receipt_for_another_stream(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    receipt = witness.anchor("other-stream", 1, D1)
    response = sats_canon.canonical_bytes(
        {
            "schema": WC.WITNESS_RPC_SCHEMA,
            "ok": True,
            "receipt": receipt,
        }
    ) + b"\n"
    port, thread = _one_shot_tls_responder(pki, response)
    client = _client(pki, port, witness.public)
    with pytest.raises(WC.WitnessClientError):
        client.checkpoint("broker-audit")
    thread.join(timeout=3)


def test_witness_server_refuses_request_over_configured_limit(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    server = _server(witness, pki, max_request_bytes=64)
    server.start()
    try:
        payload = sats_canon.canonical_bytes(
            _request("anchor", stream_id="stream-" + "a" * 40, sequence=1, digest=D1)
        ) + b"\n"
        assert len(payload) > 64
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
        assert witness.head("stream-" + "a" * 40) is None
    finally:
        server.stop()


def test_witness_client_refuses_wrong_witness_reply_shapes(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    for response in (
        b"not-json\n",
        b"[]\n",
        b'{"schema":"wrong","ok":true,"receipt":null}\n',
        b'{"schema":"bubble-production-witness-rpc-v1","ok":"yes","receipt":null}\n',
        b'{"schema":"bubble-production-witness-rpc-v1","ok":true}\n',
        b'{"schema":"bubble-production-witness-rpc-v1","ok":true,"receipt":{}}\n',
    ):
        port, thread = _one_shot_tls_responder(pki, response)
        client = _client(pki, port, witness.public)
        with pytest.raises(WC.WitnessClientError):
            client.checkpoint("broker-audit")
        thread.join(timeout=3)


def test_witness_client_wraps_json_limit_and_deep_nesting_errors(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    for response in (
        b'{"schema":"bubble-production-witness-rpc-v1","ok":true,"receipt":'
        + b"9" * 5000
        + b"}\n",
        b"[" * 3000 + b"0" + b"]" * 3000 + b"\n",
    ):
        port, thread = _one_shot_tls_responder(pki, response)
        client = _client(pki, port, witness.public)
        with pytest.raises(WC.WitnessClientError):
            client.checkpoint("broker-audit")
        thread.join(timeout=3)


def test_witness_client_refuses_oversized_response(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    response = b'{"schema":"bubble-production-witness-rpc-v1","ok":true,"receipt":null}' + b" " * 40000 + b"\n"
    port, thread = _one_shot_tls_responder(pki, response)
    client = _client(pki, port, witness.public)
    with pytest.raises(WC.WitnessClientError):
        client.checkpoint("broker-audit")
    thread.join(timeout=3)


def test_witness_server_refuses_rollback_gap_and_conflict(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    server = _server(witness, pki)
    server.start()
    try:
        client = _client(pki, server.port, witness.public)
        client.anchor("broker-audit", 1, D1)
        with pytest.raises(WC.WitnessClientError):
            client.anchor("broker-audit", 1, D2)
        with pytest.raises(WC.WitnessClientError):
            client.anchor("broker-audit", 3, D2)
        assert witness.head("broker-audit")["sequence"] == 1
        client.anchor("broker-audit", 2, D2)
        assert witness.head("broker-audit")["sequence"] == 2
    finally:
        server.stop()


def test_witness_server_persists_across_restart(tmp_path):
    pki = _pki(tmp_path)
    keypair = PC.HybridKeyPair.generate()
    witness = W.Witness(
        keypair,
        tmp_path / "witness.json",
        host="witness.test",
        broker_host="broker.test",
    )
    first = _server(witness, pki)
    first.start()
    try:
        client = _client(pki, first.port, witness.public)
        client.anchor("broker-audit", 1, D1)
    finally:
        first.stop()
    second_witness = W.Witness(
        keypair,
        tmp_path / "witness.json",
        host="witness.test",
        broker_host="broker.test",
    )
    second = _server(second_witness, pki)
    second.start()
    try:
        client = _client(pki, second.port, witness.public)
        head = client.checkpoint("broker-audit")
        assert head["sequence"] == 1
        assert head["digest"] == D1
        client.anchor("broker-audit", 2, D2)
        assert second_witness.head("broker-audit")["sequence"] == 2
    finally:
        second.stop()


def test_witness_client_enforces_total_exchange_deadline(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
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

    def run():
        try:
            conn, _addr = listener.accept()
            conn.settimeout(3)
            with context.wrap_socket(conn, server_side=True) as tls:
                tls.settimeout(3)
                tls.recv(4096)
                for byte in b'{"schema":"bubble-production-witness-rpc-v1","ok":true,"receipt":null}\n':
                    tls.sendall(bytes([byte]))
                    time.sleep(0.15)
        except Exception:
            pass
        finally:
            listener.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    client = _client(pki, port, witness.public, timeout=0.35)
    started = time.monotonic()
    with pytest.raises(WC.WitnessClientError):
        client.checkpoint("broker-audit")
    elapsed = time.monotonic() - started
    assert elapsed < 1.5
    thread.join(timeout=3)


def test_witness_server_enforces_total_request_deadline(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    server = _server(witness, pki, request_timeout=0.4)
    server.start()
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cafile=str(pki["ca_cert"]))
        context.load_cert_chain(str(pki["client_cert"]), str(pki["client_key"]))
        payload = sats_canon.canonical_bytes(_request("anchor", sequence=1, digest=D1)) + b"\n"
        started = time.monotonic()
        with socket.create_connection(("127.0.0.1", server.port), timeout=3) as raw:
            with context.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                tls.settimeout(3)
                try:
                    for byte in payload:
                        tls.sendall(bytes([byte]))
                        time.sleep(0.08)
                except OSError:
                    pass
                try:
                    assert tls.recv(65536) == b""
                except OSError:
                    pass
        assert time.monotonic() - started < 2.0
        assert witness.head("broker-audit") is None
    finally:
        server.stop()


def test_witness_client_refuses_tls12_only_server(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    port, thread = _one_shot_tls_responder(
        pki,
        b'{"schema":"bubble-production-witness-rpc-v1","ok":true,"receipt":null}\n',
        minimum=ssl.TLSVersion.TLSv1_2,
        maximum=ssl.TLSVersion.TLSv1_2,
    )
    client = _client(pki, port, witness.public)
    with pytest.raises(WC.WitnessClientError):
        client.checkpoint("broker-audit")
    thread.join(timeout=3)


def test_witness_client_refuses_bad_peer_certificates(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    response = b'{"schema":"bubble-production-witness-rpc-v1","ok":true,"receipt":null}\n'
    for cert_name, key_name in (
        ("wrong_eku_server_cert", "wrong_eku_server_key"),
        ("expired_server_cert", "expired_server_key"),
        ("wrong_san_server_cert", "wrong_san_server_key"),
    ):
        port, thread = _one_shot_tls_responder(
            pki,
            response,
            server_cert=pki[cert_name],
            server_key=pki[key_name],
        )
        client = _client(pki, port, witness.public)
        with pytest.raises(WC.WitnessClientError):
            client.checkpoint("broker-audit")
        thread.join(timeout=3)


def test_witness_hostile_configuration_values(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    with pytest.raises(WC.WitnessClientError):
        _client(pki, 0, witness.public)
    with pytest.raises(WC.WitnessClientError):
        _client(pki, 70000, witness.public)
    with pytest.raises(WC.WitnessClientError):
        _client(pki, 1, "not-a-key")
    with pytest.raises(WC.WitnessClientError):
        _client(pki, 1, witness.public, timeout=0)
    with pytest.raises(WC.WitnessClientError):
        _client(pki, 1, witness.public, timeout=True)
    with pytest.raises(WC.WitnessClientError):
        _client(pki, 1, witness.public, caller_id="bad caller")
    with pytest.raises(WS.WitnessServiceError):
        _server(witness, pki, allowed=())
    with pytest.raises(WS.WitnessServiceError):
        _server(witness, pki, allowed="app-a")
    with pytest.raises(WS.WitnessServiceError):
        _server(witness, pki, allowed=("bad caller",))
    with pytest.raises(WS.WitnessServiceError):
        _server(witness, pki, request_timeout=0)
    with pytest.raises(WS.WitnessServiceError):
        _server(witness, pki, max_request_bytes=True)
    with pytest.raises(WS.WitnessServiceError):
        _server(witness, pki, max_connections=0)


def test_witness_private_key_mode_checks(tmp_path, monkeypatch):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    assert WC._mode_is_owner_only(0o600) is True
    assert WC._mode_is_owner_only(0o400) is True
    assert WC._mode_is_owner_only(0o640) is False
    assert WC._mode_is_owner_only(0o644) is False
    monkeypatch.setattr(WC, "_private_key_mode_ok", lambda path: False)
    with pytest.raises(WC.WitnessClientError):
        _client(pki, 1, witness.public)
    monkeypatch.setattr(WS, "_private_key_mode_ok", lambda path: False)
    with pytest.raises(WS.WitnessServiceError):
        _server(witness, pki)


def test_witness_server_context_pins_tls13_and_disables_tickets(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    server = _server(witness, pki)
    assert server._context.minimum_version == ssl.TLSVersion.TLSv1_3
    assert server._context.maximum_version == ssl.TLSVersion.TLSv1_3
    assert server._context.verify_mode == ssl.CERT_REQUIRED
    assert server._context.num_tickets == 0


def test_witness_server_stop_is_idempotent_and_port_is_ephemeral(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    server = _server(witness, pki)
    with pytest.raises(WS.WitnessServiceError):
        _ = server.port
    server.start()
    port = server.port
    assert port > 0
    with pytest.raises(WS.WitnessServiceError):
        server.start()
    server.stop()
    server.stop()


def test_witness_client_refuses_revoked_server_certificate(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    _revoke_peer_in_crl(pki, pki["server_cert"])
    server = _server(witness, pki)
    server.start()
    try:
        client = _client(pki, server.port, witness.public)
        with pytest.raises(WC.WitnessClientError):
            client.anchor("broker-audit", 1, D1)
        assert witness.head("broker-audit") is None
    finally:
        server.stop()


def test_witness_server_refuses_revoked_client_certificate(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    _revoke_peer_in_crl(pki, pki["client_cert"])
    server = _server(witness, pki)
    server.start()
    try:
        client = _client(pki, server.port, witness.public)
        with pytest.raises(WC.WitnessClientError):
            client.anchor("broker-audit", 1, D1)
        assert witness.head("broker-audit") is None
    finally:
        server.stop()


def test_witness_client_deadline_bounds_slow_ocsp_lookup(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    server = _server(witness, pki)
    server.start()
    try:
        client = _client(
            pki,
            server.port,
            witness.public,
            timeout=0.5,
            revocation=_slow_ocsp_policy(pki),
        )
        started = time.monotonic()
        with pytest.raises(WC.WitnessClientError):
            client.anchor("broker-audit", 1, D1)
        assert time.monotonic() - started < 1.2
        assert witness.head("broker-audit") is None
    finally:
        server.stop()


def test_witness_server_request_deadline_bounds_slow_ocsp_lookup(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    server = _server(
        witness,
        pki,
        request_timeout=0.5,
        max_connections=1,
        revocation=_slow_ocsp_policy(pki),
    )
    server.start()
    try:
        client = _client(pki, server.port, witness.public)
        started = time.monotonic()
        with pytest.raises(WC.WitnessClientError):
            client.anchor("broker-audit", 1, D1)
        assert time.monotonic() - started < 1.2
        assert witness.head("broker-audit") is None
    finally:
        server.stop()


def test_witness_transport_requires_revocation_policy(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    Path(str(pki["ca_cert"]) + ".crl").unlink()
    with pytest.raises(WC.WitnessClientError):
        _client(pki, 443, witness.public)
    with pytest.raises(WS.WitnessServiceError):
        _server(witness, pki)
    with pytest.raises(WC.WitnessClientError):
        _client(pki, 443, witness.public, revocation=object())


def test_witness_server_enforces_per_caller_stream_grants(tmp_path):
    pki = _pki(tmp_path)
    witness = _witness(tmp_path)
    server = _server(witness, pki, stream_grants={"app-a": ("broker-audit",)})
    server.start()
    try:
        client = _client(pki, server.port, witness.public)
        with pytest.raises(WC.WitnessClientError):
            client.anchor("other-stream", 1, D1)
        assert witness.head("other-stream") is None
        assert client.anchor("broker-audit", 1, D1)["digest"] == D1
    finally:
        server.stop()
