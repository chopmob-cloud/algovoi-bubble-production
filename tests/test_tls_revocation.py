# SPDX-License-Identifier: Apache-2.0
"""Tests for mandatory CRL and optional fail-closed OCSP checks."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import ipaddress
import socket
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import pytest

import tls_revocation as TR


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
        .not_valid_after(now + timedelta(days=2))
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


def _issue_leaf(common_name: str, ca_key, ca_cert, usage):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=1))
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
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


def _write_crl(
    path,
    signer_key,
    issuer_cert,
    revoked=(),
    *,
    last_delta=timedelta(minutes=1),
    next_delta=timedelta(days=1),
    issuer_name=None,
):
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer_name or issuer_cert.subject)
        .last_update(now - last_delta)
        .next_update(now + next_delta)
    )
    for serial in revoked:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(now)
            .build()
        )
    crl = builder.sign(signer_key, hashes.SHA256())
    path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))


def _pki(tmp_path):
    ca_key, ca_cert = _issue_ca("Revocation Test CA")
    server_key, server_cert = _issue_leaf(
        "broker.test", ca_key, ca_cert, ExtendedKeyUsageOID.SERVER_AUTH
    )
    client_key, client_cert = _issue_leaf(
        "app-a", ca_key, ca_cert, ExtendedKeyUsageOID.CLIENT_AUTH
    )
    rogue_key, rogue_cert = _issue_ca("Rogue CA")
    ca_path = tmp_path / "ca.pem"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    crl_path = tmp_path / "ca.pem.crl"
    _write_crl(crl_path, ca_key, ca_cert)
    return {
        "ca_key": ca_key,
        "ca_cert": ca_cert,
        "ca_path": ca_path,
        "crl_path": crl_path,
        "server_key": server_key,
        "server_cert": server_cert,
        "client_key": client_key,
        "client_cert": client_cert,
        "rogue_key": rogue_key,
        "rogue_cert": rogue_cert,
        "server_der": server_cert.public_bytes(serialization.Encoding.DER),
        "client_der": client_cert.public_bytes(serialization.Encoding.DER),
    }


def _policy(pki, **kwargs):
    return TR.TLSRevocationPolicy(
        crl_file=pki["crl_path"],
        issuer_cert_file=pki["ca_path"],
        **kwargs,
    )


def test_crl_accepts_unrevoked_peer_and_reloads_rotation(tmp_path):
    pki = _pki(tmp_path)
    policy = _policy(pki)
    policy.check_peer_certificate(pki["server_der"])
    _write_crl(pki["crl_path"], pki["ca_key"], pki["ca_cert"], (pki["server_cert"].serial_number,))
    with pytest.raises(TR.TLSRevocationError, match="revoked"):
        policy.check_peer_certificate(pki["server_der"])


def test_crl_refuses_missing_empty_and_malformed_data(tmp_path):
    pki = _pki(tmp_path)
    policy = _policy(pki)
    pki["crl_path"].unlink()
    with pytest.raises(TR.TLSRevocationError, match="missing or unreadable"):
        policy.check_peer_certificate(pki["server_der"])
    pki["crl_path"].write_bytes(b"")
    with pytest.raises(TR.TLSRevocationError, match="missing or unreadable"):
        policy.check_peer_certificate(pki["server_der"])
    pki["crl_path"].write_bytes(b"not a crl")
    with pytest.raises(TR.TLSRevocationError, match="malformed"):
        policy.check_peer_certificate(pki["server_der"])


def test_crl_refuses_stale_and_future_dated_crls(tmp_path):
    pki = _pki(tmp_path)
    policy = _policy(pki)
    _write_crl(
        pki["crl_path"],
        pki["ca_key"],
        pki["ca_cert"],
        last_delta=timedelta(hours=2),
        next_delta=timedelta(hours=-1),
    )
    with pytest.raises(TR.TLSRevocationError, match="stale"):
        policy.check_peer_certificate(pki["server_der"])
    _write_crl(
        pki["crl_path"],
        pki["ca_key"],
        pki["ca_cert"],
        last_delta=timedelta(hours=-2),
        next_delta=timedelta(days=1),
    )
    with pytest.raises(TR.TLSRevocationError, match="not yet valid"):
        policy.check_peer_certificate(pki["server_der"])


def test_crl_refuses_wrong_issuer_and_invalid_signature(tmp_path):
    pki = _pki(tmp_path)
    policy = _policy(pki)
    _write_crl(
        pki["crl_path"],
        pki["rogue_key"],
        pki["rogue_cert"],
        issuer_name=pki["rogue_cert"].subject,
    )
    with pytest.raises(TR.TLSRevocationError, match="issuer does not match"):
        policy.check_peer_certificate(pki["server_der"])
    _write_crl(
        pki["crl_path"],
        pki["rogue_key"],
        pki["ca_cert"],
        issuer_name=pki["ca_cert"].subject,
    )
    with pytest.raises(TR.TLSRevocationError, match="signature or issuer is invalid"):
        policy.check_peer_certificate(pki["server_der"])


def test_peer_missing_or_untrusted_issuer_is_refused(tmp_path):
    pki = _pki(tmp_path)
    policy = _policy(pki)
    with pytest.raises(TR.TLSRevocationError, match="missing"):
        policy.check_peer_certificate(None)
    with pytest.raises(TR.TLSRevocationError, match="malformed"):
        policy.check_peer_certificate(b"not a cert")
    rogue_key, rogue_cert = pki["rogue_key"], pki["rogue_cert"]
    rogue_path = tmp_path / "rogue.pem"
    rogue_path.write_bytes(rogue_cert.public_bytes(serialization.Encoding.PEM))
    rogue_policy = TR.TLSRevocationPolicy(
        crl_file=pki["crl_path"], issuer_cert_file=rogue_path
    )
    with pytest.raises(TR.TLSRevocationError, match="no trusted issuer"):
        rogue_policy.check_peer_certificate(pki["server_der"])


def test_policy_constructor_refuses_hostile_configuration(tmp_path):
    pki = _pki(tmp_path)
    with pytest.raises(TR.TLSRevocationError):
        TR.TLSRevocationPolicy(crl_file=tmp_path / "missing.crl", issuer_cert_file=pki["ca_path"])
    with pytest.raises(TR.TLSRevocationError):
        TR.TLSRevocationPolicy(crl_file=pki["crl_path"], issuer_cert_file=tmp_path / "missing.pem")
    bad_issuer = tmp_path / "bad-issuer.pem"
    bad_issuer.write_bytes(b"not a cert")
    with pytest.raises(TR.TLSRevocationError):
        TR.TLSRevocationPolicy(crl_file=pki["crl_path"], issuer_cert_file=bad_issuer)
    for url in (
        "",
        "ftp://127.0.0.1/ocsp",
        "http://user:pass@127.0.0.1/ocsp",
        "http://127.0.0.1/ocsp with space",
        "http:///ocsp",
        True,
    ):
        with pytest.raises(TR.TLSRevocationError):
            _policy(pki, ocsp_url=url)
    for timeout in (0, -1, float("nan"), float("inf"), True, "1"):
        with pytest.raises(TR.TLSRevocationError):
            _policy(pki, ocsp_timeout=timeout)
    for size in (0, True, 70_000):
        with pytest.raises(TR.TLSRevocationError):
            _policy(pki, max_ocsp_response_bytes=size)
    with pytest.raises(TR.TLSRevocationError):
        _policy(pki, clock="now")


def _ocsp_bytes(
    pki,
    cert,
    *,
    signer_key=None,
    status=ocsp.OCSPCertStatus.GOOD,
    this_delta=timedelta(0),
    next_delta=timedelta(minutes=5),
    serial=None,
    issuer=None,
):
    now = datetime.now(timezone.utc)
    issuer_cert = issuer or pki["ca_cert"]
    builder = (
        ocsp.OCSPResponseBuilder()
        .add_response(
            cert=cert,
            issuer=issuer_cert,
            algorithm=hashes.SHA256(),
            cert_status=status,
            this_update=now + this_delta,
            next_update=now + next_delta,
            revocation_time=now if status == ocsp.OCSPCertStatus.REVOKED else None,
            revocation_reason=None,
        )
        .responder_id(ocsp.OCSPResponderEncoding.HASH, issuer_cert)
    )
    response = builder.sign(signer_key or pki["ca_key"], hashes.SHA256())
    if serial is not None:
        # Re-signing is easier than patching DER; build a response for that serial.
        raise AssertionError("serial override handled by caller")
    return response.public_bytes(serialization.Encoding.DER)


def _http_responder(
    body: bytes,
    *,
    status=b"200 OK",
    trickle: bool = False,
    delay: float = 0.0,
):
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
            with conn:
                conn.settimeout(3)
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                head, _, rest = data.partition(b"\r\n\r\n")
                length = 0
                for line in head.split(b"\r\n")[1:]:
                    name, _, value = line.partition(b":")
                    if name.strip().lower() == b"content-length":
                        length = int(value.strip())
                while len(rest) < length:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    rest += chunk
                if delay:
                    time.sleep(delay)
                if trickle:
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n")
                    for byte in body[:10]:
                        conn.sendall(bytes([byte]))
                        time.sleep(0.2)
                else:
                    conn.sendall(
                        b"HTTP/1.1 "
                        + status
                        + b"\r\nContent-Type: application/ocsp-response\r\nContent-Length: "
                        + str(len(body)).encode("ascii")
                        + b"\r\nConnection: close\r\n\r\n"
                        + body
                    )
        except Exception as exc:
            errors.append(exc)
        finally:
            listener.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return f"http://127.0.0.1:{port}/ocsp", thread, errors


def test_ocsp_good_revoked_and_unknown_statuses(tmp_path):
    pki = _pki(tmp_path)
    good = _ocsp_bytes(pki, pki["server_cert"])
    url, thread, _errors = _http_responder(good)
    _policy(pki, ocsp_url=url).check_peer_certificate(pki["server_der"])
    thread.join(timeout=3)
    revoked = _ocsp_bytes(pki, pki["server_cert"], status=ocsp.OCSPCertStatus.REVOKED)
    url, thread, _errors = _http_responder(revoked)
    with pytest.raises(TR.TLSRevocationError, match="revoked"):
        _policy(pki, ocsp_url=url).check_peer_certificate(pki["server_der"])
    thread.join(timeout=3)
    unknown = _ocsp_bytes(pki, pki["server_cert"], status=ocsp.OCSPCertStatus.UNKNOWN)
    url, thread, _errors = _http_responder(unknown)
    with pytest.raises(TR.TLSRevocationError, match="unknown"):
        _policy(pki, ocsp_url=url).check_peer_certificate(pki["server_der"])
    thread.join(timeout=3)


def test_ocsp_malformed_success_and_signature_failures(tmp_path):
    pki = _pki(tmp_path)
    url, thread, _errors = _http_responder(b"not der")
    with pytest.raises(TR.TLSRevocationError, match="malformed"):
        _policy(pki, ocsp_url=url).check_peer_certificate(pki["server_der"])
    thread.join(timeout=3)
    forged = bytearray(_ocsp_bytes(pki, pki["server_cert"]))
    forged[-1] ^= 1
    url, thread, _errors = _http_responder(bytes(forged))
    with pytest.raises(TR.TLSRevocationError, match="signature is invalid"):
        _policy(pki, ocsp_url=url).check_peer_certificate(pki["server_der"])
    thread.join(timeout=3)
    wrong = _ocsp_bytes(pki, pki["client_cert"])
    url, thread, _errors = _http_responder(wrong)
    with pytest.raises(TR.TLSRevocationError, match="serial does not match"):
        _policy(pki, ocsp_url=url).check_peer_certificate(pki["server_der"])
    thread.join(timeout=3)


def test_ocsp_stale_future_and_unsuccessful_responses_refused(tmp_path):
    pki = _pki(tmp_path)
    stale = _ocsp_bytes(
        pki,
        pki["server_cert"],
        this_delta=timedelta(minutes=-10),
        next_delta=timedelta(minutes=-1),
    )
    url, thread, _errors = _http_responder(stale)
    with pytest.raises(TR.TLSRevocationError, match="stale"):
        _policy(pki, ocsp_url=url).check_peer_certificate(pki["server_der"])
    thread.join(timeout=3)
    future = _ocsp_bytes(
        pki,
        pki["server_cert"],
        this_delta=timedelta(hours=1),
        next_delta=timedelta(hours=2),
    )
    url, thread, _errors = _http_responder(future)
    with pytest.raises(TR.TLSRevocationError, match="not yet valid"):
        _policy(pki, ocsp_url=url).check_peer_certificate(pki["server_der"])
    thread.join(timeout=3)
    unsuccessful = ocsp.OCSPResponseBuilder.build_unsuccessful(
        ocsp.OCSPResponseStatus.UNAUTHORIZED
    ).public_bytes(serialization.Encoding.DER)
    url, thread, _errors = _http_responder(unsuccessful)
    with pytest.raises(TR.TLSRevocationError, match="not successful"):
        _policy(pki, ocsp_url=url).check_peer_certificate(pki["server_der"])
    thread.join(timeout=3)


def test_ocsp_unknown_signature_algorithm_is_wrapped(tmp_path):
    pki = _pki(tmp_path)
    good = _ocsp_bytes(pki, pki["server_cert"])
    ecdsa_sha256 = bytes.fromhex("06082a8648ce3d040302")
    unknown_oid = bytes.fromhex("06082b060104018f4f01")
    assert len(ecdsa_sha256) == len(unknown_oid)
    assert ecdsa_sha256 in good
    mutated = good.replace(ecdsa_sha256, unknown_oid)
    url, thread, _errors = _http_responder(mutated)
    with pytest.raises(TR.TLSRevocationError, match="signature is invalid"):
        _policy(pki, ocsp_url=url).check_peer_certificate(pki["server_der"])
    thread.join(timeout=3)


def test_policy_timeout_argument_bounds_ocsp_lookup(tmp_path):
    pki = _pki(tmp_path)
    body = _ocsp_bytes(pki, pki["server_cert"])
    url, thread, _errors = _http_responder(body, trickle=True)
    policy = _policy(pki, ocsp_url=url, ocsp_timeout=3.0)
    started = time.monotonic()
    with pytest.raises(TR.TLSRevocationError, match="OCSP"):
        policy.check_peer_certificate(pki["server_der"], timeout=0.4)
    elapsed = time.monotonic() - started
    thread.join(timeout=3)
    assert elapsed < 1.3


def test_policy_refuses_invalid_timeout_argument(tmp_path):
    pki = _pki(tmp_path)
    policy = _policy(pki)
    for timeout in (0, -1, float("nan"), float("inf"), True, "1"):
        with pytest.raises(TR.TLSRevocationError, match="deadline"):
            policy.check_peer_certificate(pki["server_der"], timeout=timeout)


def test_ocsp_http_failures_and_total_deadline_fail_closed(tmp_path):
    pki = _pki(tmp_path)
    body = _ocsp_bytes(pki, pki["server_cert"])
    url, thread, _errors = _http_responder(body, status=b"500 Internal Server Error")
    with pytest.raises(TR.TLSRevocationError, match="HTTP status is not 200"):
        _policy(pki, ocsp_url=url).check_peer_certificate(pki["server_der"])
    thread.join(timeout=3)
    url, thread, _errors = _http_responder(body, trickle=True)
    started = time.monotonic()
    with pytest.raises(TR.TLSRevocationError, match="OCSP"):
        _policy(pki, ocsp_url=url, ocsp_timeout=0.4).check_peer_certificate(
            pki["server_der"]
        )
    elapsed = time.monotonic() - started
    thread.join(timeout=3)
    assert elapsed < 1.3
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    with pytest.raises(TR.TLSRevocationError, match="OCSP request failed"):
        _policy(
            pki, ocsp_url=f"http://127.0.0.1:{port}/ocsp", ocsp_timeout=0.5
        ).check_peer_certificate(pki["server_der"])
