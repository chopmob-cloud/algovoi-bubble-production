# SPDX-License-Identifier: Apache-2.0
"""CRL and optional OCSP revocation checks for the TLS transports.

Revocation checking is mandatory on every TLS handshake in the broker and
witness transports. A caller may pass an explicit policy or let the transport
derive one from the trusted CA file: the CRL is then read from the sibling
path ``<ca-file>.crl``. Missing, unreadable, expired, wrong-issuer or
signature-invalid CRL data fails closed, and an OCSP failure never falls back
to the CRL result.
"""
from __future__ import annotations

from datetime import datetime, timezone
import math
import os
from pathlib import Path
import socket
import ssl
import time
from typing import Any, Callable
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from cryptography.x509 import ocsp


class TLSRevocationError(ValueError):
    """Raised when revocation policy configuration or a peer check fails."""


MAX_CERT_BYTES = 1_048_576
MAX_CRL_BYTES = 4_194_304
MAX_OCSP_RESPONSE_BYTES = 65_536
MAX_CLOCK_SKEW_SECONDS = 60.0


def _require_path(value: Any, name: str) -> str:
    try:
        path = os.fspath(value)
    except Exception as exc:
        raise TLSRevocationError(f"{name} must name an existing file") from exc
    if type(path) is not str or not path:
        raise TLSRevocationError(f"{name} must name an existing file")
    try:
        if not Path(path).is_file():
            raise TLSRevocationError(f"{name} must name an existing file")
    except OSError as exc:
        raise TLSRevocationError(f"{name} must name an existing file") from exc
    return path


def _require_timeout(value: Any, name: str) -> float:
    if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
        raise TLSRevocationError(f"{name} must be a positive finite number")
    return float(value)


def _require_size(value: Any, name: str, upper: int) -> int:
    if type(value) is not int or not 1 <= value <= upper:
        raise TLSRevocationError(f"{name} is out of range")
    return value


def _require_ocsp_url(value: Any) -> str:
    if (
        type(value) is not str
        or not value
        or len(value) > 2048
        or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in value)
    ):
        raise TLSRevocationError("ocsp_url must be a bounded HTTP(S) URL")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError as exc:
        raise TLSRevocationError("ocsp_url must be a bounded HTTP(S) URL") from exc
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise TLSRevocationError("ocsp_url must be a bounded HTTP(S) URL")
    if parts.username is not None or parts.password is not None:
        raise TLSRevocationError("ocsp_url must not contain credentials")
    if port is not None and not 1 <= port <= 65535:
        raise TLSRevocationError("ocsp_url must be a bounded HTTP(S) URL")
    return value


def _load_issuer_certs(path: str) -> tuple[x509.Certificate, ...]:
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise TLSRevocationError("issuer certificate file is unreadable") from exc
    try:
        certs = tuple(x509.load_pem_x509_certificates(data))
    except ValueError:
        try:
            certs = (x509.load_der_x509_certificate(data),)
        except ValueError as exc:
            raise TLSRevocationError("issuer certificate file is invalid") from exc
    if not certs:
        raise TLSRevocationError("issuer certificate file is invalid")
    return certs


def _load_crl(crl_file: str) -> x509.CertificateRevocationList:
    try:
        data = Path(crl_file).read_bytes()
    except OSError as exc:
        raise TLSRevocationError("CRL file is missing or unreadable") from exc
    if not 1 <= len(data) <= MAX_CRL_BYTES:
        raise TLSRevocationError("CRL file is missing or unreadable")
    try:
        crl = x509.load_pem_x509_crl(data)
    except ValueError:
        try:
            crl = x509.load_der_x509_crl(data)
        except ValueError as exc:
            raise TLSRevocationError("CRL is malformed") from exc
    return crl


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TLSRevocationError("OCSP deadline exceeded")
    return remaining


def _http_post_ocsp(url: str, body: bytes, timeout: float, max_bytes: int) -> bytes:
    parts = urlsplit(url)
    host = parts.hostname
    assert host is not None
    port = parts.port or (443 if parts.scheme == "https" else 80)
    target = parts.path or "/"
    if parts.query:
        target = f"{target}?{parts.query}"
    deadline = time.monotonic() + timeout
    request = (
        f"POST {target} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "Content-Type: application/ocsp-request\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii") + body
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            raw.settimeout(_remaining(deadline))
            with (
                ssl.create_default_context().wrap_socket(raw, server_hostname=host)
                if parts.scheme == "https"
                else raw
            ) as sock:
                sock.settimeout(_remaining(deadline))
                sock.sendall(request)
                chunks: list[bytes] = []
                total = 0
                while True:
                    sock.settimeout(_remaining(deadline))
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes + 16_384:
                        raise TLSRevocationError("OCSP HTTP response is too large")
                    chunks.append(chunk)
    except TLSRevocationError:
        raise
    except (OSError, ssl.SSLError, TimeoutError, ValueError) as exc:
        raise TLSRevocationError("OCSP request failed") from exc
    raw_response = b"".join(chunks)
    head, separator, payload = raw_response.partition(b"\r\n\r\n")
    if not separator:
        raise TLSRevocationError("OCSP HTTP response is malformed")
    lines = head.split(b"\r\n")
    if not lines or len(lines[0].split(b" ")) < 2 or lines[0].split(b" ")[1] != b"200":
        raise TLSRevocationError("OCSP HTTP status is not 200")
    if not 1 <= len(payload) <= max_bytes:
        raise TLSRevocationError("OCSP response is empty or too large")
    return payload


def _verify_signature(
    public_key: Any,
    signature: bytes,
    data: bytes,
    algorithm: Any,
    *,
    label: str,
) -> None:
    try:
        if isinstance(public_key, rsa.RSAPublicKey):
            if algorithm is None:
                raise TLSRevocationError(f"{label} signature algorithm is missing")
            public_key.verify(signature, data, padding.PKCS1v15(), algorithm)
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            if algorithm is None:
                raise TLSRevocationError(f"{label} signature algorithm is missing")
            public_key.verify(signature, data, ec.ECDSA(algorithm))
        elif isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            public_key.verify(signature, data)
        else:
            raise TLSRevocationError(f"{label} key type is not supported")
    except InvalidSignature as exc:
        raise TLSRevocationError(f"{label} signature is invalid") from exc
    except TLSRevocationError:
        raise
    except Exception as exc:
        raise TLSRevocationError(f"{label} signature is invalid") from exc


class TLSRevocationPolicy:
    """Mandatory CRL check plus optional fail-closed OCSP check."""

    def __init__(
        self,
        *,
        crl_file: str | os.PathLike[str],
        issuer_cert_file: str | os.PathLike[str],
        ocsp_url: str | None = None,
        ocsp_timeout: float = 2.0,
        max_ocsp_response_bytes: int = MAX_OCSP_RESPONSE_BYTES,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._crl_file = _require_path(crl_file, "crl_file")
        issuer_path = _require_path(issuer_cert_file, "issuer_cert_file")
        self._issuer_certs = _load_issuer_certs(issuer_path)
        self._ocsp_url = None if ocsp_url is None else _require_ocsp_url(ocsp_url)
        self._ocsp_timeout = _require_timeout(ocsp_timeout, "ocsp_timeout")
        self._max_ocsp_bytes = _require_size(
            max_ocsp_response_bytes,
            "max_ocsp_response_bytes",
            MAX_OCSP_RESPONSE_BYTES,
        )
        if clock is not None and not callable(clock):
            raise TLSRevocationError("clock must be callable")
        self._clock = clock

    @classmethod
    def for_ca_file(
        cls,
        ca_file: str | os.PathLike[str],
        **kwargs: Any,
    ) -> "TLSRevocationPolicy":
        ca_path = _require_path(ca_file, "ca_file")
        return cls(crl_file=f"{ca_path}.crl", issuer_cert_file=ca_path, **kwargs)

    def _now(self) -> datetime:
        if self._clock is None:
            return datetime.now(timezone.utc)
        value = self._clock()
        if type(value) is not datetime:
            raise TLSRevocationError("clock returned a non-datetime value")
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    def _check_freshness(
        self,
        *,
        this_update: datetime,
        next_update: datetime | None,
        now: datetime,
        label: str,
    ) -> None:
        skew = now.timestamp() + MAX_CLOCK_SKEW_SECONDS
        if _as_utc(this_update).timestamp() > skew:
            raise TLSRevocationError(f"{label} is not yet valid")
        if next_update is None:
            raise TLSRevocationError(f"{label} has no next-update time")
        if _as_utc(next_update) < now:
            raise TLSRevocationError(f"{label} is stale")

    def _check_crl(
        self,
        cert: x509.Certificate,
        issuer_certs: tuple[x509.Certificate, ...],
        now: datetime,
    ) -> None:
        crl = _load_crl(self._crl_file)
        if crl.issuer != cert.issuer:
            raise TLSRevocationError("CRL issuer does not match peer certificate")
        signers = [
            issuer
            for issuer in issuer_certs
            if issuer.subject == crl.issuer
            and crl.is_signature_valid(issuer.public_key())
        ]
        if not signers:
            raise TLSRevocationError("CRL signature or issuer is invalid")
        self._check_freshness(
            this_update=crl.last_update_utc,
            next_update=crl.next_update_utc,
            now=now,
            label="CRL",
        )
        if crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
            raise TLSRevocationError("peer certificate is revoked")

    def _check_ocsp(
        self,
        cert: x509.Certificate,
        issuer_certs: tuple[x509.Certificate, ...],
        now: datetime,
        timeout: float | None = None,
    ) -> None:
        assert self._ocsp_url is not None
        request = None
        for issuer in issuer_certs:
            if issuer.subject != cert.issuer:
                continue
            request = (
                ocsp.OCSPRequestBuilder()
                .add_certificate(cert, issuer, hashes.SHA256())
                .build()
            )
            break
        if request is None:
            raise TLSRevocationError("no trusted issuer for OCSP request")
        budget = (
            self._ocsp_timeout
            if timeout is None
            else min(self._ocsp_timeout, timeout)
        )
        body = request.public_bytes(serialization.Encoding.DER)
        der = _http_post_ocsp(
            self._ocsp_url,
            body,
            budget,
            self._max_ocsp_bytes,
        )
        try:
            response = ocsp.load_der_ocsp_response(der)
        except (ValueError, TypeError) as exc:
            raise TLSRevocationError("OCSP response is malformed") from exc
        if response.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
            raise TLSRevocationError("OCSP response is not successful")
        if response.serial_number != cert.serial_number:
            raise TLSRevocationError("OCSP response serial does not match")
        try:
            this_update = response.this_update_utc
            next_update = response.next_update_utc
        except ValueError as exc:
            raise TLSRevocationError("OCSP response has no validity window") from exc
        if this_update is None:
            raise TLSRevocationError("OCSP response has no validity window")
        self._check_freshness(
            this_update=this_update,
            next_update=next_update,
            now=now,
            label="OCSP response",
        )
        verified = False
        for issuer in issuer_certs:
            if issuer.subject != cert.issuer:
                continue
            try:
                _verify_signature(
                    issuer.public_key(),
                    response.signature,
                    response.tbs_response_bytes,
                    response.signature_hash_algorithm,
                    label="OCSP responder",
                )
            except (TLSRevocationError, UnsupportedAlgorithm):
                continue
            verified = True
            break
        if not verified:
            raise TLSRevocationError("OCSP responder signature is invalid")
        status = response.certificate_status
        if status == ocsp.OCSPCertStatus.GOOD:
            return
        if status == ocsp.OCSPCertStatus.REVOKED:
            raise TLSRevocationError("peer certificate is revoked")
        if status == ocsp.OCSPCertStatus.UNKNOWN:
            raise TLSRevocationError("OCSP certificate status is unknown")
        raise TLSRevocationError("OCSP certificate status is invalid")

    def check_peer_certificate(
        self, der_cert: bytes | None, *, timeout: float | None = None
    ) -> None:
        if timeout is not None:
            if (
                type(timeout) not in (int, float)
                or not math.isfinite(timeout)
                or timeout <= 0
            ):
                raise TLSRevocationError("revocation deadline must be positive and finite")
        if type(der_cert) is not bytes or not 1 <= len(der_cert) <= MAX_CERT_BYTES:
            raise TLSRevocationError("peer certificate is missing or too large")
        try:
            cert = x509.load_der_x509_certificate(der_cert)
        except ValueError as exc:
            raise TLSRevocationError("peer certificate is malformed") from exc
        issuer_certs = tuple(
            candidate
            for candidate in self._issuer_certs
            if candidate.subject == cert.issuer
        )
        if not issuer_certs:
            raise TLSRevocationError("no trusted issuer for peer certificate")
        now = self._now()
        self._check_crl(cert, issuer_certs, now)
        if self._ocsp_url is not None:
            self._check_ocsp(cert, issuer_certs, now, timeout=timeout)
