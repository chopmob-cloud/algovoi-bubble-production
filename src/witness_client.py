# SPDX-License-Identifier: Apache-2.0
"""Authenticated TLS client for a separately operated witness anchor."""
from __future__ import annotations

import json
import math
import os
from pathlib import Path
import re
import socket
import ssl
import time
from typing import Any

import sats_canon
from production_common import HybridPublicKey
from witness import WitnessError, verify_receipt
from tls_revocation import TLSRevocationError, TLSRevocationPolicy

WITNESS_RPC_SCHEMA = "bubble-production-witness-rpc-v1"
MAX_WITNESS_RESPONSE_BYTES = 32768
_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}\Z")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")


class WitnessClientError(WitnessError):
    """Raised when witness client configuration or transport fails."""


def _require_exact_str(value: Any, name: str) -> str:
    if (
        type(value) is not str
        or not value
        or len(value) > 255
        or value != value.strip()
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    ):
        raise WitnessClientError(
            f"{name} must be a bounded string without control characters"
        )
    return value


def _require_token(value: Any, name: str) -> str:
    if type(value) is not str or not _TOKEN_RE.match(value):
        raise WitnessClientError(f"{name} must be a bounded token")
    return value


def _require_path(value: Any, name: str) -> str:
    try:
        path = os.fspath(value)
    except Exception as exc:
        raise WitnessClientError(f"{name} must be a filesystem path") from exc
    if type(path) is not str or not path:
        raise WitnessClientError(f"{name} must name an existing file")
    try:
        exists = Path(path).is_file()
    except OSError as exc:
        raise WitnessClientError(f"{name} must name an existing file") from exc
    if not exists:
        raise WitnessClientError(f"{name} must name an existing file")
    return path


def _mode_is_owner_only(mode: int) -> bool:
    return (mode & 0o077) == 0


def _private_key_mode_ok(path: str) -> bool:
    if os.name != "posix":
        return True
    try:
        mode = Path(path).stat().st_mode
    except OSError:
        return False
    return _mode_is_owner_only(mode)


def _require_private_key_path(value: Any, name: str) -> str:
    path = _require_path(value, name)
    if not _private_key_mode_ok(path):
        raise WitnessClientError(f"{name} must be owner-only")
    return path


def _require_port(value: Any, name: str) -> int:
    if type(value) is not int:
        raise WitnessClientError(f"{name} must be an integer")
    if not 1 <= value <= 65535:
        raise WitnessClientError(f"{name} is out of range")
    return value


def _require_timeout(value: Any, name: str) -> float:
    if (
        type(value) not in (int, float)
        or not math.isfinite(value)
        or value <= 0
    ):
        raise WitnessClientError(f"{name} must be a positive finite number")
    return float(value)


def _remaining_timeout(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("witness deadline exceeded")
    return remaining


def _decode_response(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_WITNESS_RESPONSE_BYTES:
        raise WitnessClientError("witness response is too large")
    line = raw.split(b"\n", 1)[0]
    if not line:
        raise WitnessClientError("witness returned no response")
    try:
        response = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise WitnessClientError("witness response is not JSON") from exc
    if type(response) is not dict:
        raise WitnessClientError("witness response is not an object")
    if response.get("schema") != WITNESS_RPC_SCHEMA:
        raise WitnessClientError("witness response schema is invalid")
    ok = response.get("ok")
    if type(ok) is not bool:
        raise WitnessClientError("witness response outcome is invalid")
    if ok:
        if set(response) != {"schema", "ok", "receipt"}:
            raise WitnessClientError("witness response has an unexpected shape")
        receipt = response["receipt"]
        if receipt is not None and type(receipt) is not dict:
            raise WitnessClientError("witness receipt is not an object")
        return response
    if set(response) != {"schema", "ok", "error"}:
        raise WitnessClientError("witness response has an unexpected shape")
    error = response["error"]
    if type(error) is not str or not error or len(error) > 255:
        raise WitnessClientError("witness error is invalid")
    raise WitnessClientError("witness refused request")


class WitnessClient:
    """TLS 1.3 mutual-authentication client pinned to one witness key."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        server_name: str | None = None,
        ca_file: str | os.PathLike[str],
        certfile: str | os.PathLike[str],
        keyfile: str | os.PathLike[str],
        anchor_public: HybridPublicKey,
        caller_id: str,
        timeout: float = 5.0,
        revocation: TLSRevocationPolicy | None = None,
    ) -> None:
        self._host = _require_exact_str(host, "host")
        self._port = _require_port(port, "port")
        self._server_name = (
            self._host
            if server_name is None
            else _require_exact_str(server_name, "server_name")
        )
        ca_path = _require_path(ca_file, "ca_file")
        cert_path = _require_path(certfile, "certfile")
        key_path = _require_private_key_path(keyfile, "keyfile")
        if type(anchor_public) is not HybridPublicKey:
            raise WitnessClientError("anchor_public must be a HybridPublicKey")
        self._caller_id = _require_token(caller_id, "caller_id")
        self._anchor_public = anchor_public
        self._timeout = _require_timeout(timeout, "timeout")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        try:
            context.load_verify_locations(cafile=ca_path)
            context.load_cert_chain(cert_path, key_path)
        except (OSError, ssl.SSLError, ValueError) as exc:
            raise WitnessClientError("witness TLS client configuration failed") from exc
        try:
            if revocation is not None and type(revocation) is not TLSRevocationPolicy:
                raise TLSRevocationError("revocation must be a TLSRevocationPolicy")
            self._revocation = (
                TLSRevocationPolicy.for_ca_file(ca_path)
                if revocation is None
                else revocation
            )
        except TLSRevocationError as exc:
            raise WitnessClientError(
                "witness TLS client revocation configuration failed"
            ) from exc
        self._context = context

    @property
    def anchor_public(self) -> HybridPublicKey:
        return self._anchor_public

    def _exchange(self, request: dict[str, Any]) -> dict[str, Any]:
        data = sats_canon.canonical_bytes(request) + b"\n"
        deadline = time.monotonic() + self._timeout
        try:
            with socket.create_connection(
                (self._host, self._port), timeout=self._timeout
            ) as raw:
                raw.settimeout(_remaining_timeout(deadline))
                with self._context.wrap_socket(
                    raw, server_hostname=self._server_name
                ) as tls:
                    tls.settimeout(_remaining_timeout(deadline))
                    self._revocation.check_peer_certificate(
                        tls.getpeercert(binary_form=True),
                        timeout=_remaining_timeout(deadline),
                    )
                    tls.sendall(data)
                    chunks = []
                    total = 0
                    while total <= MAX_WITNESS_RESPONSE_BYTES:
                        tls.settimeout(_remaining_timeout(deadline))
                        chunk = tls.recv(4096)
                        if not chunk:
                            break
                        chunks.append(chunk)
                        total += len(chunk)
                        if b"\n" in chunk:
                            break
                    raw_response = b"".join(chunks)
        except (OSError, ssl.SSLError, TimeoutError, TLSRevocationError) as exc:
            raise WitnessClientError("witness TLS transport failed") from exc
        return _decode_response(raw_response)

    def _verify_receipt(
        self,
        receipt: Any,
        *,
        stream_id: str,
        sequence: int | None = None,
        digest: str | None = None,
    ) -> dict[str, Any]:
        if type(receipt) is not dict:
            raise WitnessClientError("witness receipt is not an object")
        if not verify_receipt(receipt, self._anchor_public):
            raise WitnessClientError("witness receipt is invalid")
        if receipt.get("stream_id") != stream_id:
            raise WitnessClientError("witness receipt does not bind request")
        if sequence is not None and receipt.get("sequence") != sequence:
            raise WitnessClientError("witness receipt does not bind request")
        if digest is not None and receipt.get("digest") != digest:
            raise WitnessClientError("witness receipt does not bind request")
        return receipt

    def anchor(self, stream_id: str, sequence: int, digest: str) -> dict[str, Any]:
        response = self._exchange(
            {
                "schema": WITNESS_RPC_SCHEMA,
                "operation": "anchor",
                "caller_id": self._caller_id,
                "stream_id": stream_id,
                "sequence": sequence,
                "digest": digest,
            }
        )
        receipt = response.get("receipt")
        return self._verify_receipt(
            receipt, stream_id=stream_id, sequence=sequence, digest=digest
        )

    def checkpoint(self, stream_id: str) -> dict[str, Any] | None:
        response = self._exchange(
            {
                "schema": WITNESS_RPC_SCHEMA,
                "operation": "checkpoint",
                "caller_id": self._caller_id,
                "stream_id": stream_id,
            }
        )
        receipt = response.get("receipt")
        if receipt is None:
            return None
        return self._verify_receipt(receipt, stream_id=stream_id)
