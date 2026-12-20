# SPDX-License-Identifier: Apache-2.0
"""Phase 2 signed broker client with pinned broker key and response binding."""
from __future__ import annotations

from collections.abc import Callable
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
from typing import Any

import sats_canon
from broker_service import (
    BrokerError,
    BrokerEngine,
    MAX_BODY_BYTES,
    PROTOCOL,
    SIGN_ALGORITHM,
    _RESPONSE_PAYLOAD_KEYS,
    _STATEMENT_KEYS,
    key_fingerprint,
)
from production_common import (
    HybridKeyPair,
    HybridPublicKey,
    payload_digest,
    sign_payload,
    verify_signed_statement,
)

_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}\Z")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
MAX_RESPONSE_BYTES = 131072


class BrokerClientError(BrokerError):
    """Base error for local client configuration or transport failures."""


class BrokerAuthError(BrokerClientError):
    """Raised when a broker response fails pinning or signed binding checks."""


class DirectTransport:
    """In-process transport used by unit tests; no socket is opened."""

    def __init__(self, engine: BrokerEngine) -> None:
        if not isinstance(engine, BrokerEngine):
            raise BrokerClientError("direct transport requires a BrokerEngine")
        self._engine = engine

    def exchange(self, request: dict[str, Any]) -> dict[str, Any]:
        return self._engine.handle_request(request)


class UnixTransport:
    """Unix-domain socket client transport (POSIX hosts)."""

    def __init__(self, path: str | os.PathLike[str], *, timeout: float = 5.0) -> None:
        if not hasattr(socket, "AF_UNIX"):
            raise BrokerClientError("AF_UNIX is unavailable on this platform")
        self._path = Path(path)
        self._timeout = timeout

    def exchange(self, request: dict[str, Any]) -> dict[str, Any]:
        data = sats_canon.canonical_bytes(request) + b"\n"
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(self._timeout)
            sock.connect(str(self._path))
            sock.sendall(data)
            sock.shutdown(socket.SHUT_WR)
            raw = b""
            while len(raw) <= MAX_RESPONSE_BYTES:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                raw += chunk
                if b"\n" in raw:
                    break
            sock.close()
        except (OSError, TimeoutError) as exc:
            raise BrokerClientError("broker transport failed") from exc
        if len(raw) > MAX_RESPONSE_BYTES:
            raise BrokerAuthError("broker response is too large")
        line = raw.split(b"\n", 1)[0]
        if not line:
            raise BrokerAuthError("broker returned no response")
        try:
            response = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BrokerAuthError("broker response is not JSON") from exc
        if not isinstance(response, dict):
            raise BrokerAuthError("broker response is not an object")
        return response


class BrokerClient:
    """Signs caller requests and verifies pinned broker responses."""

    def __init__(
        self,
        *,
        caller_id: str,
        caller_keypair: HybridKeyPair,
        broker_public: HybridPublicKey,
        pinned_fingerprint: str,
        transport: Any | None = None,
        endpoint: str | None = None,
        clock: Callable[[], int] | None = None,
        nonce_factory: Callable[[], str] | None = None,
    ) -> None:
        if not isinstance(caller_id, str) or not _TOKEN_RE.match(caller_id):
            raise BrokerClientError("caller_id must be a bounded token")
        if not isinstance(caller_keypair, HybridKeyPair):
            raise BrokerClientError("caller_keypair must be a HybridKeyPair")
        if not isinstance(broker_public, HybridPublicKey):
            raise BrokerClientError("broker_public must be a HybridPublicKey")
        if not isinstance(pinned_fingerprint, str) or not _HEX64_RE.match(
            pinned_fingerprint
        ):
            raise BrokerClientError("pinned fingerprint must be 64 lowercase hex")
        if key_fingerprint(broker_public) != pinned_fingerprint:
            raise BrokerClientError("pinned broker key fingerprint mismatch")
        if transport is None:
            if not isinstance(endpoint, str) or not endpoint.startswith("unix://"):
                raise BrokerClientError("a unix:// endpoint or transport is required")
            transport = UnixTransport(endpoint[len("unix://") :])
        if not hasattr(transport, "exchange"):
            raise BrokerClientError("transport must provide exchange(request)")
        self._caller_id = caller_id
        self._caller_keypair = caller_keypair
        self._broker_public = broker_public
        self._pinned_fingerprint = pinned_fingerprint
        self._transport = transport
        self._clock = clock if clock is not None else (lambda: int(__import__("time").time()))
        self._nonce_factory = (
            nonce_factory if nonce_factory is not None else (lambda: secrets.token_hex(32))
        )

    def request(
        self,
        operation: str,
        *,
        key_id: str,
        body: dict[str, Any],
        algorithm: str = SIGN_ALGORITHM,
    ) -> dict[str, Any]:
        if not isinstance(operation, str) or not _TOKEN_RE.match(operation):
            raise BrokerClientError("operation must be a bounded token")
        if not isinstance(key_id, str) or not _TOKEN_RE.match(key_id):
            raise BrokerClientError("key_id must be a bounded token")
        if not isinstance(algorithm, str) or not _TOKEN_RE.match(algorithm):
            raise BrokerClientError("algorithm must be a bounded token")
        if not isinstance(body, dict):
            raise BrokerClientError("body must be a dict")
        try:
            body_bytes = sats_canon.canonical_bytes(body)
        except Exception as exc:
            raise BrokerClientError("body is not canonicalizable") from exc
        if len(body_bytes) > MAX_BODY_BYTES:
            raise BrokerClientError("body is too large")
        nonce = self._nonce_factory()
        if not isinstance(nonce, str) or not _HEX64_RE.match(nonce):
            raise BrokerClientError("nonce must be 64 lowercase hex")
        payload = {
            "protocol": PROTOCOL,
            "caller_id": self._caller_id,
            "operation": operation,
            "key_id": key_id,
            "algorithm": algorithm,
            "nonce": nonce,
            "created_at": self._clock(),
            "body": body,
            "body_digest": hashlib.sha256(body_bytes).hexdigest(),
        }
        request = sign_payload(self._caller_keypair, payload, era=0)
        try:
            response = self._transport.exchange(request)
        except BrokerClientError:
            raise
        except Exception as exc:
            raise BrokerClientError("broker transport failed") from exc
        if not isinstance(response, dict) or set(response) != _STATEMENT_KEYS:
            raise BrokerAuthError("broker response has an unexpected shape")
        if not verify_signed_statement(
            response, self._broker_public, expected_era=0
        ):
            raise BrokerAuthError("broker response signature is invalid")
        response_payload = response.get("payload")
        if not isinstance(response_payload, dict) or set(response_payload) != _RESPONSE_PAYLOAD_KEYS:
            raise BrokerAuthError("broker response payload has an unexpected shape")
        if response_payload.get("protocol") != PROTOCOL:
            raise BrokerAuthError("broker response protocol mismatch")
        if response_payload.get("request_digest") != payload_digest(payload):
            raise BrokerAuthError("broker response does not bind this request")
        if not isinstance(response_payload.get("ok"), bool):
            raise BrokerAuthError("broker response ok is not boolean")
        if not isinstance(response_payload.get("result"), dict):
            raise BrokerAuthError("broker response result is not an object")
        if not isinstance(response_payload.get("error"), str):
            raise BrokerAuthError("broker response error is not a string")
        created_at = response_payload.get("created_at")
        if isinstance(created_at, bool) or not isinstance(created_at, int):
            raise BrokerAuthError("broker response timestamp is invalid")
        return response_payload
