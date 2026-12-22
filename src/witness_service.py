# SPDX-License-Identifier: Apache-2.0
"""TLS 1.3 mutual-authentication service for a separately operated witness."""
from __future__ import annotations

import json
import math
import os
from pathlib import Path
import re
import socket
import ssl
import threading
import time
from collections.abc import Iterable, Mapping
from typing import Any

import sats_canon
from witness import Witness, WitnessError
from tls_revocation import TLSRevocationError, TLSRevocationPolicy

WITNESS_RPC_SCHEMA = "bubble-production-witness-rpc-v1"
MAX_WITNESS_REQUEST_BYTES = 4096
MAX_WITNESS_RESPONSE_BYTES = 32768
MAX_WITNESS_CONNECTIONS = 128
_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}\Z")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")


class WitnessServiceError(WitnessError):
    """Raised when witness service configuration or lifecycle fails."""


def _require_exact_str(value: Any, name: str) -> str:
    if (
        type(value) is not str
        or not value
        or len(value) > 255
        or value != value.strip()
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    ):
        raise WitnessServiceError(
            f"{name} must be a bounded string without control characters"
        )
    return value


def _require_token(value: Any, name: str) -> str:
    if type(value) is not str or not _TOKEN_RE.match(value):
        raise WitnessServiceError(f"{name} must be a bounded token")
    return value


def _require_path(value: Any, name: str) -> str:
    try:
        path = os.fspath(value)
    except Exception as exc:
        raise WitnessServiceError(f"{name} must be a filesystem path") from exc
    if type(path) is not str or not path:
        raise WitnessServiceError(f"{name} must name an existing file")
    try:
        exists = Path(path).is_file()
    except OSError as exc:
        raise WitnessServiceError(f"{name} must name an existing file") from exc
    if not exists:
        raise WitnessServiceError(f"{name} must name an existing file")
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
        raise WitnessServiceError(f"{name} must be owner-only")
    return path


def _require_port(value: Any, name: str) -> int:
    if type(value) is not int:
        raise WitnessServiceError(f"{name} must be an integer")
    if not 0 <= value <= 65535:
        raise WitnessServiceError(f"{name} is out of range")
    return value


def _require_int_bound(value: Any, name: str, lower: int, upper: int) -> int:
    if type(value) is not int or not lower <= value <= upper:
        raise WitnessServiceError(f"{name} is out of range")
    return value


def _require_timeout(value: Any, name: str) -> float:
    if (
        type(value) not in (int, float)
        or not math.isfinite(value)
        or value <= 0
    ):
        raise WitnessServiceError(f"{name} must be a positive finite number")
    return float(value)


def _remaining_timeout(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("witness deadline exceeded")
    return remaining


def _peer_common_name(tls: ssl.SSLSocket) -> str | None:
    try:
        cert = tls.getpeercert()
    except (OSError, ValueError):
        return None
    if type(cert) is not dict:
        return None
    subject = cert.get("subject")
    if type(subject) is not tuple:
        return None
    names = []
    for rdn in subject:
        if type(rdn) is not tuple:
            return None
        for item in rdn:
            if type(item) is not tuple or len(item) != 2:
                return None
            attribute, value = item
            if type(attribute) is not str or type(value) is not str:
                return None
            if attribute == "commonName":
                names.append(value)
    if len(names) != 1 or type(names[0]) is not str or not names[0]:
        return None
    return names[0]


def _decode_request(
    raw: bytes, peer_common_name: str
) -> dict[str, Any] | None:
    if len(raw) > MAX_WITNESS_REQUEST_BYTES:
        return None
    line = raw.split(b"\n", 1)[0]
    if not line:
        return None
    try:
        request = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if type(request) is not dict:
        return None
    if request.get("schema") != WITNESS_RPC_SCHEMA:
        return None
    operation = request.get("operation")
    caller_id = request.get("caller_id")
    stream_id = request.get("stream_id")
    if operation not in ("anchor", "checkpoint"):
        return None
    if type(caller_id) is not str or not _TOKEN_RE.match(caller_id):
        return None
    if caller_id != peer_common_name:
        return None
    if type(stream_id) is not str or not _TOKEN_RE.match(stream_id):
        return None
    if operation == "anchor":
        if set(request) != {
            "schema",
            "operation",
            "caller_id",
            "stream_id",
            "sequence",
            "digest",
        }:
            return None
        sequence = request.get("sequence")
        digest = request.get("digest")
        if type(sequence) is not int or sequence < 1:
            return None
        if type(digest) is not str or not _HEX64_RE.match(digest):
            return None
    else:
        if set(request) != {"schema", "operation", "caller_id", "stream_id"}:
            return None
    return request


class WitnessTLSServer:
    """Multi-threaded TLS listener wrapping one durable Witness store."""

    def __init__(
        self,
        witness: Witness,
        host: str,
        port: int,
        *,
        certfile: str | os.PathLike[str],
        keyfile: str | os.PathLike[str],
        client_ca_file: str | os.PathLike[str],
        allowed_callers,
        stream_grants: Mapping[str, Iterable[str]] | None = None,
        max_request_bytes: int = MAX_WITNESS_REQUEST_BYTES,
        request_timeout: float = 5.0,
        max_connections: int = 16,
        revocation: TLSRevocationPolicy | None = None,
    ) -> None:
        if not isinstance(witness, Witness):
            raise WitnessServiceError("witness must be a Witness")
        self._witness = witness
        self._host = _require_exact_str(host, "host")
        self._port = _require_port(port, "port")
        cert_path = _require_path(certfile, "certfile")
        key_path = _require_private_key_path(keyfile, "keyfile")
        client_ca_path = _require_path(client_ca_file, "client_ca_file")
        if type(allowed_callers) in (str, bytes, bytearray):
            raise WitnessServiceError("allowed_callers must be a collection of tokens")
        try:
            callers = tuple(allowed_callers)
        except TypeError as exc:
            raise WitnessServiceError(
                "allowed_callers must be a collection of tokens"
            ) from exc
        if not callers:
            raise WitnessServiceError("allowed_callers must not be empty")
        self._allowed_callers = frozenset(
            _require_token(caller, "allowed_callers") for caller in callers
        )
        grants: dict[str, frozenset[str]] = {}
        if stream_grants is not None:
            if not isinstance(stream_grants, Mapping):
                raise WitnessServiceError("stream_grants must be a mapping")
            for caller, streams in stream_grants.items():
                caller_token = _require_token(caller, "stream_grants")
                if type(streams) in (str, bytes, bytearray):
                    raise WitnessServiceError("stream_grants values must be collections")
                try:
                    values = tuple(streams)
                except TypeError as exc:
                    raise WitnessServiceError("stream_grants values must be collections") from exc
                if caller_token not in self._allowed_callers:
                    raise WitnessServiceError("stream_grants caller is not allowed")
                grants[caller_token] = frozenset(
                    _require_token(stream, "stream_grants") for stream in values
                )
        self._stream_grants = grants
        self._max_request_bytes = _require_int_bound(
            max_request_bytes,
            "max_request_bytes",
            1,
            MAX_WITNESS_REQUEST_BYTES,
        )
        self._request_timeout = _require_timeout(request_timeout, "request_timeout")
        self._max_connections = _require_int_bound(
            max_connections, "max_connections", 1, MAX_WITNESS_CONNECTIONS
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.num_tickets = 0
        try:
            context.load_verify_locations(cafile=client_ca_path)
            context.load_cert_chain(cert_path, key_path)
        except (OSError, ssl.SSLError, ValueError) as exc:
            raise WitnessServiceError("witness TLS server configuration failed") from exc
        try:
            if revocation is not None and type(revocation) is not TLSRevocationPolicy:
                raise TLSRevocationError("revocation must be a TLSRevocationPolicy")
            self._revocation = (
                TLSRevocationPolicy.for_ca_file(client_ca_path)
                if revocation is None
                else revocation
            )
        except TLSRevocationError as exc:
            raise WitnessServiceError(
                "witness TLS server revocation configuration failed"
            ) from exc
        self._context = context
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._sock: socket.socket | None = None
        self._slots = threading.BoundedSemaphore(self._max_connections)
        self._workers: set[threading.Thread] = set()
        self._workers_lock = threading.Lock()
        self._witness_lock = threading.Lock()
        self._actual_port: int | None = None

    @property
    def port(self) -> int:
        if self._actual_port is None:
            raise WitnessServiceError("witness TLS server is not started")
        return self._actual_port

    def _error_response(self) -> dict[str, Any]:
        return {
            "schema": WITNESS_RPC_SCHEMA,
            "ok": False,
            "error": "witness refused request",
        }

    def _send(self, tls: ssl.SSLSocket, response: dict[str, Any], deadline: float) -> None:
        data = sats_canon.canonical_bytes(response) + b"\n"
        if len(data) > MAX_WITNESS_RESPONSE_BYTES:
            data = sats_canon.canonical_bytes(self._error_response()) + b"\n"
        tls.settimeout(_remaining_timeout(deadline))
        tls.sendall(data)

    def _handle(self, conn: socket.socket) -> None:
        deadline = time.monotonic() + self._request_timeout
        try:
            conn.settimeout(_remaining_timeout(deadline))
            with self._context.wrap_socket(conn, server_side=True) as tls:
                tls.settimeout(_remaining_timeout(deadline))
                self._revocation.check_peer_certificate(
                    tls.getpeercert(binary_form=True),
                    timeout=_remaining_timeout(deadline),
                )
                peer_common_name = _peer_common_name(tls)
                if peer_common_name is None:
                    return
                if peer_common_name not in self._allowed_callers:
                    return
                data = b""
                while len(data) <= self._max_request_bytes:
                    tls.settimeout(_remaining_timeout(deadline))
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                    if b"\n" in data:
                        break
                if len(data) > self._max_request_bytes:
                    return
                request = _decode_request(data, peer_common_name)
                if request is None:
                    return
                if request["stream_id"] not in self._stream_grants.get(
                    request["caller_id"], frozenset()
                ):
                    self._send(tls, self._error_response(), deadline)
                    return
                try:
                    with self._witness_lock:
                        if request["operation"] == "anchor":
                            receipt = self._witness.anchor(
                                request["stream_id"],
                                request["sequence"],
                                request["digest"],
                            )
                        else:
                            entry = self._witness.head(request["stream_id"])
                            receipt = None if entry is None else entry["receipt"]
                except Exception:
                    response = self._error_response()
                else:
                    response = {
                        "schema": WITNESS_RPC_SCHEMA,
                        "ok": True,
                        "receipt": receipt,
                    }
                self._send(tls, response, deadline)
        except Exception:
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _worker(self, conn: socket.socket) -> None:
        try:
            self._handle(conn)
        finally:
            self._slots.release()
            with self._workers_lock:
                self._workers.discard(threading.current_thread())

    def _serve(self) -> None:
        sock = self._sock
        assert sock is not None
        while not self._stop.is_set():
            try:
                conn, _addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if self._stop.is_set() or not self._slots.acquire(blocking=False):
                try:
                    conn.close()
                except OSError:
                    pass
                continue
            worker = threading.Thread(target=self._worker, args=(conn,), daemon=True)
            with self._workers_lock:
                self._workers.add(worker)
            worker.start()

    def start(self) -> None:
        if self._thread is not None:
            raise WitnessServiceError("witness TLS server already started")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self._host, self._port))
            sock.listen(16)
            sock.settimeout(0.2)
        except OSError as exc:
            sock.close()
            raise WitnessServiceError("witness TLS listener failed") from exc
        self._actual_port = int(sock.getsockname()[1])
        self._sock = sock
        self._stop.clear()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        sock = self._sock
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        deadline = time.monotonic() + self._request_timeout + 1.0
        while True:
            with self._workers_lock:
                workers = list(self._workers)
            if not workers or time.monotonic() >= deadline:
                break
            for worker in workers:
                worker.join(timeout=0.05)
        self._sock = None
        self._actual_port = None
