# SPDX-License-Identifier: Apache-2.0
"""TLS mutual-authentication broker transport (first M2 slice).

The broker engine stays transport independent. This module adds a TLS channel
for the existing signed broker request/response protocol.
"""
from __future__ import annotations

import json
import math
import os
from pathlib import Path
import socket
import ssl
import threading
import time
from typing import Any

import sats_canon
from broker_client import BrokerAuthError, BrokerClientError, MAX_RESPONSE_BYTES
from tls_revocation import TLSRevocationError, TLSRevocationPolicy
from broker_service import (
    BrokerEngine,
    BrokerError,
    BrokerPolicyError,
    MAX_REQUEST_BYTES,
)


class BrokerTLSConfigError(BrokerError):
    """Raised when TLS transport configuration or certificate loading fails."""


def _require_exact_str(value: Any, name: str) -> str:
    if (
        type(value) is not str
        or not value
        or len(value) > 255
        or value != value.strip()
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    ):
        raise BrokerTLSConfigError(
            f"{name} must be a bounded string without control characters"
        )
    return value


def _require_path(value: Any, name: str) -> str:
    try:
        path = os.fspath(value)
    except Exception as exc:
        raise BrokerTLSConfigError(f"{name} must be a filesystem path") from exc
    if type(path) is not str or not path:
        raise BrokerTLSConfigError(f"{name} must name an existing file")
    try:
        exists = Path(path).is_file()
    except OSError as exc:
        raise BrokerTLSConfigError(f"{name} must name an existing file") from exc
    if not exists:
        raise BrokerTLSConfigError(f"{name} must name an existing file")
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
        raise BrokerTLSConfigError(f"{name} must be owner-only")
    return path


def _require_port(value: Any, name: str, *, allow_zero: bool) -> int:
    if type(value) is not int:
        raise BrokerTLSConfigError(f"{name} must be an integer")
    lower = 0 if allow_zero else 1
    if not lower <= value <= 65535:
        raise BrokerTLSConfigError(f"{name} is out of range")
    return value


def _require_int_bound(value: Any, name: str, lower: int, upper: int) -> int:
    if type(value) is not int or not lower <= value <= upper:
        raise BrokerTLSConfigError(f"{name} is out of range")
    return value


def _require_timeout(value: Any, name: str) -> float:
    if (
        type(value) not in (int, float)
        or not math.isfinite(value)
        or value <= 0
    ):
        raise BrokerTLSConfigError(f"{name} must be a positive finite number")
    return float(value)


def _decode_response(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_RESPONSE_BYTES:
        raise BrokerAuthError("broker response is too large")
    line = raw.split(b"\n", 1)[0]
    if not line:
        raise BrokerAuthError("broker returned no response")
    try:
        response = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BrokerAuthError("broker response is not JSON") from exc
    if type(response) is not dict:
        raise BrokerAuthError("broker response is not an object")
    return response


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


def _request_caller_matches(request: Any, peer_common_name: str) -> bool:
    if type(request) is not dict:
        return False
    payload = request.get("payload")
    if type(payload) is not dict:
        return False
    caller_id = payload.get("caller_id")
    if type(caller_id) is not str or not caller_id:
        return False
    return caller_id == peer_common_name


def _remaining_timeout(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("TLS deadline exceeded")
    return remaining


class BrokerTLSClientTransport:
    """Length-bounded newline-framed broker client over TLS."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        server_name: str | None = None,
        ca_file: str | os.PathLike[str],
        certfile: str | os.PathLike[str],
        keyfile: str | os.PathLike[str],
        timeout: float = 5.0,
        revocation: TLSRevocationPolicy | None = None,
    ) -> None:
        self._host = _require_exact_str(host, "host")
        self._port = _require_port(port, "port", allow_zero=False)
        self._server_name = (
            self._host
            if server_name is None
            else _require_exact_str(server_name, "server_name")
        )
        ca_path = _require_path(ca_file, "ca_file")
        cert_path = _require_path(certfile, "certfile")
        key_path = _require_private_key_path(keyfile, "keyfile")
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
            raise BrokerTLSConfigError("TLS client configuration failed") from exc
        try:
            if revocation is not None and type(revocation) is not TLSRevocationPolicy:
                raise TLSRevocationError("revocation must be a TLSRevocationPolicy")
            self._revocation = (
                TLSRevocationPolicy.for_ca_file(ca_path)
                if revocation is None
                else revocation
            )
        except TLSRevocationError as exc:
            raise BrokerTLSConfigError(
                "TLS client revocation configuration failed"
            ) from exc
        self._context = context

    def exchange(self, request: dict[str, Any]) -> dict[str, Any]:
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
                    while total <= MAX_RESPONSE_BYTES:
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
            raise BrokerClientError("broker TLS transport failed") from exc
        return _decode_response(raw_response)


class BrokerTLSServer:
    """Multi-threaded broker listener over TLS."""

    def __init__(
        self,
        engine: BrokerEngine,
        host: str,
        port: int,
        *,
        certfile: str | os.PathLike[str],
        keyfile: str | os.PathLike[str],
        client_ca_file: str | os.PathLike[str],
        max_request_bytes: int = MAX_REQUEST_BYTES,
        request_timeout: float = 5.0,
        max_connections: int = 16,
        revocation: TLSRevocationPolicy | None = None,
    ) -> None:
        if not isinstance(engine, BrokerEngine):
            raise BrokerPolicyError("engine must be a BrokerEngine")
        self._engine = engine
        self._host = _require_exact_str(host, "host")
        self._port = _require_port(port, "port", allow_zero=True)
        cert_path = _require_path(certfile, "certfile")
        key_path = _require_private_key_path(keyfile, "keyfile")
        client_ca_path = _require_path(client_ca_file, "client_ca_file")
        self._max_request_bytes = _require_int_bound(
            max_request_bytes, "max_request_bytes", 1, MAX_REQUEST_BYTES
        )
        self._request_timeout = _require_timeout(request_timeout, "request_timeout")
        self._max_connections = _require_int_bound(
            max_connections, "max_connections", 1, 128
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
            raise BrokerTLSConfigError("TLS server configuration failed") from exc
        try:
            if revocation is not None and type(revocation) is not TLSRevocationPolicy:
                raise TLSRevocationError("revocation must be a TLSRevocationPolicy")
            self._revocation = (
                TLSRevocationPolicy.for_ca_file(client_ca_path)
                if revocation is None
                else revocation
            )
        except TLSRevocationError as exc:
            raise BrokerTLSConfigError(
                "TLS server revocation configuration failed"
            ) from exc
        self._context = context
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._sock: socket.socket | None = None
        self._slots = threading.BoundedSemaphore(self._max_connections)
        self._workers: set[threading.Thread] = set()
        self._workers_lock = threading.Lock()
        self._engine_lock = threading.Lock()
        self._actual_port: int | None = None

    @property
    def port(self) -> int:
        if self._actual_port is None:
            raise BrokerError("broker TLS server is not started")
        return self._actual_port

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
                line = data.split(b"\n", 1)[0]
                if not line:
                    return
                try:
                    request = json.loads(line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    return
                if not _request_caller_matches(request, peer_common_name):
                    return
                with self._engine_lock:
                    response = self._engine.handle_request(request)
                tls.settimeout(_remaining_timeout(deadline))
                tls.sendall(sats_canon.canonical_bytes(response) + b"\n")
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
            raise BrokerError("broker TLS server already started")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self._host, self._port))
            sock.listen(16)
            sock.settimeout(0.2)
        except OSError as exc:
            sock.close()
            raise BrokerError("broker TLS listener failed") from exc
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
