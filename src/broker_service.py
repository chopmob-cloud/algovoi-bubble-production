# SPDX-License-Identifier: Apache-2.0
"""Phase 2 out-of-process custody broker engine and Unix socket service.

The broker authenticates signed caller requests, enforces caller/operation/
algorithm policy, persists nonce and rate state, writes and anchors audit
records before authority is returned, and signs responses bound to the request
digest. It is an additive production protocol; frozen Bubble v1.0.0 is unused
here and remains unchanged.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import struct
import threading
import time
from typing import Any

import sats_canon
from audit_log import AuditLog
from production_metrics import MetricsError, ProductionMetrics
from production_common import (
    CryptoError,
    HybridKeyPair,
    HybridPublicKey,
    fsync_directory,
    payload_digest,
    sign_payload,
    verify_signed_statement,
)
from signer_adapter import (
    KeyRef,
    SignerProvider,
    SoftwareSigner,
    SIGNER_ALGORITHM,
)

PROTOCOL = "bubble-production-broker-v1"
BROKER_VERSION = "0.1.0"
SIGN_ALGORITHM = SIGNER_ALGORITHM
OPERATIONS = frozenset({"health", "public_key", "sign", "ceremony"})
MAX_REQUEST_BYTES = 65536
MAX_BODY_BYTES = 32768
DEFAULT_MAX_CLOCK_SKEW = 60
DEFAULT_RATE_LIMIT = 10
DEFAULT_RATE_WINDOW = 60
DEFAULT_NONCE_TTL = 86400
STATE_SCHEMA = "bubble-production-broker-state-v1"
_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}\Z")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_REQUEST_PAYLOAD_KEYS = {
    "protocol",
    "caller_id",
    "operation",
    "key_id",
    "algorithm",
    "nonce",
    "created_at",
    "body",
    "body_digest",
}
_RESPONSE_PAYLOAD_KEYS = {
    "protocol",
    "broker_version",
    "request_digest",
    "ok",
    "result",
    "error",
    "created_at",
}
_STATEMENT_KEYS = {
    "payload",
    "suite_id",
    "era",
    "classical_signature",
    "pqc_signature",
}


class BrokerError(ValueError):
    """Base error for broker refusal and transport failures."""


class BrokerAuthError(BrokerError):
    """Raised for authentication, pinning or response binding failures."""


class BrokerPolicyError(BrokerError):
    """Raised for malformed policy or unsupported operations."""


class BrokerStateError(BrokerError):
    """Raised when persistent nonce or rate state is unreadable."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_token(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _TOKEN_RE.match(value):
        raise BrokerPolicyError(f"{name} must be a bounded token")
    return value


def key_fingerprint(public: HybridPublicKey) -> str:
    """Stable 64-hex fingerprint for broker-key pinning."""
    if not isinstance(public, HybridPublicKey):
        raise BrokerPolicyError("public key must be a HybridPublicKey")
    return hashlib.sha256(
        b"bubble-production-broker-key-v1" + public.classical + public.pqc
    ).hexdigest()


@dataclass(frozen=True)
class CallerPolicy:
    caller_id: str
    public_key: HybridPublicKey
    operations: tuple[str, ...]
    algorithms: tuple[str, ...]
    key_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require_token(self.caller_id, "caller_id")
        if not isinstance(self.public_key, HybridPublicKey):
            raise BrokerPolicyError("caller public_key must be a HybridPublicKey")
        for field_name, values in (
            ("operations", self.operations),
            ("algorithms", self.algorithms),
            ("key_ids", self.key_ids),
        ):
            if not isinstance(values, tuple):
                raise BrokerPolicyError(f"{field_name} must be a tuple")
            if field_name != "key_ids" and not values:
                raise BrokerPolicyError(f"{field_name} must be a non-empty tuple")
            for item in values:
                _require_token(item, field_name)
            if len(set(values)) != len(values):
                raise BrokerPolicyError(f"{field_name} must be unique")
        for operation in self.operations:
            if operation not in OPERATIONS:
                raise BrokerPolicyError(f"unsupported caller operation: {operation}")


class BrokerState:
    """Durable nonce replay and caller rate state with atomic file updates."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._path = Path(path)
        self._lock = threading.Lock()
        self._state = self._load()

    def _load(self) -> dict[str, Any]:
        if not self._path.exists():
            return {"schema": STATE_SCHEMA, "nonces": {}, "rate": {}}
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise BrokerStateError("broker state is unreadable") from exc
        if (
            not isinstance(raw, dict)
            or set(raw) != {"schema", "nonces", "rate"}
            or raw.get("schema") != STATE_SCHEMA
            or not isinstance(raw.get("nonces"), dict)
            or not isinstance(raw.get("rate"), dict)
        ):
            raise BrokerStateError("broker state is malformed")
        for nonce, expiry in raw["nonces"].items():
            if (
                not isinstance(nonce, str)
                or not _HEX64_RE.match(nonce)
                or not _is_int(expiry)
                or expiry < 0
            ):
                raise BrokerStateError("broker state nonce entry is malformed")
        for caller, timestamps in raw["rate"].items():
            if (
                not isinstance(caller, str)
                or not _TOKEN_RE.match(caller)
                or not isinstance(timestamps, list)
                or any(not _is_int(stamp) or stamp < 0 for stamp in timestamps)
            ):
                raise BrokerStateError("broker state rate entry is malformed")
        return raw

    def _save(self, state: dict[str, Any]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        temp = self._path.with_name(self._path.name + ".tmp")
        data = json.dumps(state, sort_keys=True, separators=(",", ":")).encode("utf-8")
        with open(temp, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, self._path)
        fsync_directory(self._path.parent)
        try:
            os.chmod(self._path, 0o600)
        except OSError:
            pass

    def check_and_record(
        self,
        *,
        caller_id: str,
        nonce: str,
        now: int,
        limit: int,
        window: int,
        nonce_ttl: int,
    ) -> str:
        with self._lock:
            nonces = {
                key: expiry
                for key, expiry in self._state["nonces"].items()
                if expiry > now
            }
            rate = {
                caller: [stamp for stamp in stamps if stamp > now - window]
                for caller, stamps in self._state["rate"].items()
            }
            if nonce in nonces:
                self._state = {"schema": STATE_SCHEMA, "nonces": nonces, "rate": rate}
                self._save(self._state)
                return "replayed nonce"
            entries = rate.get(caller_id, [])
            if len(entries) >= limit:
                self._state = {"schema": STATE_SCHEMA, "nonces": nonces, "rate": rate}
                self._save(self._state)
                return "rate limit exceeded"
            nonces[nonce] = now + nonce_ttl
            entries.append(now)
            rate[caller_id] = entries
            next_state = {"schema": STATE_SCHEMA, "nonces": nonces, "rate": rate}
            try:
                self._save(next_state)
            except OSError as exc:
                raise BrokerStateError("broker state could not be persisted") from exc
            self._state = next_state
            return ""


class BrokerEngine:
    """Signed-request broker engine; transport independent and testable."""

    def __init__(
        self,
        broker_keypair: HybridKeyPair,
        callers: Mapping[str, CallerPolicy] | Iterable[CallerPolicy],
        *,
        audit: AuditLog,
        state_path: str | os.PathLike[str],
        signers: Mapping[str, SignerProvider] | None = None,
        ceremony_handler: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
        rate_limit: int = DEFAULT_RATE_LIMIT,
        rate_window: int = DEFAULT_RATE_WINDOW,
        max_clock_skew: int = DEFAULT_MAX_CLOCK_SKEW,
        nonce_ttl: int = DEFAULT_NONCE_TTL,
        clock: Callable[[], int] | None = None,
        metrics: ProductionMetrics | None = None,
    ) -> None:
        if not isinstance(broker_keypair, HybridKeyPair):
            raise BrokerPolicyError("broker keypair must be a HybridKeyPair")
        if not isinstance(audit, AuditLog):
            raise BrokerPolicyError("audit must be an AuditLog")
        if metrics is not None and not isinstance(metrics, ProductionMetrics):
            raise BrokerPolicyError("metrics must be a ProductionMetrics")
        self._metrics = metrics
        for name, value in (
            ("rate_limit", rate_limit),
            ("rate_window", rate_window),
            ("max_clock_skew", max_clock_skew),
            ("nonce_ttl", nonce_ttl),
        ):
            if not _is_int(value) or value <= 0:
                raise BrokerPolicyError(f"{name} must be a positive int")
        if isinstance(callers, Mapping):
            caller_list = list(callers.values())
        else:
            caller_list = list(callers)
        callers_map: dict[str, CallerPolicy] = {}
        for caller in caller_list:
            if not isinstance(caller, CallerPolicy):
                raise BrokerPolicyError("callers must be CallerPolicy objects")
            if caller.caller_id in callers_map:
                raise BrokerPolicyError("duplicate caller_id")
            callers_map[caller.caller_id] = caller
        signers_map = dict(signers or {})
        signer_bindings: dict[
            str, tuple[str, str, str, HybridPublicKey | None]
        ] = {}
        for key_id, signer in signers_map.items():
            if type(key_id) is not str or not _TOKEN_RE.match(key_id):
                raise BrokerPolicyError("signer key_id is invalid")
            if not isinstance(signer, SignerProvider):
                raise BrokerPolicyError("signer must implement SignerProvider")
            try:
                algorithm_id = signer.algorithm_id
            except Exception as exc:
                raise BrokerPolicyError(
                    "signer algorithm is not supported"
                ) from exc
            if (
                type(algorithm_id) is not str
                or algorithm_id != SIGN_ALGORITHM
            ):
                raise BrokerPolicyError("signer algorithm is not supported")
            try:
                key_ref = signer.key_ref
            except Exception as exc:
                raise BrokerPolicyError(
                    "signer key reference is invalid"
                ) from exc
            if not isinstance(key_ref, KeyRef):
                raise BrokerPolicyError("signer key reference is invalid")
            key_ref_key_id = key_ref.key_id
            key_ref_version = key_ref.version
            if (
                type(key_ref_key_id) is not str
                or type(key_ref_version) is not str
            ):
                raise BrokerPolicyError("signer key reference is invalid")
            if key_ref_key_id != key_id:
                raise BrokerPolicyError(
                    "signer key reference key_id does not match"
                )
            try:
                live_key_id = signer.key_id
            except Exception as exc:
                raise BrokerPolicyError(
                    "signer must match its key_id"
                ) from exc
            if type(live_key_id) is not str or live_key_id != key_id:
                raise BrokerPolicyError("signer must match its key_id")
            try:
                signer_public = signer.public
            except Exception:
                signer_public = None
            if signer_public is not None and type(signer_public) is not HybridPublicKey:
                raise BrokerPolicyError("signer public key is invalid")
            signer_bindings[key_id] = (
                key_id,
                key_ref_version,
                algorithm_id,
                signer_public,
            )
        self._broker_keypair = broker_keypair
        self._public = broker_keypair.public
        self._callers = callers_map
        self._audit = audit
        self._state = BrokerState(state_path)
        self._signers = signers_map
        self._signer_bindings = signer_bindings
        self._ceremony_handler = ceremony_handler
        self._rate_limit = rate_limit
        self._rate_window = rate_window
        self._max_clock_skew = max_clock_skew
        self._nonce_ttl = nonce_ttl
        self._clock = clock if clock is not None else (lambda: int(time.time()))

    @property
    def broker_public(self) -> HybridPublicKey:
        return self._public

    @property
    def fingerprint(self) -> str:
        return key_fingerprint(self._public)

    def _signer_binding_current(
        self, key_id: str, signer: SignerProvider
    ) -> bool:
        binding = self._signer_bindings.get(key_id)
        if binding is None:
            return False
        pinned_key_id, pinned_version, algorithm_id, public = binding
        if public is None:
            return False
        try:
            live_algorithm = signer.algorithm_id
            live_key_id = signer.key_id
            live_ref = signer.key_ref
            live_public = signer.public
            if type(live_algorithm) is not str or live_algorithm != algorithm_id:
                return False
            if type(live_key_id) is not str or live_key_id != pinned_key_id:
                return False
            live_ref_key_id = live_ref.key_id
            live_ref_version = live_ref.version
            if (
                type(live_ref_key_id) is not str
                or type(live_ref_version) is not str
                or live_ref_key_id != pinned_key_id
                or live_ref_version != pinned_version
            ):
                return False
            if type(live_public) is not HybridPublicKey:
                return False
            return (
                live_public.classical == public.classical
                and live_public.pqc == public.pqc
            )
        except Exception:
            return False

    def _signer_public_for(self, key_id: str) -> HybridPublicKey | None:
        binding = self._signer_bindings.get(key_id)
        return binding[3] if binding is not None else None

    def _statement_binds_message(
        self,
        statement: Any,
        public: HybridPublicKey | None,
        message: bytes,
    ) -> bool:
        if public is None or type(public) is not HybridPublicKey:
            return False
        if type(statement) is not dict:
            return False
        if not verify_signed_statement(
            statement, public, expected_era=0
        ):
            return False
        payload = statement.get("payload")
        if type(payload) is not dict or len(payload) != 1:
            return False
        key, value = next(iter(payload.items()))
        if type(key) is not str or key != "message_hex":
            return False
        if type(value) is not str:
            return False
        return value == message.hex()

    def _signer_healthy(self, signer: SignerProvider) -> bool:
        try:
            return signer.health() is True
        except Exception:
            return False

    def _response(
        self,
        *,
        ok: bool,
        result: dict[str, Any] | None,
        error: str,
        request_digest: str,
    ) -> dict[str, Any]:
        payload = {
            "protocol": PROTOCOL,
            "broker_version": BROKER_VERSION,
            "request_digest": request_digest,
            "ok": ok,
            "result": result if result is not None else {},
            "error": error,
            "created_at": self._clock(),
        }
        return sign_payload(self._broker_keypair, payload, era=0)

    def _refuse(
        self,
        reason: str,
        *,
        caller: str = "unknown",
        operation: str = "unknown",
        key_id: str = "unknown",
        algorithm: str = "unknown",
        request_digest: str | None = None,
        message_digest: str = "",
    ) -> dict[str, Any]:
        if not isinstance(caller, str) or not _TOKEN_RE.match(caller):
            caller = "unknown"
        if not isinstance(operation, str) or not _TOKEN_RE.match(operation):
            operation = "unknown"
        if not isinstance(key_id, str) or not _TOKEN_RE.match(key_id):
            key_id = "unknown"
        if not isinstance(algorithm, str) or not _TOKEN_RE.match(algorithm):
            algorithm = "unknown"
        if request_digest is None or not _HEX64_RE.match(request_digest):
            request_digest = hashlib.sha256(b"malformed-request").hexdigest()
        self._audit.append(
            record_type="policy_refusal",
            caller=caller,
            operation=operation,
            key_id=key_id,
            algorithm=algorithm,
            request_digest=request_digest,
            message_digest=message_digest,
            outcome="refused",
        )
        if self._metrics is not None:
            if "rate limit" in reason.lower():
                label = "rate_limit"
            elif reason in (
                "unknown caller",
                "invalid request signature",
                "caller mismatch",
                "stale request",
                "invalid request timestamp",
                "nonce must be 64 lowercase hex characters",
                "replayed nonce",
            ):
                label = "bad_auth"
            else:
                label = "bad_policy"
            try:
                self._metrics.inc("broker_refusals_total", reason=label)
                if label == "rate_limit":
                    self._metrics.inc("broker_rate_limit_hits_total", reason=label)
            except MetricsError:
                pass
        return self._response(
            ok=False,
            result={},
            error=reason,
            request_digest=request_digest,
        )

    def _payload_digest(self, payload: Any) -> str | None:
        try:
            return payload_digest(payload)
        except Exception:
            return None

    def handle_request(self, request: Any) -> dict[str, Any]:
        now = self._clock()
        if not isinstance(request, dict) or set(request) != _STATEMENT_KEYS:
            return self._refuse("malformed request")
        payload = request.get("payload")
        if not isinstance(payload, dict):
            return self._refuse("malformed request payload")
        request_digest = self._payload_digest(payload)
        caller_id = payload.get("caller_id")
        operation = payload.get("operation")
        key_id = payload.get("key_id")
        algorithm = payload.get("algorithm")
        base = {
            "caller": caller_id if isinstance(caller_id, str) else "unknown",
            "operation": operation if isinstance(operation, str) else "unknown",
            "key_id": key_id if isinstance(key_id, str) else "unknown",
            "algorithm": algorithm if isinstance(algorithm, str) else "unknown",
            "request_digest": request_digest,
        }
        if not isinstance(caller_id, str) or not _TOKEN_RE.match(caller_id):
            return self._refuse("malformed request payload", **base)
        policy = self._callers.get(caller_id)
        if policy is None:
            return self._refuse("unknown caller", **base)
        if not verify_signed_statement(
            request, policy.public_key, expected_era=0
        ):
            return self._refuse("invalid request signature", **base)
        if set(payload) != _REQUEST_PAYLOAD_KEYS:
            return self._refuse("malformed request payload", **base)
        if payload.get("protocol") != PROTOCOL:
            return self._refuse("protocol mismatch", **base)
        if payload.get("caller_id") != caller_id:
            return self._refuse("caller mismatch", **base)
        if operation not in policy.operations or operation not in OPERATIONS:
            return self._refuse("operation not allowed", **base)
        if (
            not isinstance(algorithm, str)
            or algorithm not in policy.algorithms
            or algorithm != SIGN_ALGORITHM
        ):
            return self._refuse("algorithm not allowed", **base)
        if not isinstance(key_id, str) or not _TOKEN_RE.match(key_id):
            return self._refuse("invalid key id", **base)
        nonce = payload.get("nonce")
        if not isinstance(nonce, str) or not _HEX64_RE.match(nonce):
            return self._refuse("nonce must be 64 lowercase hex characters", **base)
        created_at = payload.get("created_at")
        if not _is_int(created_at):
            return self._refuse("invalid request timestamp", **base)
        skew = abs(now - created_at)
        if self._metrics is not None:
            try:
                self._metrics.set_value(
                    "clock_skew_seconds", min(skew, 1_000_000_000_000)
                )
            except MetricsError:
                pass
        if skew > self._max_clock_skew:
            return self._refuse("stale request", **base)
        body = payload.get("body")
        if not isinstance(body, dict):
            return self._refuse("request body must be an object", **base)
        try:
            body_bytes = sats_canon.canonical_bytes(body)
        except Exception:
            return self._refuse("request body is not canonicalizable", **base)
        if len(body_bytes) > MAX_BODY_BYTES:
            return self._refuse("request body too large", **base)
        body_digest = hashlib.sha256(body_bytes).hexdigest()
        claimed_body_digest = payload.get("body_digest")
        if type(claimed_body_digest) is not str or not hmac.compare_digest(
            claimed_body_digest, body_digest
        ):
            return self._refuse("body digest mismatch", **base)
        signer: SignerProvider | None = None
        message: bytes | None = None
        message_digest = ""
        if operation == "public_key":
            signer = self._signers.get(key_id)
            if signer is None:
                return self._refuse("unknown key", **base)
            if key_id not in policy.key_ids:
                return self._refuse("key not allowed", **base)
        elif operation == "sign":
            signer = self._signers.get(key_id)
            if signer is None:
                return self._refuse("unknown key", **base)
            if key_id not in policy.key_ids:
                return self._refuse("key not allowed", **base)
            if set(body) != {"message_hex"}:
                return self._refuse("invalid sign body", **base)
            message_hex = body.get("message_hex")
            if (
                not isinstance(message_hex, str)
                or len(message_hex) % 2
                or not re.fullmatch(r"[0-9a-f]*", message_hex)
                or not message_hex
            ):
                return self._refuse("invalid sign body", **base)
            try:
                message = bytes.fromhex(message_hex)
            except ValueError:
                return self._refuse("invalid sign body", **base)
            message_digest = hashlib.sha256(message).hexdigest()
        elif operation == "ceremony":
            if self._ceremony_handler is None:
                return self._refuse("ceremony unavailable", **base)
        state_error = self._state.check_and_record(
            caller_id=caller_id,
            nonce=nonce,
            now=now,
            limit=self._rate_limit,
            window=self._rate_window,
            nonce_ttl=self._nonce_ttl,
        )
        if state_error:
            return self._refuse(state_error, **base)

        if signer is not None:
            if not self._signer_binding_current(key_id, signer):
                return self._refuse("sign provider binding changed", **base)
            if not self._signer_healthy(signer):
                return self._refuse("sign provider unavailable", **base)

        if operation == "health":
            self._audit.append(
                record_type="capability_request",
                caller=caller_id,
                operation=operation,
                key_id=key_id,
                algorithm=algorithm,
                request_digest=request_digest,
                outcome="authorized",
            )
            return self._response(
                ok=True,
                result={"status": "ok", "broker_version": BROKER_VERSION},
                error="",
                request_digest=request_digest,
            )

        if operation == "public_key":
            assert signer is not None
            public = self._signer_public_for(key_id)
            if public is None:
                return self._refuse("sign provider unavailable", **base)
            self._audit.append(
                record_type="public_key",
                caller=caller_id,
                operation=operation,
                key_id=key_id,
                algorithm=algorithm,
                request_digest=request_digest,
                outcome="authorized",
            )
            return self._response(
                ok=True,
                result={
                    "key_id": key_id,
                    "algorithm": algorithm,
                    "public_key": public.to_dict(),
                },
                error="",
                request_digest=request_digest,
            )

        if operation == "sign":
            assert signer is not None and message is not None
            try:
                statement = signer.sign(message)
            except Exception:
                return self._refuse(
                    "sign provider failed",
                    message_digest=message_digest,
                    **base,
                )
            if not self._signer_binding_current(key_id, signer):
                return self._refuse(
                    "sign provider binding changed",
                    message_digest=message_digest,
                    **base,
                )
            if not self._statement_binds_message(
                statement, self._signer_public_for(key_id), message
            ):
                return self._refuse(
                    "sign provider returned invalid statement",
                    message_digest=message_digest,
                    **base,
                )
            self._audit.append(
                record_type="sign",
                caller=caller_id,
                operation=operation,
                key_id=key_id,
                algorithm=algorithm,
                request_digest=request_digest,
                message_digest=message_digest,
                outcome="authorized",
            )
            return self._response(
                ok=True,
                result={
                    "key_id": key_id,
                    "algorithm": algorithm,
                    "statement": statement,
                },
                error="",
                request_digest=request_digest,
            )

        if operation == "ceremony":
            self._audit.append(
                record_type="ceremony_request",
                caller=caller_id,
                operation=operation,
                key_id=key_id,
                algorithm=algorithm,
                request_digest=request_digest,
                outcome="authorized",
            )
            try:
                result = self._ceremony_handler(caller_id, body)
            except Exception as exc:
                return self._refuse("ceremony refused", **base)
            if not isinstance(result, dict):
                return self._refuse("ceremony result is invalid", **base)
            return self._response(
                ok=True, result=result, error="", request_digest=request_digest
            )

        return self._refuse("operation not allowed", **base)


class BrokerUnixServer:
    """Unix-domain socket broker transport with optional peer credential check."""

    def __init__(
        self,
        engine: BrokerEngine,
        socket_path: str | os.PathLike[str],
        *,
        allowed_uids: frozenset[int] | None = None,
        mode: int = 0o600,
        max_request_bytes: int = MAX_REQUEST_BYTES,
        max_connection_seconds: float = 10.0,
        max_connections: int = 32,
        clock: Callable[[], int] | None = None,
    ) -> None:
        if not hasattr(socket, "AF_UNIX"):
            raise BrokerError("AF_UNIX is unavailable on this platform")
        if not isinstance(engine, BrokerEngine):
            raise BrokerPolicyError("engine must be a BrokerEngine")
        if allowed_uids is not None and not isinstance(allowed_uids, frozenset):
            raise BrokerPolicyError("allowed_uids must be a frozenset or None")
        if not isinstance(max_connection_seconds, (int, float)) or max_connection_seconds <= 0:
            raise BrokerPolicyError("max_connection_seconds must be positive")
        if not _is_int(max_connections) or max_connections <= 0:
            raise BrokerPolicyError("max_connections must be a positive int")
        if not _is_int(mode) or mode < 0 or mode & ~0o600:
            raise BrokerPolicyError("mode must permit owner read/write only")
        self._engine = engine
        self._path = Path(socket_path)
        self._allowed_uids = allowed_uids
        self._mode = mode
        self._max_request_bytes = max_request_bytes
        self._max_connection_seconds = float(max_connection_seconds)
        self._slots = threading.BoundedSemaphore(max_connections)
        self._engine_lock = threading.Lock()
        self._clock = clock
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._sock: socket.socket | None = None

    def _check_peer(self, conn: socket.socket) -> bool:
        if self._allowed_uids is None:
            return True
        if not hasattr(socket, "SO_PEERCRED"):
            return False
        try:
            raw = conn.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
            )
            _pid, uid, _gid = struct.unpack("3i", raw)
        except (OSError, struct.error):
            return False
        return uid in self._allowed_uids

    def _handle(self, conn: socket.socket) -> None:
        try:
            deadline = time.monotonic() + self._max_connection_seconds
            if not self._check_peer(conn):
                return
            data = b""
            while len(data) <= self._max_request_bytes:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return
                conn.settimeout(max(0.05, min(remaining, 1.0)))
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    continue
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
            with self._engine_lock:
                response = self._engine.handle_request(request)
            conn.sendall(sats_canon.canonical_bytes(response) + b"\n")
        except Exception:
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass
            self._slots.release()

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
            if not self._slots.acquire(blocking=False):
                try:
                    conn.close()
                except OSError:
                    pass
                continue
            worker = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            try:
                worker.start()
            except RuntimeError:
                self._slots.release()
                try:
                    conn.close()
                except OSError:
                    pass

    def start(self) -> None:
        if self._thread is not None:
            raise BrokerError("broker server already started")
        try:
            existing = os.lstat(self._path)
        except FileNotFoundError:
            existing = None
        except OSError as exc:
            raise BrokerError("broker socket path is not inspectable") from exc
        if existing is not None:
            if not stat.S_ISSOCK(existing.st_mode):
                raise BrokerError("broker socket path exists and is not a socket")
            if os.name == "posix" and existing.st_uid != os.geteuid():
                raise BrokerError("broker socket path is owned by another account")
            try:
                self._path.unlink()
            except OSError as exc:
                raise BrokerError("stale broker socket could not be removed") from exc
        self._path.parent.mkdir(parents=True, exist_ok=True)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(str(self._path))
        try:
            os.chmod(self._path, self._mode)
        except OSError:
            pass
        sock.listen(8)
        sock.settimeout(0.2)
        self._sock = sock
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
        self._sock = None
        try:
            if self._path.exists():
                self._path.unlink()
        except OSError:
            pass
