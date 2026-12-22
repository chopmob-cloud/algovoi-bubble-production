# SPDX-License-Identifier: Apache-2.0
"""Phase 3 transient ceremony coordinator.

The coordinator validates a short-lived ceremony request and signed
domain approvals, consumes the one-time certificate and nonce, then performs
the requested operation in a separate worker subprocess. The coordinator
never reconstructs the root; the worker does so transiently and returns only a
scoped result (an era key hex value, a sealed blob or plaintext), never root
material.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None
try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None

import bubble_life as BL
from production_common import (
    PRODUCTION_SUITE,
    HybridKeyPair,
    HybridPublicKey,
    fsync_directory,
    payload_digest,
    sign_payload,
    verify_signed_statement,
)

SCHEMA = "bubble-production-ceremony-request-v1"
APPROVAL_TYPE = "bubble-production-ceremony-approval-v1"
STATE_SCHEMA = "bubble-production-ceremony-state-v1"
DEFAULT_MAX_CLOCK_SKEW = 60
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}\Z")
_REQUEST_KEYS = {
    "schema",
    "action",
    "root_commitment",
    "target_era",
    "purpose",
    "suite_id",
    "certificate_id",
    "topology",
    "nonce",
    "created_at",
}
_APPROVAL_PAYLOAD_KEYS = {"schema", "type", "request_digest", "domain"}


class CeremonyError(ValueError):
    """Base error for ceremony validation and execution failures."""


class CeremonyPolicyError(CeremonyError):
    """Raised when a request, approval or policy is refused."""


class CeremonyReplayError(CeremonyError):
    """Raised when a one-time certificate or nonce has already been used."""


class CeremonyWorkerError(CeremonyError):
    """Raised when the isolated worker refuses or fails."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64_RE.match(value))


def _is_token(value: Any) -> bool:
    return isinstance(value, str) and bool(_TOKEN_RE.match(value))


@contextmanager
def _file_lock(path: Path):
    lock_path = path.with_name(path.name + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    existed = lock_path.exists()
    handle = open(lock_path, "a+b")
    try:
        try:
            os.chmod(lock_path, 0o600)
        except OSError:
            pass
        if fcntl is not None:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        elif msvcrt is not None:
            handle.seek(0)
            if handle.read(1) == b"":
                handle.write(b"0")
                handle.flush()
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        try:
            yield existed
        finally:
            try:
                if fcntl is not None:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                elif msvcrt is not None:
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
    finally:
        handle.close()


_WORKER_ENV_KEYS = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "PATHEXT",
    "TEMP",
    "TMP",
    "HOME",
    "LANG",
    "LC_ALL",
)


def worker_environment() -> dict[str, str]:
    env = {key: os.environ[key] for key in _WORKER_ENV_KEYS if key in os.environ}
    here = str(Path(__file__).resolve().parent)
    bubble = str(Path(BL.__file__).resolve().parent)
    paths: list[str] = []
    for value in (here, bubble):
        if value and value not in paths:
            paths.append(value)
    env["PYTHONPATH"] = os.pathsep.join(paths)
    return env


@dataclass(frozen=True)
class CeremonyPolicy:
    k: int
    n: int
    domain_keys: dict[str, HybridPublicKey]
    allowed_actions: tuple[str, ...]
    max_clock_skew: int = DEFAULT_MAX_CLOCK_SKEW
    max_era: int = BL.MAX_EPOCH

    def __post_init__(self) -> None:
        if not _is_int(self.k) or not _is_int(self.n) or self.k < 2 or self.n < self.k:
            raise CeremonyPolicyError("ceremony requires 2 <= k <= n")
        if not isinstance(self.domain_keys, dict) or len(self.domain_keys) < self.n:
            raise CeremonyPolicyError("ceremony needs at least n registered domains")
        for domain, public in self.domain_keys.items():
            if not _is_token(domain):
                raise CeremonyPolicyError("domain names must be bounded tokens")
            if not isinstance(public, HybridPublicKey):
                raise CeremonyPolicyError("domain keys must be HybridPublicKey objects")
        if not isinstance(self.allowed_actions, tuple) or not self.allowed_actions:
            raise CeremonyPolicyError("allowed_actions must be a non-empty tuple")
        for action in self.allowed_actions:
            if not _is_token(action):
                raise CeremonyPolicyError("actions must be bounded tokens")
            if action == "root":
                raise CeremonyPolicyError("root-return actions are never allowed")
        if len(set(self.allowed_actions)) != len(self.allowed_actions):
            raise CeremonyPolicyError("allowed_actions must be unique")
        if not _is_int(self.max_clock_skew) or self.max_clock_skew <= 0:
            raise CeremonyPolicyError("max_clock_skew must be a positive int")
        if not _is_int(self.max_era) or self.max_era < 1 or self.max_era > BL.MAX_EPOCH:
            raise CeremonyPolicyError("max_era is out of range")


def make_ceremony_request(
    *,
    action: str,
    root_commitment: str,
    target_era: int,
    purpose: str,
    suite_id: str,
    certificate_id: str,
    topology: dict[str, Any],
    nonce: str,
    created_at: int,
) -> dict[str, Any]:
    if not _is_token(action):
        raise CeremonyPolicyError("action must be a bounded token")
    if not _is_hex64(root_commitment):
        raise CeremonyPolicyError("root_commitment must be 64 lowercase hex")
    if not _is_int(target_era) or target_era < 1 or target_era > BL.MAX_EPOCH:
        raise CeremonyPolicyError("target_era is out of range")
    if not _is_token(purpose):
        raise CeremonyPolicyError("purpose must be a bounded token")
    if not _is_token(suite_id):
        raise CeremonyPolicyError("suite_id must be a bounded token")
    if not _is_token(certificate_id):
        raise CeremonyPolicyError("certificate_id must be a bounded token")
    if not _is_hex64(nonce):
        raise CeremonyPolicyError("nonce must be 64 lowercase hex")
    if not _is_int(created_at) or created_at < 0:
        raise CeremonyPolicyError("created_at must be a non-negative int")
    if not isinstance(topology, dict) or set(topology) != {"k", "n", "domains"}:
        raise CeremonyPolicyError("topology must contain k, n and domains")
    if (
        not _is_int(topology["k"])
        or not _is_int(topology["n"])
        or topology["k"] < 2
        or topology["n"] < topology["k"]
    ):
        raise CeremonyPolicyError("topology threshold is invalid")
    domains = topology["domains"]
    if not isinstance(domains, list) or len(domains) != topology["n"]:
        raise CeremonyPolicyError("topology domains must match n")
    for domain in domains:
        if not _is_token(domain):
            raise CeremonyPolicyError("topology domains must be bounded tokens")
    if len(set(domains)) != len(domains):
        raise CeremonyPolicyError("topology domains must be unique")
    return {
        "schema": SCHEMA,
        "action": action,
        "root_commitment": root_commitment,
        "target_era": target_era,
        "purpose": purpose,
        "suite_id": suite_id,
        "certificate_id": certificate_id,
        "topology": {"k": topology["k"], "n": topology["n"], "domains": list(domains)},
        "nonce": nonce,
        "created_at": created_at,
    }


def sign_ceremony_approval(
    keypair: HybridKeyPair,
    request: dict[str, Any],
    domain: str,
) -> dict[str, Any]:
    if not isinstance(keypair, HybridKeyPair):
        raise CeremonyPolicyError("approval keypair must be a HybridKeyPair")
    if not isinstance(request, dict):
        raise CeremonyPolicyError("request must be a dict")
    if not _is_token(domain):
        raise CeremonyPolicyError("domain must be a bounded token")
    payload = {
        "schema": SCHEMA,
        "type": APPROVAL_TYPE,
        "request_digest": payload_digest(request),
        "domain": domain,
    }
    return sign_payload(keypair, payload, era=0, suite_id=PRODUCTION_SUITE)


class CeremonyCoordinator:
    """Validates and executes one short-lived ceremony request at a time."""

    def __init__(
        self,
        policy: CeremonyPolicy,
        state_path: str | os.PathLike[str],
        *,
        clock: Any | None = None,
        worker_command: list[str] | None = None,
        worker_timeout: float = 30.0,
        metrics: Any | None = None,
    ) -> None:
        from production_metrics import ProductionMetrics

        if metrics is not None and not isinstance(metrics, ProductionMetrics):
            raise CeremonyPolicyError("metrics must be a ProductionMetrics")
        self._metrics = metrics
        if not isinstance(policy, CeremonyPolicy):
            raise CeremonyPolicyError("policy must be a CeremonyPolicy")
        if not isinstance(worker_timeout, (int, float)) or worker_timeout <= 0:
            raise CeremonyPolicyError("worker_timeout must be positive")
        self._policy = policy
        self._state_path = Path(state_path)
        self._clock = clock if clock is not None else (lambda: int(time.time()))
        self._worker_command = list(worker_command) if worker_command else None
        self._worker_timeout = float(worker_timeout)
        self._lock = threading.Lock()
        self._state = self._load()

    def _load(self) -> dict[str, Any]:
        if not self._state_path.exists():
            return {"schema": STATE_SCHEMA, "certificates": [], "nonces": []}
        try:
            raw = json.loads(self._state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise CeremonyError("ceremony state is unreadable") from exc
        if (
            not isinstance(raw, dict)
            or set(raw) != {"schema", "certificates", "nonces"}
            or raw.get("schema") != STATE_SCHEMA
            or not isinstance(raw.get("certificates"), list)
            or not isinstance(raw.get("nonces"), list)
            or any(not isinstance(v, str) or not _is_token(v) for v in raw["certificates"])
            or any(not _is_hex64(v) for v in raw["nonces"])
        ):
            raise CeremonyError("ceremony state is malformed")
        return raw

    def _save(self, state: dict[str, Any]) -> None:
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        temp = self._state_path.with_name(self._state_path.name + ".tmp")
        data = json.dumps(state, sort_keys=True, separators=(",", ":")).encode("utf-8")
        with open(temp, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, self._state_path)
        fsync_directory(self._state_path.parent)
        try:
            os.chmod(self._state_path, 0o600)
        except OSError:
            pass

    def _validate_request(
        self, request: Any, approvals: Any
    ) -> tuple[dict[str, Any], list[str]]:
        if not isinstance(request, dict) or set(request) != _REQUEST_KEYS:
            raise CeremonyPolicyError("ceremony request has an unexpected shape")
        if request.get("schema") != SCHEMA:
            raise CeremonyPolicyError("ceremony request schema mismatch")
        action = request.get("action")
        if not _is_token(action) or action not in self._policy.allowed_actions:
            raise CeremonyPolicyError("ceremony action is not allowed")
        if not _is_hex64(request.get("root_commitment")):
            raise CeremonyPolicyError("root_commitment must be 64 lowercase hex")
        if not _is_int(request.get("target_era")) or not (
            1 <= request["target_era"] <= self._policy.max_era
        ):
            raise CeremonyPolicyError("target_era is out of range")
        if not _is_token(request.get("purpose")):
            raise CeremonyPolicyError("purpose must be a bounded token")
        if not _is_token(request.get("suite_id")):
            raise CeremonyPolicyError("suite_id must be a bounded token")
        if not _is_token(request.get("certificate_id")):
            raise CeremonyPolicyError("certificate_id must be a bounded token")
        if not _is_hex64(request.get("nonce")):
            raise CeremonyPolicyError("nonce must be 64 lowercase hex")
        created_at = request.get("created_at")
        if not _is_int(created_at):
            raise CeremonyPolicyError("created_at must be an integer")
        if abs(self._clock() - created_at) > self._policy.max_clock_skew:
            raise CeremonyPolicyError("ceremony request is stale or not yet valid")
        topology = request.get("topology")
        if not isinstance(topology, dict) or set(topology) != {"k", "n", "domains"}:
            raise CeremonyPolicyError("topology must contain k, n and domains")
        if topology.get("k") != self._policy.k or topology.get("n") != self._policy.n:
            raise CeremonyPolicyError("topology threshold does not match policy")
        domains = topology.get("domains")
        if (
            not isinstance(domains, list)
            or len(domains) != self._policy.n
            or len(set(domains)) != self._policy.n
            or set(domains) != set(self._policy.domain_keys)
        ):
            raise CeremonyPolicyError("topology domains do not match registered domains")
        if not isinstance(approvals, list):
            raise CeremonyPolicyError("approvals must be a list")
        digest = payload_digest(request)
        seen: set[str] = set()
        verified: list[str] = []
        for approval in approvals:
            if not isinstance(approval, dict):
                raise CeremonyPolicyError("approval must be a signed statement")
            payload = approval.get("payload")
            if not isinstance(payload, dict) or set(payload) != _APPROVAL_PAYLOAD_KEYS:
                raise CeremonyPolicyError("approval payload has an unexpected shape")
            domain = payload.get("domain")
            if not _is_token(domain) or domain not in self._policy.domain_keys:
                raise CeremonyPolicyError("approval names an unregistered domain")
            if domain in seen:
                raise CeremonyPolicyError("duplicate approval domain")
            if not verify_signed_statement(
                approval,
                self._policy.domain_keys[domain],
                expected_suite=PRODUCTION_SUITE,
                expected_era=0,
            ):
                raise CeremonyPolicyError("approval signature is invalid")
            if (
                payload.get("schema") != SCHEMA
                or payload.get("type") != APPROVAL_TYPE
                or payload.get("request_digest") != digest
            ):
                raise CeremonyPolicyError("approval is not bound to this request")
            seen.add(domain)
            verified.append(domain)
        if len(verified) < self._policy.k:
            raise CeremonyPolicyError("insufficient ceremony approvals")
        return request, verified

    def _consume(self, request: dict[str, Any]) -> None:
        with self._lock:
            with _file_lock(self._state_path) as lock_existed:
                if not self._state_path.exists():
                    if lock_existed:
                        raise CeremonyError("ceremony state is missing after prior use")
                    self._state = {"schema": STATE_SCHEMA, "certificates": [], "nonces": []}
                else:
                    self._state = self._load()
                certificates = set(self._state["certificates"])
                nonces = set(self._state["nonces"])
                if request["certificate_id"] in certificates:
                    raise CeremonyReplayError("certificate already used")
                if request["nonce"] in nonces:
                    raise CeremonyReplayError("nonce already used")
                certificates.add(request["certificate_id"])
                nonces.add(request["nonce"])
                next_state = {
                    "schema": STATE_SCHEMA,
                    "certificates": sorted(certificates),
                    "nonces": sorted(nonces),
                }
                self._save(next_state)
                self._state = next_state

    def _worker_env(self) -> dict[str, str]:
        return worker_environment()

    def _invoke_worker(self, request: dict[str, Any], operation: dict[str, Any]) -> dict[str, Any]:
        command = self._worker_command or [
            sys.executable,
            "-P",
            "-m",
            "ceremony_worker",
        ]
        payload = json.dumps(
            {"request": request, "operation": operation},
            sort_keys=True,
            separators=(",", ":"),
        )
        started = time.monotonic()
        try:
            completed = subprocess.run(
                command,
                input=payload,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=self._worker_env(),
                cwd=str(Path(__file__).resolve().parent),
                timeout=self._worker_timeout,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise CeremonyWorkerError("ceremony worker failed to start or timed out") from exc
        finally:
            if self._metrics is not None:
                from production_metrics import MetricsError

                try:
                    self._metrics.set_value(
                        "ceremony_latency_seconds", time.monotonic() - started
                    )
                except MetricsError:
                    pass
        lines = [line for line in completed.stdout.splitlines() if line.strip()]
        if not lines:
            raise CeremonyWorkerError("ceremony worker returned no result")
        try:
            output = json.loads(lines[-1])
        except json.JSONDecodeError as exc:
            raise CeremonyWorkerError("ceremony worker result is not JSON") from exc
        if not isinstance(output, dict) or set(output) != {"ok", "result", "error"}:
            raise CeremonyWorkerError("ceremony worker result has an unexpected shape")
        if output.get("ok") is not True:
            error = output.get("error")
            raise CeremonyWorkerError(
                f"ceremony worker refused: {error if isinstance(error, str) else 'invalid error'}"
            )
        if completed.returncode != 0:
            raise CeremonyWorkerError("ceremony worker exited non-zero")
        result = output.get("result")
        if not isinstance(result, dict):
            raise CeremonyWorkerError("ceremony worker result payload is invalid")
        return result

    def execute(
        self,
        request: Any,
        approvals: Any,
        *,
        operation: dict[str, Any],
    ) -> dict[str, Any]:
        if not isinstance(operation, dict):
            raise CeremonyPolicyError("operation must be a dict")
        valid_request, _domains = self._validate_request(request, approvals)
        self._consume(valid_request)
        if valid_request["action"] in ("seal", "open"):
            operation = dict(operation)
            operation["vault_store"] = str(self.vault_store_path)
        return self._invoke_worker(valid_request, operation)

    @property
    def vault_store_path(self):
        return self._state_path.with_name(self._state_path.name + ".vault")
