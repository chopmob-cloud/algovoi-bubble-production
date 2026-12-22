# SPDX-License-Identifier: Apache-2.0
"""Phase 2 durable append-only signed hash-chained audit log.

Each record is a hybrid-signed statement over a canonical payload carrying the
sequence, previous hash, caller, operation, key, request digest and outcome.
Records are written and fsynced, then the head is anchored before append
returns. If anchoring fails the record is rolled back by truncation so no
authority is returned without an anchor.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
import hashlib
import json
import os
from pathlib import Path
import re
import threading
from typing import Any

import sats_canon
from production_metrics import MetricsError, ProductionMetrics
from production_common import (
    HybridKeyPair,
    HybridPublicKey,
    fsync_directory,
    sign_payload,
    verify_signed_statement,
)

AUDIT_SCHEMA = "bubble-production-audit-v1"
BROKER_VERSION = "0.1.0"
POLICY_VERSION = "bubble-production-profile-v1"
GENESIS_HASH = "0" * 64
_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}\Z")
_RECORD_TYPE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}\Z")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")


class AuditError(ValueError):
    """Base error for audit refusal."""


class AuditAnchorError(AuditError):
    """Raised when the external anchor did not accept the audit head."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_hex64(value: Any, name: str, *, allow_empty: bool = False) -> str:
    if allow_empty and value == "":
        return value
    if not isinstance(value, str) or not _HEX64_RE.match(value):
        raise AuditError(f"{name} must be 64 lowercase hex characters")
    return value


def _require_token(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _TOKEN_RE.match(value):
        raise AuditError(f"{name} must be a bounded token")
    return value


def record_hash(payload: dict[str, Any]) -> str:
    return hashlib.sha256(sats_canon.canonical_bytes(payload)).hexdigest()


def _witness_public_for_anchor(
    anchor: Callable[[str, int, str], Mapping[str, Any]],
) -> HybridPublicKey | None:
    """Resolve a witness verification key from a bound method or single-witness wrapper.

    Callers may still pass ``anchor_public`` explicitly; this keeps the common
    bound ``witness.anchor`` and simple wrapper callables usable while still
    refusing receipts that cannot be authenticated.
    """
    try:
        from witness import Witness
    except Exception:
        return None
    candidates: list[Witness] = []

    def _collect(value: Any, depth: int = 0) -> None:
        if depth > 2 or value is None:
            return
        if isinstance(value, Witness):
            candidates.append(value)
            return
        if isinstance(value, (tuple, list)):
            for item in value[:16]:
                _collect(item, depth + 1)
            return
        if isinstance(value, dict):
            for item in list(value.values())[:16]:
                _collect(item, depth + 1)
            return

    _collect(getattr(anchor, "__self__", None))
    try:
        cells = getattr(anchor, "__closure__", None) or ()
        for cell in cells:
            try:
                _collect(cell.cell_contents)
            except ValueError:
                continue
    except Exception:
        pass
    _collect(getattr(anchor, "__defaults__", None))
    _collect(getattr(anchor, "__kwdefaults__", None))
    unique: dict[int, Any] = {id(item): item for item in candidates}
    if len(unique) != 1:
        return None
    return next(iter(unique.values())).public


class AuditLog:
    """Durable signed hash-chained audit log with fail-closed anchoring."""

    def __init__(
        self,
        path: str | os.PathLike[str],
        keypair: HybridKeyPair,
        *,
        anchor: Callable[[str, int, str], Mapping[str, Any]] | None,
        anchor_public: HybridPublicKey | None = None,
        anchor_verifier: Callable[[Mapping[str, Any]], bool] | None = None,
        stream_id: str = "broker-audit",
        clock: Callable[[], int] | None = None,
        policy_version: str = POLICY_VERSION,
        broker_version: str = BROKER_VERSION,
        metrics: ProductionMetrics | None = None,
    ) -> None:
        if metrics is not None and not isinstance(metrics, ProductionMetrics):
            raise AuditError("metrics must be a ProductionMetrics")
        self._metrics = metrics
        if not isinstance(keypair, HybridKeyPair):
            raise AuditError("audit keypair must be a HybridKeyPair")
        if not callable(anchor):
            raise AuditError("audit anchor callback is required")
        if anchor_public is not None and not isinstance(anchor_public, HybridPublicKey):
            raise AuditError("anchor_public must be a HybridPublicKey")
        if anchor_verifier is not None and not callable(anchor_verifier):
            raise AuditError("anchor_verifier must be callable")
        if anchor_public is None and anchor_verifier is None:
            anchor_public = _witness_public_for_anchor(anchor)
        _require_token(stream_id, "stream_id")
        _require_token(policy_version, "policy_version")
        _require_token(broker_version, "broker_version")
        self._keypair = keypair
        self._public = keypair.public
        self._path = Path(path)
        self._anchor = anchor
        self._anchor_public = anchor_public
        self._anchor_verifier = anchor_verifier
        self._stream_id = stream_id
        self._clock = clock if clock is not None else (lambda: int(__import__("time").time()))
        self._policy_version = policy_version
        self._broker_version = broker_version
        self._lock = threading.Lock()
        self._sequence = 0
        self._head = GENESIS_HASH
        if self._path.exists():
            try:
                records = self._read_and_verify()
            except AuditError:
                self._count_chain_failure()
                raise
            if records:
                self._sequence = records[-1]["payload"]["sequence"]
                self._head = records[-1]["payload"]["_record_hash"]
            self._recover_pending()
            self._check_witness_alignment()

    @property
    def keypair_public(self) -> HybridPublicKey:
        return self._public

    @property
    def stream_id(self) -> str:
        return self._stream_id

    def head(self) -> tuple[int, str]:
        return self._sequence, self._head

    def _read_lines(self) -> list[dict[str, Any]]:
        if not self._path.exists():
            return []
        try:
            text = self._path.read_text(encoding="utf-8")
        except OSError as exc:
            raise AuditError("audit log is unreadable") from exc
        records: list[dict[str, Any]] = []
        for index, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                raise AuditError(f"audit log line {index} is blank")
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise AuditError(f"audit log line {index} is not JSON") from exc
            if not isinstance(record, dict):
                raise AuditError(f"audit log line {index} is not an object")
            records.append(record)
        return records

    def _read_and_verify(self) -> list[dict[str, Any]]:
        records = self._read_lines()
        previous = GENESIS_HASH
        expected_sequence = 1
        for record in records:
            if set(record) != {
                "payload",
                "suite_id",
                "era",
                "classical_signature",
                "pqc_signature",
                "record_hash",
            }:
                raise AuditError("audit record has an unexpected shape")
            payload = record["payload"]
            if not isinstance(payload, dict):
                raise AuditError("audit record payload is not an object")
            if payload.get("schema") != AUDIT_SCHEMA:
                raise AuditError("audit record schema is not supported")
            if payload.get("sequence") != expected_sequence:
                raise AuditError("audit sequence is not contiguous")
            if payload.get("previous_hash") != previous:
                raise AuditError("audit previous hash mismatch")
            if record["record_hash"] != record_hash(payload):
                raise AuditError("audit record hash mismatch")
            if not verify_signed_statement(
                {k: v for k, v in record.items() if k != "record_hash"},
                self._public,
                expected_era=0,
            ):
                raise AuditError("audit record signature is invalid")
            payload = dict(payload)
            payload["_record_hash"] = record["record_hash"]
            records[expected_sequence - 1] = {
                **record,
                "payload": payload,
            }
            previous = record["record_hash"]
            expected_sequence += 1
        return records

    def _count_chain_failure(self) -> None:
        if self._metrics is not None:
            try:
                self._metrics.inc("audit_chain_failures_total", reason="audit_chain_failure")
            except MetricsError:
                pass

    def verify(self) -> list[dict[str, Any]]:
        """Verify the whole chain and that it still matches the held head."""
        try:
            records = self._read_and_verify()
            if len(records) != self._sequence:
                raise AuditError("audit log truncation detected")
            if (records[-1]["record_hash"] if records else GENESIS_HASH) != self._head:
                raise AuditError("audit head mismatch")
        except AuditError:
            self._count_chain_failure()
            raise
        return records

    def _validate_anchor(
        self, receipt: Any, stream_id: str, sequence: int, digest: str
    ) -> None:
        if not isinstance(receipt, Mapping):
            raise AuditAnchorError("anchor receipt must be a mapping")
        if receipt.get("stream_id") != stream_id:
            raise AuditAnchorError("anchor receipt stream mismatch")
        if receipt.get("sequence") != sequence:
            raise AuditAnchorError("anchor receipt sequence mismatch")
        if receipt.get("digest") != digest:
            raise AuditAnchorError("anchor receipt digest mismatch")
        anchor_id = receipt.get("anchor_id")
        if not isinstance(anchor_id, str) or not _TOKEN_RE.match(anchor_id):
            raise AuditAnchorError("anchor receipt id is invalid")
        verified = False
        if self._anchor_verifier is not None:
            try:
                verified = bool(self._anchor_verifier(receipt))
            except Exception:
                verified = False
        elif self._anchor_public is not None:
            try:
                from witness import verify_receipt

                verified = bool(verify_receipt(dict(receipt), self._anchor_public))
            except Exception:
                verified = False
        else:
            raise AuditAnchorError("anchor receipt verification key is unavailable")
        if not verified:
            raise AuditAnchorError("anchor receipt signature is invalid")

    def _reconcile_anchor(self) -> None:
        self._ensure_anchor_current()

    def _pending_path(self) -> Path:
        return self._path.with_name(self._path.name + ".pending")

    def _clear_pending(self) -> None:
        pending = self._pending_path()
        try:
            pending.unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise AuditAnchorError("audit pending anchor file could not be cleared") from exc
        try:
            fsync_directory(self._path.parent)
        except OSError:
            pass

    def _write_pending(self, line: bytes, sequence: int, digest: str) -> None:
        pending = self._pending_path()
        data = json.dumps(
            {
                "sequence": sequence,
                "digest": digest,
                "line": line.decode("utf-8"),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        temp = pending.with_name(pending.name + ".tmp")
        with open(temp, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, pending)
        try:
            os.chmod(pending, 0o600)
        except OSError:
            pass
        fsync_directory(self._path.parent)

    def _recover_pending(self) -> None:
        pending = self._pending_path()
        if not pending.exists():
            return
        try:
            raw = json.loads(pending.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise AuditAnchorError("audit pending anchor file is unreadable") from exc
        if (
            not isinstance(raw, dict)
            or set(raw) != {"sequence", "digest", "line"}
            or not _is_int(raw.get("sequence"))
            or not isinstance(raw.get("digest"), str)
            or not _HEX64_RE.match(raw["digest"])
            or not isinstance(raw.get("line"), str)
            or not raw["line"].endswith("\n")
        ):
            raise AuditAnchorError("audit pending anchor file is malformed")
        sequence = raw["sequence"]
        digest = raw["digest"]
        if sequence not in (self._sequence, self._sequence + 1):
            raise AuditAnchorError("audit pending anchor sequence does not follow local head")
        if sequence == self._sequence and digest != self._head:
            raise AuditAnchorError("audit pending anchor does not match local head")
        try:
            line_record = json.loads(raw["line"])
        except json.JSONDecodeError as exc:
            raise AuditAnchorError("audit pending anchor line is not JSON") from exc
        if not isinstance(line_record, dict) or line_record.get("record_hash") != digest:
            raise AuditAnchorError("audit pending anchor line does not match digest")
        try:
            receipt = self._anchor(self._stream_id, sequence, digest)
            self._validate_anchor(receipt, self._stream_id, sequence, digest)
        except Exception as exc:
            if isinstance(exc, AuditAnchorError):
                raise
            raise AuditAnchorError(f"audit anchor failed: {exc}") from exc
        if sequence == self._sequence + 1:
            line_bytes = raw["line"].encode("utf-8")
            self._path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                with os.fdopen(fd, "ab") as handle:
                    fd = -1
                    handle.write(line_bytes)
                    handle.flush()
                    os.fsync(handle.fileno())
            finally:
                if fd >= 0:
                    os.close(fd)
            fsync_directory(self._path.parent)
            self._sequence = sequence
            self._head = digest
        self._clear_pending()

    def _check_witness_alignment(self) -> None:
        owner = getattr(self._anchor, "__self__", None)
        head_fn = getattr(owner, "head", None)
        if not callable(head_fn):
            return
        try:
            remote = head_fn(self._stream_id)
        except Exception:
            return
        if remote is None:
            if self._sequence:
                raise AuditAnchorError("audit anchor has no head for a non-empty local log")
            return
        if not isinstance(remote, dict):
            raise AuditAnchorError("audit anchor head is malformed")
        if remote.get("sequence") != self._sequence or remote.get("digest") != self._head:
            raise AuditAnchorError("audit anchor head does not match local audit head")

    def _ensure_anchor_current(self) -> None:
        if self._sequence == 0:
            return
        try:
            receipt = self._anchor(self._stream_id, self._sequence, self._head)
            self._validate_anchor(receipt, self._stream_id, self._sequence, self._head)
        except Exception as exc:
            if self._metrics is not None:
                try:
                    self._metrics.inc("anchor_failures_total", reason="anchor_failure")
                except MetricsError:
                    pass
            if isinstance(exc, AuditAnchorError):
                raise
            raise AuditAnchorError(f"audit anchor failed: {exc}") from exc

    def append(
        self,
        *,
        record_type: str,
        caller: str,
        operation: str,
        key_id: str,
        algorithm: str,
        request_digest: str,
        outcome: str,
        message_digest: str = "",
    ) -> dict[str, Any]:
        if not isinstance(record_type, str) or not _RECORD_TYPE_RE.match(record_type):
            raise AuditError("record_type must be a lowercase token")
        _require_token(caller, "caller")
        _require_token(operation, "operation")
        _require_token(key_id, "key_id")
        _require_token(algorithm, "algorithm")
        _require_token(outcome, "outcome")
        _require_hex64(request_digest, "request_digest")
        _require_hex64(message_digest, "message_digest", allow_empty=True)
        timestamp = self._clock()
        if not _is_int(timestamp) or timestamp < 0:
            raise AuditError("audit timestamp must be a non-negative int")
        with self._lock:
            self._recover_pending()
            sequence = self._sequence + 1
            payload = {
                "schema": AUDIT_SCHEMA,
                "version": 1,
                "sequence": sequence,
                "previous_hash": self._head,
                "timestamp": timestamp,
                "record_type": record_type,
                "caller": caller,
                "operation": operation,
                "key_id": key_id,
                "algorithm": algorithm,
                "request_digest": request_digest,
                "message_digest": message_digest,
                "outcome": outcome,
                "policy_version": self._policy_version,
                "broker_version": self._broker_version,
            }
            statement = sign_payload(self._keypair, payload, era=0)
            digest = record_hash(payload)
            record = {**statement, "record_hash": digest}
            line = sats_canon.canonical_bytes(record) + b"\n"
            self._path.parent.mkdir(parents=True, exist_ok=True)
            size = self._path.stat().st_size if self._path.exists() else 0
            self._write_pending(line, sequence, digest)
            try:
                fd = os.open(
                    self._path,
                    os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                    0o600,
                )
                try:
                    try:
                        os.chmod(self._path, 0o600)
                    except OSError:
                        pass
                    with os.fdopen(fd, "ab") as handle:
                        fd = -1
                        handle.write(line)
                        handle.flush()
                        os.fsync(handle.fileno())
                    fsync_directory(self._path.parent)
                finally:
                    if fd >= 0:
                        os.close(fd)
            except Exception:
                self._clear_pending()
                raise
            try:
                receipt = self._anchor(self._stream_id, sequence, digest)
                self._validate_anchor(receipt, self._stream_id, sequence, digest)
            except Exception as exc:
                if self._metrics is not None:
                    try:
                        self._metrics.inc("anchor_failures_total", reason="anchor_failure")
                    except MetricsError:
                        pass
                try:
                    with open(self._path, "r+b") as handle:
                        handle.truncate(size)
                        handle.flush()
                        os.fsync(handle.fileno())
                    fsync_directory(self._path.parent)
                except OSError:
                    pass
                self._clear_pending()
                if isinstance(exc, AuditAnchorError):
                    raise
                raise AuditAnchorError(f"audit anchor failed: {exc}") from exc
            self._clear_pending()
            self._sequence = sequence
            self._head = digest
            return {**statement, "record_hash": digest}
