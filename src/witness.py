# SPDX-License-Identifier: Apache-2.0
"""Phase 3 durable witness anchor with a separate host and signing key.

This is an in-process reference implementation of the external anchor seam.
The host separation is enforced on declared host names; it is not remote
attestation. A deployment must run the witness on an independently operated
host with its own key and storage.
"""
from __future__ import annotations

import copy
from collections.abc import Mapping
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import threading
from typing import Any

from production_metrics import MetricsError, ProductionMetrics

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None
try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None

from production_common import (
    HybridKeyPair,
    HybridPublicKey,
    fsync_directory,
    sign_payload,
    verify_signed_statement,
)

WITNESS_SCHEMA = "bubble-production-witness-v1"
GENESIS_DIGEST = "0" * 64
_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}\Z")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")


class WitnessError(ValueError):
    """Base error for witness refusal."""


class WitnessRollbackError(WitnessError):
    """Witness refused a stale or out-of-order head."""


class WitnessConflictError(WitnessError):
    """Witness already anchored a different digest at this sequence."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_hex64(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _HEX64_RE.match(value):
        raise WitnessError(f"{name} must be 64 lowercase hex characters")
    return value


def _host_key(value: str) -> str:
    return value.rstrip(".").casefold()


@contextmanager
def _file_lock(path: Path):
    lock_path = path.with_name(path.name + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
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
            yield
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


class Witness:
    """Durable monotonic head anchor signed by a separate witness key."""

    def __init__(
        self,
        keypair: HybridKeyPair,
        path: str | os.PathLike[str],
        *,
        host: str,
        broker_host: str,
        key_id: str = "witness-1",
        metrics: ProductionMetrics | None = None,
    ) -> None:
        if metrics is not None and not isinstance(metrics, ProductionMetrics):
            raise WitnessError("metrics must be a ProductionMetrics")
        self._metrics = metrics
        if not isinstance(keypair, HybridKeyPair):
            raise WitnessError("witness keypair must be a HybridKeyPair")
        if not isinstance(host, str) or not _TOKEN_RE.match(host):
            raise WitnessError("witness host must be a bounded token")
        if not isinstance(broker_host, str) or not _TOKEN_RE.match(broker_host):
            raise WitnessError("broker host must be a bounded token")
        if _host_key(host) == _host_key(broker_host):
            raise WitnessError("witness must be on a separate host from the broker")
        if not isinstance(key_id, str) or not _TOKEN_RE.match(key_id):
            raise WitnessError("witness key_id must be a bounded token")
        self._keypair = keypair
        self._public = keypair.public
        self._path = Path(path)
        self._host = host
        self._broker_host = broker_host
        self._key_id = key_id
        self._lock = threading.Lock()
        self._state = self._load()

    @property
    def public(self) -> HybridPublicKey:
        return self._public

    @property
    def anchor_id(self) -> str:
        return self._key_id

    def _count_conflict(self, label: str) -> None:
        if self._metrics is not None:
            try:
                self._metrics.inc("witness_conflicts_total", reason=label)
            except MetricsError:
                pass

    def __repr__(self) -> str:
        return "Witness(<private key hidden>)"

    def _load(self) -> dict[str, Any]:
        if not self._path.exists():
            return {"schema": WITNESS_SCHEMA, "streams": {}}
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise WitnessError("witness state is unreadable") from exc
        if (
            not isinstance(raw, dict)
            or set(raw) != {"schema", "streams"}
            or raw.get("schema") != WITNESS_SCHEMA
            or not isinstance(raw.get("streams"), dict)
        ):
            raise WitnessError("witness state is malformed")
        for stream_id, entry in raw["streams"].items():
            if (
                not isinstance(stream_id, str)
                or not _TOKEN_RE.match(stream_id)
                or not isinstance(entry, dict)
                or not _is_int(entry.get("sequence"))
                or entry["sequence"] < 1
                or not isinstance(entry.get("digest"), str)
                or not _HEX64_RE.match(entry["digest"])
                or not isinstance(entry.get("receipt"), dict)
            ):
                raise WitnessError("witness state entry is malformed")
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

    def head(self, stream_id: str) -> dict[str, Any] | None:
        if not isinstance(stream_id, str) or not _TOKEN_RE.match(stream_id):
            raise WitnessError("stream_id must be a bounded token")
        with self._lock:
            with _file_lock(self._path):
                self._state = self._load()
                entry = self._state["streams"].get(stream_id)
            if entry is None:
                return None
            return {
                "sequence": entry["sequence"],
                "digest": entry["digest"],
                "receipt": copy.deepcopy(entry["receipt"]),
            }

    def anchor(self, stream_id: str, sequence: int, digest: str) -> dict[str, Any]:
        if not isinstance(stream_id, str) or not _TOKEN_RE.match(stream_id):
            raise WitnessError("stream_id must be a bounded token")
        if not _is_int(sequence) or sequence < 1:
            raise WitnessError("sequence must be an integer >= 1")
        _require_hex64(digest, "digest")
        with self._lock:
            with _file_lock(self._path):
                self._state = self._load()
                streams = self._state["streams"]
                current = streams.get(stream_id)
                if current is None:
                    if sequence != 1:
                        self._count_conflict("head_conflict")
                        raise WitnessRollbackError("witness requires genesis sequence 1")
                    previous_digest = GENESIS_DIGEST
                else:
                    current_sequence = current["sequence"]
                    if sequence < current_sequence:
                        self._count_conflict("head_conflict")
                        raise WitnessRollbackError("witness head rollback refused")
                    if sequence == current_sequence:
                        if digest == current["digest"]:
                            return copy.deepcopy(current["receipt"])
                        self._count_conflict("witness_conflict")
                        raise WitnessConflictError("witness head conflict at sequence")
                    if sequence != current_sequence + 1:
                        self._count_conflict("head_conflict")
                        raise WitnessRollbackError("witness sequence gap refused")
                    previous_digest = current["digest"]
                payload = {
                    "schema": WITNESS_SCHEMA,
                    "stream_id": stream_id,
                    "sequence": sequence,
                    "digest": digest,
                    "previous_digest": previous_digest,
                    "anchor_id": self._key_id,
                }
                statement = sign_payload(
                    self._keypair, payload, era=0
                )
                receipt = {
                    "schema": WITNESS_SCHEMA,
                    "stream_id": stream_id,
                    "sequence": sequence,
                    "digest": digest,
                    "previous_digest": previous_digest,
                    "anchor_id": self._key_id,
                    "statement": statement,
                }
                next_state = {
                    "schema": WITNESS_SCHEMA,
                    "streams": {
                        **streams,
                        stream_id: {
                            "sequence": sequence,
                            "digest": digest,
                            "receipt": receipt,
                        },
                    },
                }
                self._save(next_state)
                self._state = next_state
                return copy.deepcopy(receipt)


def verify_receipt(receipt: Any, public: HybridPublicKey) -> bool:
    """Verify a witness receipt and its hybrid signature (fail-closed)."""
    try:
        if not isinstance(receipt, dict):
            return False
        expected_keys = {
            "schema",
            "stream_id",
            "sequence",
            "digest",
            "previous_digest",
            "anchor_id",
            "statement",
        }
        if set(receipt) != expected_keys:
            return False
        if receipt["schema"] != WITNESS_SCHEMA:
            return False
        if not isinstance(receipt["stream_id"], str) or not _TOKEN_RE.match(
            receipt["stream_id"]
        ):
            return False
        if not _is_int(receipt["sequence"]) or receipt["sequence"] < 1:
            return False
        _require_hex64(receipt["digest"], "digest")
        _require_hex64(receipt["previous_digest"], "previous_digest")
        if not isinstance(receipt["anchor_id"], str) or not _TOKEN_RE.match(
            receipt["anchor_id"]
        ):
            return False
        statement = receipt["statement"]
        if not verify_signed_statement(
            statement, public, expected_era=0
        ):
            return False
        payload = statement["payload"]
        if not isinstance(payload, dict):
            return False
        if set(payload) != {
            "schema",
            "stream_id",
            "sequence",
            "digest",
            "previous_digest",
            "anchor_id",
        }:
            return False
        return (
            payload["schema"] == WITNESS_SCHEMA
            and payload["stream_id"] == receipt["stream_id"]
            and payload["sequence"] == receipt["sequence"]
            and payload["digest"] == receipt["digest"]
            and payload["previous_digest"] == receipt["previous_digest"]
            and payload["anchor_id"] == receipt["anchor_id"]
        )
    except Exception:
        return False
