# SPDX-License-Identifier: Apache-2.0
"""Isolated Phase 3 ceremony worker (stdin JSON, stdout JSON).

The worker reconstructs the root only for the duration of one requested
operation, never accepts a root-return action, and returns only scoped
material. Software memory wiping is best effort; this is not HSM equivalence.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from typing import Any

import bubble_life as BL
import era_custody as EC
import era_vault as EV

ALLOWED_ACTIONS = frozenset({"derive_era_key", "seal", "open"})
_HEX64_RE = None


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _hex64(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def _hexbytes(value: Any, name: str) -> bytes:
    if not isinstance(value, str) or len(value) % 2 or any(
        ch not in "0123456789abcdef" for ch in value
    ):
        raise ValueError(f"{name} must be lowercase hex")
    return bytes.fromhex(value)


def run_worker_request(payload: Any) -> dict[str, Any]:
    try:
        if not isinstance(payload, dict) or set(payload) != {"request", "operation"}:
            raise ValueError("worker payload must contain request and operation")
        request = payload.get("request")
        operation = payload.get("operation")
        if not isinstance(request, dict) or not isinstance(operation, dict):
            raise ValueError("worker request and operation must be objects")
        action = request.get("action")
        if action not in ALLOWED_ACTIONS:
            raise ValueError("unsupported ceremony action")
        if request.get("schema") != "bubble-production-ceremony-request-v1":
            raise ValueError("ceremony request schema mismatch")
        root_commitment = request.get("root_commitment")
        if not _hex64(root_commitment):
            raise ValueError("root_commitment must be 64 lowercase hex")
        target_era = request.get("target_era")
        if not _is_int(target_era) or not (1 <= target_era <= BL.MAX_EPOCH):
            raise ValueError("target_era is out of range")
        suite_id = request.get("suite_id")
        purpose = request.get("purpose")
        if not isinstance(suite_id, str) or not suite_id or not isinstance(purpose, str) or not purpose:
            raise ValueError("suite_id and purpose are required")
        metadata = operation.get("metadata")
        if not isinstance(metadata, dict):
            raise ValueError("operation metadata must be an object")
        if metadata.get("root_commitment") != root_commitment:
            raise ValueError("root commitment mismatch")
        raw_shards = operation.get("shards")
        if not isinstance(raw_shards, list) or not raw_shards:
            raise ValueError("operation shards are required")
        shards = []
        for encoded in raw_shards:
            if not isinstance(encoded, str):
                raise ValueError("shard encoding must be a string")
            try:
                shards.append(base64.b64decode(encoded, validate=True))
            except Exception as exc:
                raise ValueError("shard encoding is invalid") from exc
        habitat = _hexbytes(operation.get("habitat"), "habitat")
        habitat_digest = _hexbytes(operation.get("habitat_digest"), "habitat_digest")
        mlkem_ct_digest = _hexbytes(operation.get("mlkem_ct_digest"), "mlkem_ct_digest")
        if len(habitat_digest) != 32 or len(mlkem_ct_digest) != 32:
            raise ValueError("ERA KDF digests must be 32 bytes")
        with EC.RootCustody(shards, metadata=metadata) as custody:
            if action == "derive_era_key":
                key = custody.derive_era_key(
                    suite_id=suite_id,
                    era=target_era,
                    habitat_digest=habitat_digest,
                    mlkem_ct_digest=mlkem_ct_digest,
                    purpose=purpose,
                )
                return {"ok": True, "result": {"era_key": key.hex()}, "error": ""}
            if action == "seal":
                plaintext = _hexbytes(operation.get("plaintext"), "plaintext")
                store_path = operation.get("vault_store")
                if not isinstance(store_path, str) or not store_path or "\x00" in store_path:
                    raise ValueError("vault_store is required for seal")
                blob = EV.seal_with_shares(
                    plaintext,
                    store_path=store_path,
                    shards=shards,
                    metadata=metadata,
                    era=target_era,
                    habitat=habitat,
                )
                return {"ok": True, "result": {"blob": blob.hex()}, "error": ""}
            if action == "open":
                blob = _hexbytes(operation.get("blob"), "blob")
                store_path = operation.get("vault_store")
                if not isinstance(store_path, str) or not store_path or "\x00" in store_path:
                    raise ValueError("vault_store is required for open")
                try:
                    plaintext = EV.open_with_shares(
                        blob,
                        store_path=store_path,
                        shards=shards,
                        metadata=metadata,
                        era=target_era,
                        habitat=habitat,
                    )
                except EV.EraVaultError:
                    plaintext = custody.open_(blob, era=target_era, habitat=habitat)
                return {"ok": True, "result": {"plaintext": plaintext.hex()}, "error": ""}
            raise ValueError("unsupported ceremony action")
    except Exception as exc:
        message = str(exc) or "ceremony worker failed"
        return {"ok": False, "result": {}, "error": message}


def main() -> int:
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw)
    except Exception as exc:
        print(
            json.dumps(
                {"ok": False, "result": {}, "error": f"invalid worker input: {exc}"},
                sort_keys=True,
                separators=(",", ":"),
            )
        )
        return 1
    output = run_worker_request(payload)
    print(json.dumps(output, sort_keys=True, separators=(",", ":")))
    return 0 if output.get("ok") is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
