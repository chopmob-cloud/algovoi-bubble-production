# SPDX-License-Identifier: Apache-2.0
"""Threshold-custodied era key vault over the r12 epoch store.

Root shares never seal application data directly.  They derive a per-era
vault key that only unlocks a random era key held by ``EpochStore``; data is
sealed under that random key with ``bubble_life.seal``.  Destroying the era
entry therefore removes the only stored copy of the data key, while the root
holders can still create fresh eras and read legacy root-derived blobs through
``era_custody``.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import bubble_life as BL
import era_custody as EC
import epoch_store as ES

VAULT_SUITE = "bubble-production-era-vault-v1"
VAULT_PURPOSE = "era-vault"
VAULT_WINDOW = 64


class EraVaultError(ValueError):
    """Raised when a vault request is refused."""


def _vault_key(
    shards: list[bytes],
    metadata: dict[str, Any],
    *,
    era: int,
    habitat: bytes,
) -> bytes:
    digest = hashlib.sha256(b"bubble-production-era-vault").digest()
    try:
        with EC.RootCustody(shards, metadata=metadata) as custody:
            return custody.derive_era_key(
                suite_id=VAULT_SUITE,
                era=1,
                habitat_digest=digest,
                mlkem_ct_digest=digest,
                purpose=VAULT_PURPOSE,
            )
    except Exception as exc:
        raise EraVaultError("era vault key derivation failed") from exc


def vault_key_from_shares(
    *,
    shards: list[bytes],
    metadata: dict[str, Any],
    era: int,
    habitat: bytes,
) -> bytes:
    return _vault_key(shards, metadata, era=era, habitat=habitat)


def _open_store(store_path: str | Path) -> ES.EpochStore:
    try:
        return ES.EpochStore(str(store_path), window=VAULT_WINDOW)
    except ES.StoreError as exc:
        raise EraVaultError(f"era vault store refused: {exc}") from exc


def _key(store: ES.EpochStore, era: int, vault_key: bytes) -> bytes:
    try:
        return store.get(era, vault_key=vault_key)
    except ES.StoreError as exc:
        if str(exc) != "unknown era":
            raise
    try:
        return store.create(era, vault_key=vault_key)
    except ES.StoreError:
        return store.get(era, vault_key=vault_key)


def seal_with_shares(
    plaintext: bytes,
    *,
    store_path: str | Path,
    shards: list[bytes],
    metadata: dict[str, Any],
    era: int,
    habitat: bytes,
) -> bytes:
    if not isinstance(plaintext, (bytes, bytearray)):
        raise EraVaultError("plaintext must be bytes")
    vault_key = _vault_key(shards, metadata, era=era, habitat=habitat)
    store = _open_store(store_path)
    try:
        key = _key(store, era, vault_key)
        return BL.seal(key, plaintext, epoch=era, habitat=habitat)
    except (ES.StoreError, BL.LifeError) as exc:
        raise EraVaultError(f"era vault seal failed: {exc}") from exc


def open_with_shares(
    blob: bytes,
    *,
    store_path: str | Path,
    shards: list[bytes],
    metadata: dict[str, Any],
    era: int,
    habitat: bytes,
) -> bytes:
    vault_key = _vault_key(shards, metadata, era=era, habitat=habitat)
    store = _open_store(store_path)
    try:
        key = store.get(era, vault_key=vault_key)
        return BL.open_(key, blob, epoch=era, habitat=habitat)
    except (ES.StoreError, BL.LifeError) as exc:
        raise EraVaultError(f"era vault open failed: {exc}") from exc


def destroy_era(
    *,
    store_path: str | Path,
    shards: list[bytes],
    metadata: dict[str, Any],
    era: int,
    habitat: bytes,
) -> bool:
    vault_key = _vault_key(shards, metadata, era=era, habitat=habitat)
    store = _open_store(store_path)
    try:
        return store.destroy(era, vault_key=vault_key)
    except ES.StoreError as exc:
        raise EraVaultError(f"era vault destroy failed: {exc}") from exc


def create_key(
    *,
    store_path: str | Path,
    shards: list[bytes],
    metadata: dict[str, Any],
    era: int,
    habitat: bytes,
) -> bytes:
    """Create the random era key without returning it to the caller."""
    vault_key = _vault_key(shards, metadata, era=era, habitat=habitat)
    return _key(_open_store(store_path), era, vault_key)
