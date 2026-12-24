# SPDX-License-Identifier: Apache-2.0
"""Era vault bindings over the r12 epoch store.

The share-derived functions (``seal_with_shares``, ``open_with_shares`` and
``destroy_era``) are the legacy ``EpochStore`` path: they derive a per-root,
per-habitat vault key from root shares and cannot make terminal destruction
claims against a retained root.

``TerminalEraVault`` is the custodian-bound path added by Bubble v1.0.1. It
keeps per-era keys only inside an injected ``EraDestroyCustodian`` and writes
just a random store id and tombstones to the vault directory. It is terminal
only with a real non-exportable custodian that has no restorable key backup;
``ReferenceCustodian`` is a test double and is never a basis for a guarantee.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import bubble_life as BL
import era_custody as EC
import era_destroy as ED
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
    habitat: bytes,
) -> bytes:
    # Era identity is bound by the EpochStore AAD and bubble_life AAD; the
    # vault key is per root and habitat so a wrong habitat cannot destroy or
    # open an era in the same store.
    digest = hashlib.sha256(
        b"bubble-production-era-vault|" + bytes(habitat)
    ).digest()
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
    habitat: bytes,
) -> bytes:
    return _vault_key(shards, metadata, habitat=habitat)


def _open_store(store_path: str | Path) -> ES.EpochStore:
    try:
        return ES.EpochStore(str(store_path), window=VAULT_WINDOW)
    except (ES.StoreError, OSError) as exc:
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
    vault_key = _vault_key(shards, metadata, habitat=habitat)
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
    vault_key = _vault_key(shards, metadata, habitat=habitat)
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
    """Legacy share-derived vault destroy; not terminal against a retained root."""
    vault_key = _vault_key(shards, metadata, habitat=habitat)
    store = _open_store(store_path)
    try:
        return store.destroy(era, vault_key=vault_key)
    except ES.StoreError as exc:
        raise EraVaultError(f"era vault destroy failed: {exc}") from exc


class TerminalEraVault:
    """Custodian-bound era vault with terminal destroy support.

    The vault directory holds only ``index.json`` (store id, era sets and
    tombstones). The custodian is the sole key boundary. Supply a real
    non-exportable custodian with no restorable key backup for a destruction
    guarantee; ``era_destroy.ReferenceCustodian`` is for tests and demos only.
    """

    def __init__(
        self,
        store_path: str | Path,
        *,
        custodian: ED.EraDestroyCustodian,
        window: int = VAULT_WINDOW,
    ) -> None:
        try:
            self._store = ED.DestroyableEraStore(
                str(store_path), custodian=custodian, window=window
            )
        except (ED.EraDestroyError, ED.CustodianError, OSError) as exc:
            raise EraVaultError(f"era vault store refused: {exc}") from exc
        self.window = window

    @property
    def store_id(self) -> bytes:
        try:
            return self._store.store_id
        except (ED.EraDestroyError, ED.CustodianError) as exc:
            raise EraVaultError(f"era vault store refused: {exc}") from exc

    def create(self, era: int) -> None:
        try:
            self._store.create(era)
        except (ED.EraDestroyError, ED.CustodianError) as exc:
            raise EraVaultError(f"era vault create failed: {exc}") from exc

    def seal(
        self,
        plaintext: bytes,
        *,
        era: int,
        habitat: bytes,
        epoch: int | None = None,
    ) -> bytes:
        if not isinstance(plaintext, (bytes, bytearray)):
            raise EraVaultError("plaintext must be bytes")
        epoch_value = era if epoch is None else epoch
        try:
            try:
                return self._store.seal(
                    era,
                    bytes(plaintext),
                    epoch=epoch_value,
                    habitat=habitat,
                )
            except ED.EraUnknownError:
                self._store.create(era)
                return self._store.seal(
                    era,
                    bytes(plaintext),
                    epoch=epoch_value,
                    habitat=habitat,
                )
        except (ED.EraDestroyError, ED.CustodianError) as exc:
            raise EraVaultError(f"era vault seal failed: {exc}") from exc

    def open(
        self,
        blob: bytes,
        *,
        era: int,
        habitat: bytes,
        epoch: int | None = None,
    ) -> bytes:
        if not isinstance(blob, (bytes, bytearray)):
            raise EraVaultError("blob must be bytes")
        epoch_value = era if epoch is None else epoch
        try:
            return self._store.open_(
                era,
                bytes(blob),
                epoch=epoch_value,
                habitat=habitat,
            )
        except (ED.EraDestroyError, ED.CustodianError) as exc:
            raise EraVaultError(f"era vault open failed: {exc}") from exc

    def destroy(self, era: int) -> bool:
        try:
            return self._store.destroy(era)
        except (ED.EraDestroyError, ED.CustodianError) as exc:
            raise EraVaultError(f"era vault destroy failed: {exc}") from exc

    def status(self, era: int) -> str:
        try:
            return self._store.status(era)
        except (ED.EraDestroyError, ED.CustodianError) as exc:
            raise EraVaultError(f"era vault status failed: {exc}") from exc

    def eras(self) -> list[int]:
        try:
            return self._store.eras()
        except (ED.EraDestroyError, ED.CustodianError) as exc:
            raise EraVaultError(f"era vault eras failed: {exc}") from exc

    def prune(self, current: int) -> list[int]:
        try:
            return self._store.prune(current)
        except (ED.EraDestroyError, ED.CustodianError) as exc:
            raise EraVaultError(f"era vault prune failed: {exc}") from exc


