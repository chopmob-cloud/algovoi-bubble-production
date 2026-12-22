# SPDX-License-Identifier: Apache-2.0
"""Tests for the production era vault binding."""
from __future__ import annotations

import pytest

import era_custody as EC
import era_vault as EV
import germline_soma as GS


def test_vault_key_and_destroy_are_habitat_bound(tmp_path):
    root = GS.create_soma_root()
    split = EC.split_root(root, threshold=2, shares=3)
    shards = split["shards"][:2]
    metadata = split["metadata"]
    store_path = tmp_path / "vault"
    blob = EV.seal_with_shares(
        b"vault-secret",
        store_path=store_path,
        shards=shards,
        metadata=metadata,
        era=1,
        habitat=b"habitat-a",
    )
    with pytest.raises(EV.EraVaultError):
        EV.destroy_era(
            store_path=store_path,
            shards=shards,
            metadata=metadata,
            era=1,
            habitat=b"habitat-b",
        )
    assert EV.open_with_shares(
        blob,
        store_path=store_path,
        shards=shards,
        metadata=metadata,
        era=1,
        habitat=b"habitat-a",
    ) == b"vault-secret"
    assert EV.destroy_era(
        store_path=store_path,
        shards=shards,
        metadata=metadata,
        era=1,
        habitat=b"habitat-a",
    ) is True
    with pytest.raises(EV.EraVaultError):
        EV.open_with_shares(
            blob,
            store_path=store_path,
            shards=shards,
            metadata=metadata,
            era=1,
            habitat=b"habitat-a",
        )
