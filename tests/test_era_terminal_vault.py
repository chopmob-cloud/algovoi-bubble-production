# SPDX-License-Identifier: Apache-2.0
"""Tests for the custodian-bound TerminalEraVault path."""
from __future__ import annotations

import json
import shutil

import pytest

import era_destroy as ED
import era_vault as EV


def _custodian() -> ED.ReferenceCustodian:
    return ED.ReferenceCustodian(allow_insecure_sandbox=True)


def test_terminal_vault_seal_open_destroy_and_refuse(tmp_path):
    custodian = _custodian()
    vault = EV.TerminalEraVault(tmp_path / "vault", custodian=custodian, window=3)
    habitat = b"terminal-habitat"
    blob = vault.seal(b"terminal seal", era=1, habitat=habitat)
    assert vault.open(blob, era=1, habitat=habitat) == b"terminal seal"
    assert vault.eras() == [1]
    assert vault.status(1) == ED.STATUS_ALIVE
    assert len(vault.store_id) == 32
    raw = (tmp_path / "vault" / "index.json").read_text()
    assert "terminal seal" not in raw

    with pytest.raises(EV.EraVaultError):
        vault.open(blob, era=1, habitat=b"wrong")
    with pytest.raises(EV.EraVaultError, match="unknown era"):
        vault.open(blob, era=2, habitat=habitat)
    with pytest.raises(EV.EraVaultError, match="plaintext must be bytes"):
        vault.seal("not-bytes", era=1, habitat=habitat)  # type: ignore[arg-type]

    assert vault.destroy(1) is True
    assert vault.destroy(1) is False
    assert vault.status(1) == ED.STATUS_DESTROYED
    with pytest.raises(EV.EraVaultError, match="destroyed"):
        vault.open(blob, era=1, habitat=habitat)


def test_terminal_vault_backup_cannot_resurrect_destroyed_era(tmp_path):
    custodian = _custodian()
    vault_path = tmp_path / "vault"
    vault = EV.TerminalEraVault(vault_path, custodian=custodian, window=3)
    blob = vault.seal(b"backup protected", era=2, habitat=b"h")
    backup = json.loads((vault_path / "index.json").read_text())
    assert vault.destroy(2) is True
    (vault_path / "index.json").write_text(json.dumps(backup))

    restored = EV.TerminalEraVault(vault_path, custodian=custodian, window=3)
    with pytest.raises(EV.EraVaultError, match="destroyed"):
        restored.open(blob, era=2, habitat=b"h")
    assert restored.status(2) == ED.STATUS_DESTROYED


def test_terminal_vault_wrong_custodian_does_not_tombstone(tmp_path):
    owner = _custodian()
    other = _custodian()
    vault = EV.TerminalEraVault(tmp_path / "vault", custodian=owner, window=3)
    blob = vault.seal(b"owned", era=3, habitat=b"h")

    wrong = EV.TerminalEraVault(tmp_path / "vault", custodian=other, window=3)
    assert wrong.status(3) == ED.STATUS_UNKNOWN
    assert wrong.eras() == []
    assert 3 not in json.loads((tmp_path / "vault" / "index.json").read_text())["destroyed"]

    assert vault.open(blob, era=3, habitat=b"h") == b"owned"
    assert vault.destroy(3) is True


def test_terminal_vault_destroy_failure_leaves_pending_and_can_retry(tmp_path):
    class FlakyCustodian(ED.ReferenceCustodian):
        def __init__(self):
            super().__init__(allow_insecure_sandbox=True)
            self.fail_destroy = True

        def destroy(self, store_id, era):
            if self.fail_destroy:
                raise ED.CustodianError("custodian refused")
            return super().destroy(store_id, era)

    custodian = FlakyCustodian()
    vault = EV.TerminalEraVault(tmp_path / "vault", custodian=custodian, window=3)
    blob = vault.seal(b"pending guard", era=7, habitat=b"h")
    with pytest.raises(EV.EraVaultError, match="destroy failed"):
        vault.destroy(7)
    assert vault.status(7) == ED.STATUS_PENDING
    with pytest.raises(EV.EraVaultError, match="pending"):
        vault.open(blob, era=7, habitat=b"h")
    custodian.fail_destroy = False
    assert vault.destroy(7) is True
    assert vault.status(7) == ED.STATUS_DESTROYED
    with pytest.raises(EV.EraVaultError, match="destroyed"):
        vault.open(blob, era=7, habitat=b"h")


def test_terminal_vault_corrupt_index_is_wrapped(tmp_path):
    vault = EV.TerminalEraVault(
        tmp_path / "vault", custodian=_custodian(), window=3
    )
    (tmp_path / "vault" / "index.json").write_text("{not-json")
    with pytest.raises(EV.EraVaultError):
        _ = vault.store_id
    with pytest.raises(EV.EraVaultError):
        vault.eras()


def test_terminal_vault_constructor_refuses_bad_custodian_and_window(tmp_path):
    with pytest.raises(EV.EraVaultError, match="store refused"):
        EV.TerminalEraVault(tmp_path / "vault", custodian=object())  # type: ignore[arg-type]
    with pytest.raises(EV.EraVaultError, match="store refused"):
        EV.TerminalEraVault(tmp_path / "vault", custodian=_custodian(), window=0)


def test_terminal_vault_prune_and_copy_store(tmp_path):
    custodian = _custodian()
    vault_path = tmp_path / "vault"
    vault = EV.TerminalEraVault(vault_path, custodian=custodian, window=2)
    for era in (1, 2, 3):
        vault.seal(f"era-{era}".encode(), era=era, habitat=b"h")
    assert vault.prune(3) == []
    copied = tmp_path / "copied"
    shutil.copytree(vault_path, copied)
    copied_vault = EV.TerminalEraVault(copied, custodian=custodian, window=2)
    blob = copied_vault.seal(b"scratch", era=9, habitat=b"h")
    assert copied_vault.open(blob, era=9, habitat=b"h") == b"scratch"
    assert vault.prune(10) == [1, 2, 3]
