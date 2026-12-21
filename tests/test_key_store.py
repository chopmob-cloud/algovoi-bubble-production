# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import os
import stat

import pytest

import key_store as KS
import production_common as PC


def test_key_store_round_trip_and_owner_only(tmp_path):
    kp = PC.HybridKeyPair.generate()
    path = tmp_path / "witness.key"
    KS.save_hybrid_keypair(kp, path)
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) & 0o077 == 0
    loaded = KS.load_hybrid_keypair(path)
    assert loaded.public.classical == kp.public.classical
    assert loaded.public.pqc == kp.public.pqc
    assert "hidden" in KS.key_repr(kp)


def test_key_store_refuses_overwrite_bad_mode_symlink_and_malformed(tmp_path):
    kp = PC.HybridKeyPair.generate()
    path = tmp_path / "witness.key"
    KS.save_hybrid_keypair(kp, path)
    with pytest.raises(KS.KeyStoreError):
        KS.save_hybrid_keypair(kp, path)
    if os.name == "posix":
        path.chmod(0o644)
        with pytest.raises(KS.KeyStoreError):
            KS.load_hybrid_keypair(path)
        path.chmod(0o600)
        if os.name == "posix":
            link = tmp_path / "link.key"
            link.symlink_to(path)
            with pytest.raises(KS.KeyStoreError):
                KS.load_hybrid_keypair(link)
        hard = tmp_path / "hard.key"
        try:
            os.link(path, hard)
        except OSError:
            pass
        else:
            with pytest.raises(KS.KeyStoreError):
                KS.load_hybrid_keypair(hard)
    bad = tmp_path / "bad.key"
    bad.write_text('{"schema":"bubble-production-key-v1"}', encoding="utf-8")
    bad.chmod(0o600)
    with pytest.raises(KS.KeyStoreError):
        KS.load_hybrid_keypair(bad)
    if os.name == "posix":
        fifo = tmp_path / "fifo.key"
        os.mkfifo(fifo)
        with pytest.raises(KS.KeyStoreError):
            KS.load_hybrid_keypair(fifo)
    big = tmp_path / "big.key"
    big.write_bytes(b"x" * 70000)
    if os.name == "posix":
        big.chmod(0o600)
    with pytest.raises(KS.KeyStoreError):
        KS.load_hybrid_keypair(big)


def test_key_store_refuses_project_tree_and_bad_seeds(tmp_path, monkeypatch):
    # A file inside cwd is refused.
    kp = PC.HybridKeyPair.generate()
    inside = os.path.join(os.getcwd(), "should_not_exist_witness.key")
    try:
        with pytest.raises(KS.KeyStoreError):
            KS.save_hybrid_keypair(kp, inside)
    finally:
        if os.path.exists(inside):
            os.remove(inside)
    with pytest.raises(PC.CryptoError):
        PC.HybridKeyPair.from_private_seeds(b"short", b"\x00" * 32)
