# SPDX-License-Identifier: Apache-2.0
"""Owner-only hybrid key seed store for reference deployment launchers."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat

import production_common as PC

SCHEMA = "bubble-production-key-v1"


class KeyStoreError(ValueError):
    """Raised for unsafe key-file state or malformed key material."""


def _check_mode_and_path(path: Path) -> None:
    if path.is_symlink():
        raise KeyStoreError("key file must not be a symlink")
    if not path.is_file():
        raise KeyStoreError("key file is missing")
    mode = stat.S_IMODE(path.stat().st_mode)
    if os.name == "posix" and mode & 0o077:
        raise KeyStoreError("key file must be owner-only (0600)")
    if path.resolve().is_relative_to(Path.cwd().resolve()):
        raise KeyStoreError("key file must not be inside the project tree")


def save_hybrid_keypair(keypair: PC.HybridKeyPair, path: str | os.PathLike[str]) -> None:
    if not isinstance(keypair, PC.HybridKeyPair):
        raise KeyStoreError("keypair must be a HybridKeyPair")
    target = Path(path)
    if target.is_symlink() or target.resolve().is_relative_to(Path.cwd().resolve()):
        raise KeyStoreError("key file must be outside the project tree and not a symlink")
    if target.exists():
        raise KeyStoreError("refusing to overwrite existing key file")
    payload = {
        "schema": SCHEMA,
        "classical_seed": keypair._classical.private_bytes_raw().hex(),
        "pqc_seed": keypair._pqc.private_bytes_raw().hex(),
    }
    data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    try:
        fd = os.open(
            target,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
    except OSError:
        raise KeyStoreError("cannot create owner-only key file") from None
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def load_hybrid_keypair(path: str | os.PathLike[str]) -> PC.HybridKeyPair:
    target = Path(path)
    _check_mode_and_path(target)
    try:
        raw = target.read_bytes()
        data = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise KeyStoreError("key file is unreadable or malformed") from None
    if not isinstance(data, dict) or set(data) != {
        "schema",
        "classical_seed",
        "pqc_seed",
    }:
        raise KeyStoreError("key file has unexpected fields")
    if data.get("schema") != SCHEMA:
        raise KeyStoreError("key file schema is not supported")
    try:
        classical = bytes.fromhex(data["classical_seed"])
        pqc = bytes.fromhex(data["pqc_seed"])
    except (TypeError, ValueError):
        raise KeyStoreError("key seeds must be hex") from None
    if len(classical) != 32 or len(pqc) != 32:
        raise KeyStoreError("key seeds must be 32 bytes each")
    return PC.HybridKeyPair.from_private_seeds(classical, pqc)


def key_repr(keypair: PC.HybridKeyPair) -> str:
    return "<hybrid key pair: private material hidden>"
