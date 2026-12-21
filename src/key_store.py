# SPDX-License-Identifier: Apache-2.0
"""Owner-only hybrid key seed store for reference deployment launchers."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat

import production_common as PC

SCHEMA = "bubble-production-key-v1"
PROJECT_ROOT = Path(__file__).resolve().parents[1]


class KeyStoreError(ValueError):
    """Raised for unsafe key-file state or malformed key material."""


def _inside_project(target: Path) -> bool:
    resolved = target.resolve()
    roots = {PROJECT_ROOT, Path.cwd().resolve()}
    return any(resolved == root or resolved.is_relative_to(root) for root in roots)


def _check_mode_and_path(path: Path) -> None:
    if path.is_symlink():
        raise KeyStoreError("key file must not be a symlink")
    if _inside_project(path):
        raise KeyStoreError("key file must not be inside the project tree")
    if not path.is_file():
        raise KeyStoreError("key file is missing")
    mode = stat.S_IMODE(path.stat().st_mode)
    if os.name == "posix" and mode & 0o077:
        raise KeyStoreError("key file must be owner-only (0600)")


def save_hybrid_keypair(keypair: PC.HybridKeyPair, path: str | os.PathLike[str]) -> None:
    if not isinstance(keypair, PC.HybridKeyPair):
        raise KeyStoreError("keypair must be a HybridKeyPair")
    target = Path(path)
    if target.is_symlink() or _inside_project(target):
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
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise KeyStoreError("short key file write")
            view = view[written:]
        os.fsync(fd)
    except OSError:
        raise KeyStoreError("cannot write key file") from None
    finally:
        os.close(fd)


def load_hybrid_keypair(path: str | os.PathLike[str]) -> PC.HybridKeyPair:
    target = Path(path)
    if target.is_symlink() or _inside_project(target):
        raise KeyStoreError("key file must be outside the project tree and not a symlink")
    try:
        fd = os.open(
            target,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
        )
    except OSError:
        raise KeyStoreError("key file is missing or unsafe") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise KeyStoreError("key file must be a regular single-link file")
        if os.name == "posix" and stat.S_IMODE(st.st_mode) & 0o077:
            raise KeyStoreError("key file must be owner-only (0600)")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > 65536:
                raise KeyStoreError("key file is too large")
            chunks.append(chunk)
        raw = b"".join(chunks)
        data = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise KeyStoreError("key file is unreadable or malformed") from None
    finally:
        os.close(fd)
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
