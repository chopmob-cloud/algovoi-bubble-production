# SPDX-License-Identifier: Apache-2.0
"""Build deterministic wheel and sdist artefacts for the private package.

Set SOURCE_DATE_EPOCH to the release timestamp. The sdist is normalised after
setuptools writes it: member mtimes, ownership and gzip mtime are fixed so two
builds of the same tree produce the same SHA-256. The wheel hash is compared
without rewriting it.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path


class BuildError(RuntimeError):
    pass


def _epoch() -> int:
    value = os.environ.get("SOURCE_DATE_EPOCH", "")
    if not value.isdigit():
        raise BuildError("SOURCE_DATE_EPOCH must be a non-negative integer")
    return int(value)


def normalize_sdist(path: Path, epoch: int) -> None:
    raw = path.read_bytes()
    members: list[tuple[tarfile.TarInfo, bytes | None]] = []
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as source:
        for member in source.getmembers():
            data = source.extractfile(member).read() if member.isfile() else None
            members.append((member, data))
    tar_buffer = io.BytesIO()
    with tarfile.open(fileobj=tar_buffer, mode="w", format=tarfile.PAX_FORMAT) as target:
        for member, data in members:
            member.mtime = epoch
            member.uid = 0
            member.gid = 0
            member.uname = ""
            member.gname = ""
            member.pax_headers = {}
            if data is None:
                target.addfile(member)
            else:
                target.addfile(member, io.BytesIO(data))
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=epoch) as gz:
        gz.write(tar_buffer.getvalue())
    path.write_bytes(out.getvalue())


def build(outdir: Path) -> list[Path]:
    epoch = _epoch()
    outdir.mkdir(parents=True, exist_ok=True)
    command = [
        sys.executable,
        "-m",
        "build",
        "--wheel",
        "--sdist",
        "--no-isolation",
        "--outdir",
        str(outdir),
    ]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        raise BuildError("build failed: " + (result.stderr or result.stdout)[-2000:])
    artefacts = sorted(outdir.iterdir())
    for path in artefacts:
        if path.name.endswith(".tar.gz"):
            normalize_sdist(path, epoch)
    return artefacts


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="reproducible_build")
    parser.add_argument("--outdir", required=True)
    args = parser.parse_args(argv)
    try:
        artefacts = build(Path(args.outdir))
    except BuildError as exc:
        print(json_error(str(exc)))
        return 1
    for path in artefacts:
        print(f"{sha256(path)}  {path.name}")
    return 0


def json_error(message: str) -> str:
    import json

    return json.dumps({"ok": False, "error": message}, sort_keys=True)


if __name__ == "__main__":
    raise SystemExit(main())
