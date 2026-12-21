# SPDX-License-Identifier: Apache-2.0
"""Audit built wheel and sdist artefacts for private and fixture leakage."""
from __future__ import annotations

import argparse
import gzip
import io
import re
import sys
import tarfile
import zipfile
from pathlib import Path

LOCAL_PATH_RE = re.compile(
    rb"(?i)(?:(?<![A-Za-z0-9])[A-Za-z]:[\\/]|/(?:c/algo|C:|home|root|tmp|opt|srv|mnt|usr|etc|var|workspace)/|"
    rb"\\\\[A-Za-z0-9_.-]+\\[A-Za-z0-9_.$-]+|file:///|~/|"
    rb"Users[\\/]+[A-Za-z0-9_.-]+|AppData)"
)
PRIVATE_KEY_RE = re.compile(
    rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----", re.IGNORECASE
)
FORBIDDEN_PARTS = (
    "tests/",
    "evidence/",
    "deploy/",
    ".secrets.baseline",
    ".git/",
)


class AuditError(RuntimeError):
    pass


def _scan(name: str, data: bytes, failures: list[str]) -> None:
    lowered = name.replace("\\", "/").lower()
    for part in FORBIDDEN_PARTS:
        if part in lowered:
            failures.append(f"forbidden path in artefact: {lowered}")
            break
    match = LOCAL_PATH_RE.search(name.encode("utf-8", "replace")) or LOCAL_PATH_RE.search(data)
    if match:
        failures.append(f"local path marker in {lowered}: {match.group(0)!r}")
    match = PRIVATE_KEY_RE.search(data)
    if match:
        failures.append(f"private key marker in {lowered}")


def _scan_text(name: str, value: object, failures: list[str]) -> None:
    if isinstance(value, str):
        _scan(name, value.encode("utf-8", "replace"), failures)
    elif isinstance(value, bytes):
        _scan(name, value, failures)


def _scan_gzip_header(name: str, raw: bytes, failures: list[str]) -> None:
    if len(raw) < 10 or raw[:2] != b"\x1f\x8b":
        failures.append(f"{name}: not valid gzip")
        return
    flags = raw[3]
    index = 10
    if flags & 0x04 and index + 2 <= len(raw):
        length = int.from_bytes(raw[index:index + 2], "little")
        index += 2
        _scan_text(f"{name}-extra", raw[index:index + length], failures)
        index += length
    for bit, label in ((0x08, "filename"), (0x10, "comment")):
        if flags & bit and index < len(raw):
            end = raw.find(b"\0", index)
            if end < 0:
                end = len(raw)
            _scan_text(f"{name}-{label}", raw[index:end], failures)
            index = end + 1
    if flags & 0x02 and index + 2 <= len(raw):
        _scan_text(f"{name}-crc16", raw[index:index + 2], failures)


def audit(directory: Path) -> list[str]:
    failures: list[str] = []
    wheels = sorted(directory.glob("*.whl"))
    sdists = sorted(directory.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        return ["expected exactly one wheel and one sdist"]
    with zipfile.ZipFile(wheels[0]) as archive:
        names = archive.namelist()
        if not names:
            failures.append("wheel is empty")
        _scan_text("wheel-comment", archive.comment, failures)
        for info in archive.infolist():
            _scan("wheel-member:" + info.filename, b"", failures)
            _scan_text("wheel-member-comment:" + info.filename, info.comment, failures)
            _scan_text("wheel-member-extra:" + info.filename, info.extra, failures)
            if info.filename.endswith("/"):
                continue
            _scan_text("wheel-member:" + info.filename, archive.read(info.filename), failures)
    with tarfile.open(sdists[0], "r:gz") as archive:
        members = archive.getmembers()
        if not members:
            failures.append("sdist is empty")
        for member in members:
            _scan("sdist-member-name:" + member.name, b"", failures)
            _scan_text("sdist-member-link:" + member.name, member.linkname, failures)
            _scan_text("sdist-member-uname:" + member.name, member.uname, failures)
            _scan_text("sdist-member-gname:" + member.name, member.gname, failures)
            for key, value in member.pax_headers.items():
                _scan_text(f"sdist-pax-{key}:{member.name}", value, failures)
            if member.isfile():
                extracted = archive.extractfile(member)
                if extracted is None:
                    failures.append(f"unreadable sdist member: {member.name}")
                else:
                    _scan(member.name, extracted.read(), failures)
    # Scan the raw decompressed sdist tar headers and payload too, so PAX/GNU
    # metadata or any member not requested above cannot hide a marker.
    raw = sdists[0].read_bytes()
    _scan_gzip_header("sdist-gzip-header", raw, failures)
    try:
        uncompressed = gzip.decompress(raw)
    except OSError:
        failures.append("sdist is not valid gzip")
    else:
        _scan_text("sdist-raw-tar", uncompressed, failures)
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="artifact_audit")
    parser.add_argument("directory")
    args = parser.parse_args(argv)
    failures = audit(Path(args.directory))
    if failures:
        for failure in failures:
            print(failure, file=sys.stderr)
        return 1
    print("ARTEFACT_AUDIT ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
