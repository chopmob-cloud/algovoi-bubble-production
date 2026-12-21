# SPDX-License-Identifier: Apache-2.0
"""Audit built wheel and sdist artefacts for private and fixture leakage."""
from __future__ import annotations

import argparse
import re
import sys
import tarfile
import zipfile
from pathlib import Path

LOCAL_PATH_RE = re.compile(rb"(?:C:[\\/]|/c/algo|/C:/|AppData|Users[\\/]+[A-Za-z0-9_.-]+)")
PRIVATE_KEY_RE = re.compile(
    rb"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
)
FORBIDDEN_PARTS = ("tests/", "evidence/", "deploy/", ".secrets.baseline", ".git/")


class AuditError(RuntimeError):
    pass


def _scan(name: str, data: bytes, failures: list[str]) -> None:
    lowered = name.replace("\\", "/")
    for part in FORBIDDEN_PARTS:
        if part in lowered:
            failures.append(f"forbidden path in artefact: {lowered}")
            break
    match = LOCAL_PATH_RE.search(data)
    if match:
        failures.append(f"local path marker in {lowered}: {match.group(0)!r}")
    match = PRIVATE_KEY_RE.search(data)
    if match:
        failures.append(f"private key marker in {lowered}")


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
        for name in names:
            if name.endswith("/"):
                continue
            _scan(name, archive.read(name), failures)
    with tarfile.open(sdists[0], "r:gz") as archive:
        members = archive.getmembers()
        if not members:
            failures.append("sdist is empty")
        for member in members:
            if not member.isfile():
                continue
            extracted = archive.extractfile(member)
            if extracted is None:
                failures.append(f"unreadable sdist member: {member.name}")
                continue
            _scan(member.name, extracted.read(), failures)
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
