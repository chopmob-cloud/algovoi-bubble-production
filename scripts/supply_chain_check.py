# SPDX-License-Identifier: Apache-2.0
"""Run the Stage 5 supply-chain gate locally.

Checks that requirements.lock is exactly pinned, runs pip-audit against it,
runs detect-secrets against the baseline, and builds twice with
SOURCE_DATE_EPOCH comparing every artefact's SHA-256.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+==[A-Za-z0-9_.+-]+$")


def run(command: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True)


def check_lock() -> list[str]:
    lines = [
        line.strip()
        for line in (ROOT / "requirements.lock").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    ]
    if not lines:
        return ["requirements.lock is empty"]
    return [line for line in lines if not PIN_RE.match(line)]


def main() -> int:
    failures: list[str] = []
    unpinned = check_lock()
    if unpinned:
        failures.append("unpinned lock entries: " + ", ".join(unpinned))
    audit = run(
        [sys.executable, "-m", "pip_audit", "-r", "requirements.lock", "--strict",
         "--progress-spinner", "off"]
    )
    if audit.returncode != 0:
        failures.append("pip-audit failed: " + (audit.stdout + audit.stderr)[-1000:])
    secrets = run(
        [sys.executable, "-m", "detect_secrets", "scan", "--baseline",
         ".secrets.baseline", "src", "tests", "pyproject.toml", "README.md",
         "requirements.lock"]
    )
    if secrets.returncode != 0:
        failures.append("detect-secrets failed: " + (secrets.stdout + secrets.stderr)[-1000:])
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "")
    if not epoch.isdigit():
        failures.append("SOURCE_DATE_EPOCH must be set")
    else:
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "first"
            second = Path(tmp) / "second"
            env = dict(os.environ, SOURCE_DATE_EPOCH=epoch)
            for outdir in (first, second):
                result = run(
                    [sys.executable, str(ROOT / "scripts" / "reproducible_build.py"),
                     "--outdir", str(outdir)], env=env
                )
                if result.returncode != 0:
                    failures.append("reproducible build failed: " + result.stdout[-1000:])
            if not failures:
                names_first = sorted(p.name for p in first.iterdir())
                names_second = sorted(p.name for p in second.iterdir())
                if names_first != names_second or not names_first:
                    failures.append("rebuild produced a different artefact set")
                else:
                    for name in names_first:
                        a = hashlib.sha256((first / name).read_bytes()).hexdigest()
                        b = hashlib.sha256((second / name).read_bytes()).hexdigest()
                        if a != b:
                            failures.append(f"rebuild hash mismatch for {name}")
                        else:
                            print(f"REPRODUCIBLE {name} {a}")
    if failures:
        print(json.dumps({"ok": False, "failures": failures}, indent=2, sort_keys=True))
        return 1
    print(json.dumps({"ok": True, "failures": []}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
