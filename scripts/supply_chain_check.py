# SPDX-License-Identifier: Apache-2.0
"""Run the Stage 5 supply-chain gate locally.

Checks exact dependency pins in pyproject.toml and requirements.lock, SBOM
presence and agreement with the lock, pip-audit against the lock, a
non-mutating full-tree secret scan compared with the audited baseline, and two
SOURCE_DATE_EPOCH builds with matching hashes.
"""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PIN_RE = re.compile(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)$")


def _name(value: str) -> str:
    return re.sub(r"[-_.]+", "-", value).lower()


def read_lock() -> tuple[dict[str, str], list[str]]:
    path = ROOT / "requirements.lock"
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return {}, ["requirements.lock is missing"]
    pins: dict[str, str] = {}
    errors: list[str] = []
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = PIN_RE.match(line)
        if not match:
            errors.append(f"unpinned lock entry: {line}")
            continue
        name, version = _name(match.group(1)), match.group(2)
        if name in pins:
            errors.append(f"duplicate lock entry: {name}")
        pins[name] = version
    if not pins:
        errors.append("requirements.lock has no pins")
    return pins, errors


def _requirement_pin(value: str) -> tuple[str, str] | None:
    value = value.strip()
    match = re.match(r"^([A-Za-z0-9_.-]+)(\[[^\]]+\])?==([A-Za-z0-9_.+-]+)$", value)
    if match:
        return _name(match.group(1)), match.group(3)
    return None


def check_metadata(pins: dict[str, str]) -> list[str]:
    errors: list[str] = []
    try:
        data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return ["pyproject.toml is unreadable"]
    build_requires = data.get("build-system", {}).get("requires", [])
    project_deps = data.get("project", {}).get("dependencies", [])
    if not isinstance(build_requires, list) or not build_requires:
        errors.append("pyproject build-system.requires is empty")
        build_requires = []
    if not isinstance(project_deps, list):
        errors.append("pyproject project.dependencies is not a list")
        project_deps = []
    declared: dict[str, str] = {}
    for label, values in (("build", build_requires), ("project", project_deps)):
        for value in values:
            if not isinstance(value, str):
                errors.append(f"{label} requirement is not a string")
                continue
            pinned = _requirement_pin(value)
            if pinned is None:
                errors.append(f"{label} requirement is not exact-pinned: {value}")
                continue
            name, version = pinned
            declared[name] = version
            if label == "project" and pins.get(name) != version:
                errors.append(f"lock does not pin {name}=={version} for {label}")
    for name, version in declared.items():
        if name == "setuptools":
            try:
                installed = importlib.metadata.version("setuptools")
            except importlib.metadata.PackageNotFoundError:
                errors.append("setuptools is not installed")
            else:
                if installed != version:
                    errors.append(
                        f"installed setuptools {installed} does not match pin {version}"
                    )
    return errors


def check_closure(pins: dict[str, str]) -> list[str]:
    try:
        data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return ["pyproject.toml is unreadable"]
    project_deps = data.get("project", {}).get("dependencies", [])
    if not isinstance(project_deps, list):
        return ["pyproject project.dependencies is not a list"]
    errors: list[str] = []
    seen: set[str] = set()
    queue: list[str] = []
    for value in project_deps:
        pinned = _requirement_pin(value) if isinstance(value, str) else None
        if pinned is None:
            errors.append(f"project requirement is not exact-pinned: {value}")
            continue
        queue.append(pinned[0])
    try:
        from packaging.requirements import Requirement
    except Exception:
        return errors + ["packaging is not available for dependency closure check"]
    while queue:
        name = queue.pop(0)
        if name in seen:
            continue
        seen.add(name)
        try:
            distribution = importlib.metadata.distribution(name)
        except importlib.metadata.PackageNotFoundError:
            errors.append(f"declared closure package is not installed: {name}")
            continue
        if name not in pins:
            errors.append(f"lock is missing transitive dependency: {name}")
        for raw in distribution.requires or []:
            try:
                requirement = Requirement(raw)
            except Exception:
                errors.append(f"invalid installed requirement metadata for {name}")
                continue
            if requirement.marker is not None and not requirement.marker.evaluate():
                continue
            child = _name(requirement.name)
            if requirement.extras:
                continue
            queue.append(child)
    return errors


def check_sbom(pins: dict[str, str]) -> list[str]:
    path = ROOT / "evidence" / "sbom.cdx.json"
    if not path.is_file():
        return ["evidence/sbom.cdx.json is missing"]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ["evidence/sbom.cdx.json is not valid JSON"]
    errors: list[str] = []
    if data.get("bomFormat") != "CycloneDX" or not isinstance(data.get("specVersion"), str):
        errors.append("SBOM is not CycloneDX")
    components = data.get("components")
    if not isinstance(components, list) or not components:
        return errors + ["SBOM has no components"]
    seen: dict[str, str] = {}
    for component in components:
        if not isinstance(component, dict):
            errors.append("SBOM component is not an object")
            continue
        name = component.get("name")
        version = component.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            errors.append("SBOM component is missing name/version")
            continue
        key = _name(name)
        if key in seen:
            errors.append(f"duplicate SBOM component: {key}")
        seen[key] = version
        if pins.get(key) != version:
            errors.append(f"SBOM component {key}=={version} is not pinned in lock")
    for name, version in pins.items():
        if seen.get(name) != version:
            errors.append(f"lock pin {name}=={version} is missing or stale in SBOM")
    return errors


def _tracked_paths() -> list[str]:
    result = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, capture_output=True
    )
    if result.returncode != 0:
        return []
    paths = []
    for raw in result.stdout.split(b"\0"):
        if not raw:
            continue
        rel = raw.decode("utf-8", "replace")
        if rel == ".secrets.baseline":
            continue
        if (ROOT / rel).is_file():
            paths.append(rel)
    return paths


def check_secrets() -> list[str]:
    baseline_path = ROOT / ".secrets.baseline"
    try:
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return [".secrets.baseline is missing or invalid"]
    allowed: set[tuple[str, str, str]] = set()
    for filename, items in baseline.get("results", {}).items():
        if not isinstance(items, list):
            continue
        for item in items:
            if (
                isinstance(item, dict)
                and item.get("is_secret") is False
                and isinstance(item.get("hashed_secret"), str)
                and isinstance(item.get("type"), str)
            ):
                allowed.add(
                    (filename.replace("\\", "/"), item["type"], item["hashed_secret"])
                )
    paths = _tracked_paths()
    if not paths:
        return ["no tracked files found for secret scan"]
    result = subprocess.run(
        [sys.executable, "-m", "detect_secrets", "scan", *paths],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        return ["detect-secrets failed: " + (result.stderr or result.stdout)[-1000:]]
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        return ["detect-secrets did not return JSON"]
    errors: list[str] = []
    for filename, items in payload.get("results", {}).items():
        normalised = filename.replace("\\", "/")
        for item in items:
            if not isinstance(item, dict):
                continue
            key = (
                normalised,
                str(item.get("type", "")),
                str(item.get("hashed_secret", "")),
            )
            if key not in allowed:
                errors.append(
                    f"new secret finding: {normalised}:{item.get('line_number')} "
                    f"type={item.get('type')}"
                )
    return errors


def main() -> int:
    failures: list[str] = []
    pins, errors = read_lock()
    failures.extend(errors)
    failures.extend(check_metadata(pins))
    failures.extend(check_closure(pins))
    failures.extend(check_sbom(pins))
    audit = subprocess.run(
        [sys.executable, "-m", "pip_audit", "-r", "requirements.lock", "--strict",
         "--progress-spinner", "off"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if audit.returncode != 0:
        failures.append("pip-audit failed: " + (audit.stdout + audit.stderr)[-1000:])
    failures.extend(check_secrets())
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "")
    if not epoch.isdigit():
        failures.append("SOURCE_DATE_EPOCH must be set")
    else:
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "first"
            second = Path(tmp) / "second"
            env = dict(os.environ, SOURCE_DATE_EPOCH=epoch)
            for outdir in (first, second):
                result = subprocess.run(
                    [sys.executable, str(ROOT / "scripts" / "reproducible_build.py"),
                     "--outdir", str(outdir)],
                    cwd=ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                if result.returncode != 0:
                    failures.append("reproducible build failed: " + result.stdout[-1000:])
            if not failures:
                names_first = sorted(p.name for p in first.iterdir())
                names_second = sorted(p.name for p in second.iterdir())
                if names_first != names_second or not names_first:
                    failures.append("rebuild produced a different artefact set")
                else:
                    audit = subprocess.run(
                        [sys.executable, str(ROOT / "scripts" / "artifact_audit.py"),
                         str(first)],
                        cwd=ROOT,
                        capture_output=True,
                        text=True,
                    )
                    if audit.returncode != 0:
                        failures.append(
                            "artefact audit failed: " + (audit.stdout + audit.stderr).strip()
                        )
                    else:
                        print("ARTEFACT_AUDIT ok")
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
