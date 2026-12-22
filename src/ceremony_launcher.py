# SPDX-License-Identifier: Apache-2.0
"""One-shot operator entrypoint for the Phase 3 ceremony coordinator.

Reads a policy, request, approvals and operation from JSON files, runs one
ceremony execution through ``CeremonyCoordinator``, writes the result to
stdout and optionally writes a Prometheus text snapshot for the local node
exporter. Failures are reported as a single JSON error without echoing
secrets or stack traces.
"""
from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

import ceremony as CE
from production_common import HybridPublicKey
from production_metrics import ProductionMetrics

MAX_INPUT_BYTES = 1_048_576
_POLICY_KEYS = frozenset(
    {"k", "n", "domain_keys", "allowed_actions", "max_clock_skew", "max_era"}
)


class CeremonyLauncherError(ValueError):
    """Raised when the launcher configuration or input files are invalid."""


def _load_json_object(path: str, name: str) -> dict[str, Any]:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        raise CeremonyLauncherError(f"{name} is unreadable") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise CeremonyLauncherError(f"{name} must be a regular file")
        if info.st_size > MAX_INPUT_BYTES:
            raise CeremonyLauncherError(f"{name} is too large")
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_INPUT_BYTES:
            chunk = os.read(fd, min(65536, MAX_INPUT_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
    except OSError:
        raise CeremonyLauncherError(f"{name} is unreadable") from None
    finally:
        os.close(fd)
    if len(raw) > MAX_INPUT_BYTES:
        raise CeremonyLauncherError(f"{name} is too large")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise CeremonyLauncherError(f"{name} is not JSON") from None
    if not isinstance(value, dict):
        raise CeremonyLauncherError(f"{name} must be a JSON object")
    return value


def load_policy(path: str) -> CE.CeremonyPolicy:
    raw = _load_json_object(path, "policy")
    if not set(raw) <= _POLICY_KEYS:
        raise CeremonyLauncherError("policy contains unknown fields")
    for key in ("k", "n", "domain_keys", "allowed_actions"):
        if key not in raw:
            raise CeremonyLauncherError("policy is missing required fields")
    domain_keys_raw = raw["domain_keys"]
    if not isinstance(domain_keys_raw, dict):
        raise CeremonyLauncherError("policy domain_keys must be an object")
    domain_keys: dict[str, HybridPublicKey] = {}
    for domain, value in domain_keys_raw.items():
        if not isinstance(domain, str):
            raise CeremonyLauncherError("policy domain names must be strings")
        try:
            domain_keys[domain] = HybridPublicKey.from_dict(value)
        except Exception:
            raise CeremonyLauncherError("policy domain key is invalid") from None
    actions = raw["allowed_actions"]
    if not isinstance(actions, list) or not all(isinstance(a, str) for a in actions):
        raise CeremonyLauncherError("policy allowed_actions must be a list of strings")
    kwargs: dict[str, Any] = {
        "k": raw["k"],
        "n": raw["n"],
        "domain_keys": domain_keys,
        "allowed_actions": tuple(actions),
    }
    if "max_clock_skew" in raw:
        kwargs["max_clock_skew"] = raw["max_clock_skew"]
    if "max_era" in raw:
        kwargs["max_era"] = raw["max_era"]
    try:
        return CE.CeremonyPolicy(**kwargs)
    except CE.CeremonyError as exc:
        raise CeremonyLauncherError(str(exc)) from None


def build(
    policy_path: str,
    state_path: str,
    *,
    metrics: ProductionMetrics | None = None,
) -> tuple[CE.CeremonyCoordinator, ProductionMetrics]:
    if metrics is None:
        metrics = ProductionMetrics()
    if not isinstance(metrics, ProductionMetrics):
        raise CeremonyLauncherError("metrics must be a ProductionMetrics")
    coordinator = CE.CeremonyCoordinator(
        load_policy(policy_path), state_path, metrics=metrics
    )
    return coordinator, metrics


def _resolved_destination(path: str) -> str:
    absolute = os.path.abspath(path)
    parent = os.path.realpath(os.path.dirname(absolute))
    return os.path.join(parent, os.path.basename(absolute))


def _prepare_snapshot(path: str | None) -> tuple[int, str, str] | None:
    if not path:
        return None
    target = Path(path)
    try:
        info = os.lstat(target)
    except FileNotFoundError:
        pass
    except OSError:
        raise CeremonyLauncherError("metrics snapshot is not writable") from None
    else:
        if not stat.S_ISREG(info.st_mode):
            raise CeremonyLauncherError("metrics snapshot is not writable")
    try:
        fd, tmp = tempfile.mkstemp(
            dir=str(target.parent), prefix="." + target.name + ".", suffix=".tmp"
        )
    except OSError:
        raise CeremonyLauncherError("metrics snapshot is not writable") from None
    return fd, tmp, str(target)


def _write_snapshot(prepared: tuple[int, str, str] | None, metrics: ProductionMetrics) -> None:
    if prepared is None:
        return
    fd, tmp, target = prepared
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(metrics.render_prometheus())
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
        from production_common import fsync_directory

        fsync_directory(Path(target).parent)
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise CeremonyLauncherError("metrics snapshot is not writable") from None


def _discard_snapshot(prepared: tuple[int, str, str] | None) -> None:
    if prepared is None:
        return
    fd, tmp, _ = prepared
    try:
        os.close(fd)
    except OSError:
        pass
    try:
        os.unlink(tmp)
    except OSError:
        pass


def run(
    *,
    policy_path: str,
    state_path: str,
    request_path: str,
    approvals_path: str,
    operation_path: str,
    metrics_snapshot: str | None = None,
    result_file: str | None = None,
) -> dict[str, Any]:
    coordinator, metrics = build(policy_path, state_path)
    request = _load_json_object(request_path, "request")
    approvals_raw = _load_json_object(approvals_path, "approvals")
    approvals = approvals_raw.get("approvals")
    if not isinstance(approvals, list):
        raise CeremonyLauncherError("approvals file must contain an approvals list")
    operation = _load_json_object(operation_path, "operation")
    result_fd = None
    result_target = result_file or ""
    if (
        result_target
        and metrics_snapshot
        and _resolved_destination(result_target)
        == _resolved_destination(metrics_snapshot)
    ):
        raise CeremonyLauncherError("result and snapshot destinations must differ")
    if result_target:
        try:
            result_fd = os.open(
                result_target,
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
        except OSError:
            raise CeremonyLauncherError("result file is not writable") from None
    prepared = None
    result_written = False
    try:
        prepared = _prepare_snapshot(metrics_snapshot)
        result = coordinator.execute(request, approvals, operation=operation)
        if result_fd is not None:
            try:
                with os.fdopen(result_fd, "w", encoding="utf-8", newline="\n") as handle:
                    json.dump({"ok": True, "result": result}, handle, sort_keys=True)
                    handle.write("\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                result_fd = None
                result_written = True
            except OSError:
                raise CeremonyLauncherError("result file is not writable") from None
        _write_snapshot(prepared, metrics)
        prepared = None
        return result
    except Exception:
        _discard_snapshot(prepared)
        if result_fd is not None:
            try:
                os.close(result_fd)
            except OSError:
                pass
        if result_fd is not None or not result_written:
            try:
                os.unlink(result_target)
            except (OSError, TypeError):
                pass
        raise


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ceremony_launcher")
    parser.add_argument("--policy", required=True)
    parser.add_argument("--state", required=True)
    parser.add_argument("--request", required=True)
    parser.add_argument("--approvals", required=True)
    parser.add_argument("--operation", required=True)
    parser.add_argument("--metrics-snapshot", default="")
    parser.add_argument("--result-file", default="")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        result = run(
            policy_path=args.policy,
            state_path=args.state,
            request_path=args.request,
            approvals_path=args.approvals,
            operation_path=args.operation,
            metrics_snapshot=args.metrics_snapshot or None,
            result_file=args.result_file or None,
        )
    except CE.CeremonyError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        return 1
    except CeremonyLauncherError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        return 2
    except Exception:
        print(json.dumps({"ok": False, "error": "ceremony execution failed"}, sort_keys=True))
        return 3
    if args.result_file:
        print(json.dumps({"ok": True, "result_written": True}, sort_keys=True))
    else:
        print(json.dumps({"ok": True, "result_keys": sorted(result)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
