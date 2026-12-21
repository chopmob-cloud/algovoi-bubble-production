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
import sys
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
    try:
        raw = Path(path).read_bytes()
    except OSError:
        raise CeremonyLauncherError(f"{name} is unreadable") from None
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


def _write_snapshot(path: str | None, metrics: ProductionMetrics) -> None:
    if not path:
        return
    target = Path(path)
    tmp = target.with_name(target.name + ".tmp")
    try:
        tmp.write_text(metrics.render_prometheus(), encoding="utf-8", newline="\n")
        os.replace(tmp, target)
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise CeremonyLauncherError("metrics snapshot is not writable") from None


def run(
    *,
    policy_path: str,
    state_path: str,
    request_path: str,
    approvals_path: str,
    operation_path: str,
    metrics_snapshot: str | None = None,
) -> dict[str, Any]:
    coordinator, metrics = build(policy_path, state_path)
    request = _load_json_object(request_path, "request")
    approvals_raw = _load_json_object(approvals_path, "approvals")
    approvals = approvals_raw.get("approvals")
    if not isinstance(approvals, list):
        raise CeremonyLauncherError("approvals file must contain an approvals list")
    operation = _load_json_object(operation_path, "operation")
    result = coordinator.execute(request, approvals, operation=operation)
    _write_snapshot(metrics_snapshot, metrics)
    return result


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
        try:
            fd = os.open(
                args.result_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
            )
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                json.dump({"ok": True, "result": result}, handle, sort_keys=True)
                handle.write("\n")
        except OSError:
            print(json.dumps({"ok": False, "error": "result file is not writable"}, sort_keys=True))
            return 2
        print(json.dumps({"ok": True, "result_written": True}, sort_keys=True))
    else:
        print(json.dumps({"ok": True, "result_keys": sorted(result)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
