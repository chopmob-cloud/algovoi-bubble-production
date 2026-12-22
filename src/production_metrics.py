# SPDX-License-Identifier: Apache-2.0
"""Bounded, secret-free operational metrics for the production overlays."""
from __future__ import annotations

import threading

ALLOWED_NAMES = frozenset(
    {
        "broker_refusals_total",
        "broker_rate_limit_hits_total",
        "anchor_failures_total",
        "witness_conflicts_total",
        "audit_chain_failures_total",
        "ceremony_latency_seconds",
        "audit_backlog_records",
        "clock_skew_seconds",
    }
)
_COUNTER_NAMES = frozenset(
    {
        "broker_refusals_total",
        "broker_rate_limit_hits_total",
        "anchor_failures_total",
        "witness_conflicts_total",
        "audit_chain_failures_total",
    }
)
ALLOWED_REASONS = frozenset(
    {
        "bad_auth",
        "bad_policy",
        "rate_limit",
        "anchor_failure",
        "witness_conflict",
        "head_conflict",
        "audit_chain_failure",
        "clock_skew",
        "ceremony_timeout",
    }
)
MAX_ABS_VALUE = 1_000_000_000_000


class MetricsError(ValueError):
    """Raised for an unknown metric name or unsafe label."""


def _valid_reason(reason: object) -> str:
    if type(reason) is not str or reason not in ALLOWED_REASONS:
        raise MetricsError("reason label must be an allowlisted reason token")
    return reason


class ProductionMetrics:
    """Thread-safe in-memory metrics with a bounded Prometheus text renderer.

    Only allowlisted metric names and a bounded ``reason`` label are accepted.
    Callers cannot attach secrets, key material, plaintext or arbitrary labels.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._values: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}

    @staticmethod
    def _key(name: str, reason: str | None) -> tuple[str, tuple[tuple[str, str], ...]]:
        if type(name) is not str or name not in ALLOWED_NAMES:
            raise MetricsError("unknown metric name")
        labels: tuple[tuple[str, str], ...] = ()
        if reason is not None:
            labels = (("reason", _valid_reason(reason)),)
        return name, labels

    def inc(self, name: str, amount: int = 1, *, reason: str | None = None) -> None:
        if name not in _COUNTER_NAMES:
            raise MetricsError("metric is not a counter")
        if (
            type(amount) is not int
            or isinstance(amount, bool)
            or amount < 0
            or amount > MAX_ABS_VALUE
        ):
            raise MetricsError("counter increment must be a bounded non-negative int")
        key = self._key(name, reason)
        with self._lock:
            self._values[key] = self._values.get(key, 0.0) + float(amount)

    def set_value(
        self, name: str, value: float, *, reason: str | None = None
    ) -> None:
        if name in _COUNTER_NAMES:
            raise MetricsError("counter cannot be set directly")
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or value != value
            or value in (float("inf"), float("-inf"))
            or abs(value) > MAX_ABS_VALUE
        ):
            raise MetricsError("gauge value must be a bounded finite number")
        key = self._key(name, reason)
        with self._lock:
            self._values[key] = float(value)

    def render_prometheus(self) -> str:
        lines: list[str] = []
        with self._lock:
            for (name, labels), value in sorted(self._values.items()):
                if value.is_integer():
                    rendered = str(int(value))
                else:
                    rendered = repr(float(value))
                if labels:
                    label_text = ",".join(f'{k}="{v}"' for k, v in labels)
                    lines.append(f"{name}{{{label_text}}} {rendered}")
                else:
                    lines.append(f"{name} {rendered}")
        return "\n".join(lines) + ("\n" if lines else "")
