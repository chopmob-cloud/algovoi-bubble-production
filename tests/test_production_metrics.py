# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import pytest

import production_metrics as PM


def test_metrics_counts_and_renders_bounded_labels():
    m = PM.ProductionMetrics()
    m.inc("broker_refusals_total", reason="bad_auth")
    m.inc("broker_refusals_total", 2, reason="bad_auth")
    m.set_value("audit_backlog_records", 3)
    text = m.render_prometheus()
    assert 'broker_refusals_total{reason="bad_auth"} 3' in text
    assert "audit_backlog_records 3" in text


def test_metrics_refuses_unknown_names_and_bad_labels():
    m = PM.ProductionMetrics()
    with pytest.raises(PM.MetricsError):
        m.inc("secret_key_bytes")
    for reason in ("", "has space", "x" * 65, "a;b", "a\"b", None if False else "a\nb"):
        with pytest.raises(PM.MetricsError):
            m.inc("anchor_failures_total", reason=reason)


def test_metrics_refuses_bad_counter_and_gauge_values():
    m = PM.ProductionMetrics()
    with pytest.raises(PM.MetricsError):
        m.inc("broker_refusals_total", -1)
    with pytest.raises(PM.MetricsError):
        m.inc("broker_refusals_total", True)
    with pytest.raises(PM.MetricsError):
        m.set_value("audit_backlog_records", float("nan"))
    with pytest.raises(PM.MetricsError):
        m.set_value("audit_backlog_records", float("inf"))
    with pytest.raises(PM.MetricsError):
        m.set_value("broker_refusals_total", 1)
    with pytest.raises(PM.MetricsError):
        m.inc("broker_refusals_total", 10**20)
    with pytest.raises(PM.MetricsError):
        m.set_value("audit_backlog_records", 10**20)
    with pytest.raises(PM.MetricsError):
        m.inc("audit_backlog_records")


def test_metrics_empty_render_and_repr_no_secrets():
    m = PM.ProductionMetrics()
    assert m.render_prometheus() == ""
    m.inc("witness_conflicts_total", reason="head_conflict")
    assert "secret" not in m.render_prometheus().lower()


def test_metrics_preserve_small_gauge_precision():
    m = PM.ProductionMetrics()
    m.inc("broker_refusals_total", reason="bad_auth")
    m.set_value("clock_skew_seconds", 1234567.001)
    text = m.render_prometheus()
    assert 'broker_refusals_total{reason="bad_auth"} 1' in text
    assert "clock_skew_seconds 1234567.001" in text
