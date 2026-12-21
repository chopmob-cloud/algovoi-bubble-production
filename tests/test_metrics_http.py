# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import http.client
import pytest

import metrics_http as MH
import production_metrics as PM


def _request(port, method="GET", path="/metrics"):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    conn.request(method, path)
    resp = conn.getresponse()
    body = resp.read()
    headers = dict(resp.getheaders())
    conn.close()
    return resp.status, headers, body


def test_metrics_http_serves_only_metrics_get_and_head():
    metrics = PM.ProductionMetrics()
    metrics.inc("broker_refusals_total", reason="bad_auth")
    server = MH.MetricsHTTPServer(metrics)
    server.start()
    try:
        host, port = server.address
        assert host == "127.0.0.1"
        status, headers, body = _request(port)
        assert status == 200
        assert headers["Content-Type"].startswith("text/plain")
        assert headers["Server"] == "bubble-metrics"
        assert 'broker_refusals_total{reason="bad_auth"} 1' in body.decode()
        assert _request(port, "HEAD")[2] == b""
        assert _request(port, "GET", "/")[0] == 404
        assert _request(port, "GET", "/metrics/extra")[0] == 404
        assert _request(port, "GET", "/metrics?" + "x" * 200)[0] == 404
        status, headers, body = _request(port, "POST")
        assert status == 405
        assert headers["Allow"] == "GET, HEAD"
        assert _request(port, "DELETE")[0] == 405
    finally:
        server.stop()


def test_metrics_http_validates_arguments_and_refuses_restart_while_running():
    with pytest.raises(ValueError):
        MH.MetricsHTTPServer(None)
    with pytest.raises(ValueError):
        MH.MetricsHTTPServer(PM.ProductionMetrics(), host="")
    with pytest.raises(ValueError):
        MH.MetricsHTTPServer(PM.ProductionMetrics(), port=-1)
    server = MH.MetricsHTTPServer(PM.ProductionMetrics())
    server.start()
    try:
        with pytest.raises(RuntimeError):
            server.start()
    finally:
        server.stop()
        server.stop()
