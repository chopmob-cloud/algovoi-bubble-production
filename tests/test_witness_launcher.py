# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import pytest

import witness_launcher as WL

BASE = {
    "BUBBLE_WITNESS_KEY_FILE": "/etc/bubble-witness/witness.key",
    "BUBBLE_WITNESS_STATE_PATH": "/var/lib/bubble-witness/witness.json",
    "BUBBLE_WITNESS_HOST": "witness-host",
    "BUBBLE_WITNESS_BROKER_HOST": "broker-host",
    "BUBBLE_WITNESS_BIND_HOST": "0.0.0.0",
    "BUBBLE_WITNESS_PORT": "8443",
    "BUBBLE_WITNESS_CERTFILE": "/etc/bubble-witness/tls/server.pem",
    "BUBBLE_WITNESS_KEYFILE": "/etc/bubble-witness/tls/server.key",
    "BUBBLE_WITNESS_CLIENT_CA_FILE": "/etc/bubble-witness/tls/client-ca.pem",
    "BUBBLE_WITNESS_ALLOWED_CALLERS": "app-a, app-b",
    "BUBBLE_WITNESS_STREAM_GRANTS": "app-a:broker-audit, app-b:broker-audit",
}


def test_parse_config_parses_callers_and_defaults():
    cfg = WL.parse_config(dict(BASE))
    assert cfg.port == 8443
    assert cfg.allowed_callers == ("app-a", "app-b")
    assert cfg.request_timeout == 5.0
    assert cfg.max_connections == 16
    assert cfg.memlock is True
    assert "hidden" in repr(cfg)


def test_parse_config_refuses_missing_and_bad_values():
    for key in BASE:
        bad = dict(BASE)
        bad[key] = ""
        with pytest.raises(WL.LauncherError):
            WL.parse_config(bad)
    bad = dict(BASE)
    bad["BUBBLE_WITNESS_PORT"] = "not-a-port"
    with pytest.raises(WL.LauncherError):
        WL.parse_config(bad)
    bad = dict(BASE)
    bad["BUBBLE_WITNESS_ALLOWED_CALLERS"] = " , "
    with pytest.raises(WL.LauncherError):
        WL.parse_config(bad)
    with pytest.raises(WL.LauncherError):
        WL.parse_config([])


def test_example_env_is_accepted_by_launcher():
    from pathlib import Path

    example = Path(__file__).resolve().parents[1] / "deploy" / "witness" / "witness.env.example"
    env = {}
    for line in example.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            key, value = line.split("=", 1)
            env[key] = value
    cfg = WL.parse_config(env)
    assert cfg.port == 8443
    assert cfg.key_file.endswith("witness.key")
    assert cfg.allowed_callers


def test_main_stops_metrics_exporter_when_server_start_fails(monkeypatch):
    env = dict(BASE)
    env["BUBBLE_WITNESS_MEMLOCK"] = "0"
    env["BUBBLE_WITNESS_METRICS_HOST"] = "127.0.0.1"
    env["BUBBLE_WITNESS_METRICS_PORT"] = "9102"
    stopped = {"metrics": False}

    class FakeMetrics:
        def __init__(self, *args, **kwargs):
            pass

        def start(self):
            pass

        def stop(self):
            stopped["metrics"] = True

    class FakeServer:
        metrics = object()

        def start(self):
            raise RuntimeError("bind failed")

        def stop(self):
            pass

    import metrics_http

    monkeypatch.setattr(WL, "build", lambda config: FakeServer())
    monkeypatch.setattr(metrics_http, "MetricsHTTPServer", FakeMetrics)
    assert WL.main(env) == 3
    assert stopped["metrics"] is True


def test_lock_memory_refuses_on_posix_failure(monkeypatch):
    if WL.os.name != "posix":
        pytest.skip("POSIX-only lock check")
    import ctypes

    monkeypatch.setattr(ctypes, "CDLL", lambda *a, **k: (_ for _ in ()).throw(OSError()))
    with pytest.raises(WL.LauncherError):
        WL.lock_memory()
