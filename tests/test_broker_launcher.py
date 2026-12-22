# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import json

import pytest

import broker_launcher as BL
import production_common as PC

BASE = {
    "BUBBLE_BROKER_KEY_FILE": "/etc/bubble-broker/broker.key",
    "BUBBLE_BROKER_STATE": "/var/lib/bubble-broker/broker-state.json",
    "BUBBLE_BROKER_AUDIT": "/var/lib/bubble-broker/audit.jsonl",
    "BUBBLE_BROKER_SOCKET": "/run/bubble-broker/broker.sock",
    "BUBBLE_BROKER_ALLOWED_UID": "983",
    "BUBBLE_BROKER_CALLERS_FILE": "/etc/bubble-broker/callers.json",
    "BUBBLE_WITNESS_ENDPOINT": "witness.example:8443",
    "BUBBLE_WITNESS_SERVER_NAME": "witness.example",
    "BUBBLE_WITNESS_CA_FILE": "/etc/bubble-broker/tls/witness-ca.pem",
    "BUBBLE_WITNESS_CERTFILE": "/etc/bubble-broker/tls/broker-client.pem",
    "BUBBLE_WITNESS_KEYFILE": "/etc/bubble-broker/tls/broker-client.key",
    "BUBBLE_WITNESS_ANCHOR_PUBLIC_FILE": "/etc/bubble-broker/tls/witness-anchor.json",
}


def test_broker_config_parse_and_defaults():
    cfg = BL.parse_config(dict(BASE))
    assert cfg.allowed_uid == 983
    assert cfg.max_request_bytes == 65536
    assert cfg.memlock is True
    assert "hidden" in repr(cfg)
    for key in BASE:
        if key == "BUBBLE_WITNESS_SERVER_NAME":
            continue
        bad = dict(BASE)
        bad[key] = ""
        with pytest.raises(BL.LauncherError):
            BL.parse_config(bad)
    bad = dict(BASE)
    bad["BUBBLE_BROKER_ALLOWED_UID"] = "-1"
    with pytest.raises(BL.LauncherError):
        BL.parse_config(bad)


def test_load_callers_round_trip_and_refuses_unsafe_entries(tmp_path):
    kp = PC.HybridKeyPair.generate()
    entry = {
        "schema": "bubble-production-callers-v1",
        "callers": [
            {
                "caller_id": "app-a",
                "classical_public_hex": kp.public.classical.hex(),
                "pqc_public_hex": kp.public.pqc.hex(),
                "operations": ["health", "sign"],
                "algorithms": ["bubble-production-hybrid-v1"],
                "key_ids": ["k1"],
            }
        ],
    }
    path = tmp_path / "callers.json"
    path.write_text(json.dumps(entry), encoding="utf-8")
    loaded = BL.load_callers(str(path))
    assert list(loaded) == ["app-a"]
    assert loaded["app-a"].operations == ("health", "sign")
    bad = dict(entry)
    bad["extra"] = 1
    path.write_text(json.dumps(bad), encoding="utf-8")
    with pytest.raises(BL.LauncherError):
        BL.load_callers(str(path))
    for mutation in (
        {"operations": {"sign": 1}},
        {"algorithms": {"a": 1}},
        {"algorithms": "a"},
    ):
        bad = json.loads(json.dumps(entry))
        bad["callers"][0].update(mutation)
        path.write_text(json.dumps(bad), encoding="utf-8")
        with pytest.raises(BL.LauncherError):
            BL.load_callers(str(path))
    with pytest.raises(BL.LauncherError):
        BL.load_callers(str(tmp_path / "missing.json"))


def test_anchor_public_loader_and_endpoint_validation(tmp_path):
    kp = PC.HybridKeyPair.generate()
    anchor = tmp_path / "anchor.json"
    anchor.write_text(
        json.dumps(
            {
                "schema": "bubble-production-anchor-public-v1",
                "classical_public_hex": kp.public.classical.hex(),
                "pqc_public_hex": kp.public.pqc.hex(),
            }
        ),
        encoding="utf-8",
    )
    loaded = BL.load_anchor_public(str(anchor))
    assert loaded.classical == kp.public.classical
    assert loaded.pqc == kp.public.pqc
    for bad_text in ("not json", json.dumps({"schema": "wrong"}), "{}"):
        anchor.write_text(bad_text, encoding="utf-8")
        with pytest.raises(BL.LauncherError):
            BL.load_anchor_public(str(anchor))
    with pytest.raises(BL.LauncherError):
        BL.load_anchor_public(str(tmp_path / "missing.json"))
    for endpoint in (
        "no-port",
        "host:0",
        "host:70000",
        ":8443",
        "host:abc",
        "host:²",
        "*:8443",
        "0.0.0.0:8443",
        "[::]:8443",
        "[0:0:0:0:0:0:0:0]:8443",
        "[::ffff:0.0.0.0]:8443",
        "host:1:2",
        "::1",
        "host :8443",
    ):
        bad = dict(BASE)
        bad["BUBBLE_WITNESS_ENDPOINT"] = endpoint
        with pytest.raises(BL.LauncherError):
            BL.parse_config(bad)
    good = dict(BASE)
    good["BUBBLE_WITNESS_ENDPOINT"] = "[::1]:8443"
    good.pop("BUBBLE_WITNESS_SERVER_NAME", None)
    cfg = BL.parse_config(good)
    assert cfg.witness_host == "::1"
    assert cfg.witness_server_name == "::1"


def test_broker_env_example_is_accepted():
    from pathlib import Path

    example = Path(__file__).resolve().parents[1] / "deploy" / "reference" / "bubble-broker.env.example"
    env = {}
    for line in example.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            key, value = line.split("=", 1)
            env[key] = value
    cfg = BL.parse_config(env)
    assert cfg.allowed_uid == 983
    assert cfg.key_file.endswith("broker.key")
