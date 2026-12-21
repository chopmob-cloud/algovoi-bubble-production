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
}


def test_broker_config_parse_and_defaults():
    cfg = BL.parse_config(dict(BASE))
    assert cfg.allowed_uid == 983
    assert cfg.max_request_bytes == 65536
    assert cfg.memlock is True
    assert "hidden" in repr(cfg)
    for key in BASE:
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
    with pytest.raises(BL.LauncherError):
        BL.load_callers(str(tmp_path / "missing.json"))
