# SPDX-License-Identifier: Apache-2.0
import copy
import json

import pytest

import production_profile as PP


def _share(
    share_id,
    custodian_id,
    domain,
    host,
    provider,
    unlock_factor_id,
    salt_byte,
    nonce_byte,
):
    return {
        "share_id": share_id,
        "custodian_id": custodian_id,
        "domain": domain,
        "host": host,
        "provider": provider,
        "unlock_factor_id": unlock_factor_id,
        "envelope": {
            "version": 1,
            "kdf": "argon2id",
            "kdf_floor": 19,
            "kdf_ceiling": 21,
            "salt": f"{salt_byte:02x}" * 32,
            "nonce": f"{nonce_byte:02x}" * 12,
        },
    }


def _valid_profile():
    return {
        "schema": PP.PROFILE_SCHEMA,
        "version": 1,
        "threshold": {"k": 3, "n": 3, "min_domains": 3},
        "providers": [
            {
                "id": f"p{i}",
                "kind": "remote_worker",
                "sandbox_only": False,
                "in_process": False,
                "hardware": False,
                "hardware_verifier": None,
            }
            for i in (1, 2, 3)
        ],
        "broker": {
            "endpoint": "unix:///run/bubble/broker.sock",
            "transport": "unix",
            "authentication": "peer_credentials",
            "caller_allowlist": ["app-a", "app-b"],
            "pinned_key_fingerprint": "ab" * 32,
            "host": "h-broker",
            "envelopes_held": 0,
            "unlock_factors_held": 0,
        },
        "audit": {
            "sink": "https://audit.example/sink",
            "reachable": True,
            "append_only": True,
            "signed": True,
        },
        "anchor": {
            "endpoint": "tls://anchor.example:8443",
            "host": "h-anchor",
            "reachable": True,
            "independent_host": True,
            "key_id": "anchor-1",
        },
        "files": [
            {
                "path": "/etc/bubble/key",
                "mode": "0600",
                "private_material": True,
            }
        ],
        "deployment": {
            "mode": "production",
            "platform": "linux",
            "project_root": "/srv/bubble/app",
        },
        "optional_controls": [],
    }


def _valid_topology():
    return {
        "schema": PP.TOPOLOGY_SCHEMA,
        "version": 1,
        "domain_aliases": {},
        "shares": [
            _share("s1", "c1", "d1", "h1", "p1", "u1", 0x11, 0xA1),
            _share("s2", "c2", "d2", "h2", "p2", "u2", 0x22, 0xA2),
            _share("s3", "c3", "d3", "h3", "p3", "u3", 0x33, 0xA3),
        ],
    }


def _report(profile=None, topology=None):
    return PP.validate_production_profile(
        _valid_profile() if profile is None else profile,
        _valid_topology() if topology is None else topology,
    )


def test_valid_profile_passes_and_assertion_is_silent():
    report = _report()
    assert report.ok is True
    assert report.refusals == ()
    PP.assert_production_ready(
        _valid_profile(), _valid_topology()
    )


def test_unknown_fields_and_bounds_are_refused():
    for mutate in [
        lambda p: p.__setitem__("unexpected", 1),
        lambda p: p.__setitem__("schema", "wrong"),
        lambda p: p.__setitem__("version", True),
        lambda p: p["threshold"].__setitem__("extra", 1),
        lambda p: p["threshold"].__setitem__("k", 0),
        lambda p: p["threshold"].__setitem__("k", 4),
        lambda p: p["threshold"].__setitem__("n", 65),
        lambda p: p["threshold"].__setitem__("k", True),
        lambda p: p["broker"].__setitem__("caller_allowlist", ["x" * 65]),
        lambda p: p["broker"].__setitem__("extra", "x"),
        lambda p: p.__setitem__("providers", []),
    ]:
        profile = _valid_profile()
        mutate(profile)
        with pytest.raises(PP.ProductionPolicyError):
            PP.validate_production_profile(profile, _valid_topology())

    topology = _valid_topology()
    topology["shares"][0]["envelope"]["salt"] = "AA" * 32
    with pytest.raises(PP.ProductionPolicyError):
        PP.validate_production_profile(_valid_profile(), topology)


def test_threshold_share_count_and_min_domains_refusals():
    profile = _valid_profile()
    profile["threshold"]["n"] = 4
    report = _report(profile=profile)
    assert report.ok is False
    assert "share_count_mismatch" in report.refusals

    profile = _valid_profile()
    profile["threshold"]["min_domains"] = 2
    report = _report(profile=profile)
    assert report.ok is False
    assert "min_domains_below_threshold" in report.refusals


def test_alias_folding_can_lower_effective_domains_and_refuse():
    topology = _valid_topology()
    topology["domain_aliases"] = {"d1-alias": "d1"}
    topology["shares"][1] = _share(
        "s2", "c2", "d1-alias", "h1", "p2", "u2", 0x22, 0xA2
    )
    topology["shares"][2] = _share(
        "s3", "c3", "d2", "h2", "p3", "u3", 0x33, 0xA3
    )
    report = _report(topology=topology)
    assert report.ok is False
    assert "insufficient_domains:2<3" in report.refusals
    assert "insufficient_hosts:2<3" in report.refusals


def test_alias_collisions_and_chains_are_refused():
    topology = _valid_topology()
    topology["domain_aliases"] = {"d1": "d1"}
    report = _report(topology=topology)
    assert "self_domain_alias:d1" in report.refusals

    topology = _valid_topology()
    topology["domain_aliases"] = {"a1": "a2", "a2": "d1"}
    report = _report(topology=topology)
    assert "chained_domain_alias:a1" in report.refusals


def test_colocation_refusals():
    topology = _valid_topology()
    topology["shares"][1] = _share(
        "s2", "c2", "d2", "h1", "p2", "u2", 0x22, 0xA2
    )
    report = _report(topology=topology)
    assert "host_shared_between_domains:h1" in report.refusals

    profile = _valid_profile()
    profile["threshold"]["k"] = 2
    profile["threshold"]["min_domains"] = 2
    topology = _valid_topology()
    topology["shares"][2] = _share(
        "s3", "c3", "d1", "h1", "p3", "u3", 0x33, 0xA3
    )
    report = _report(profile=profile, topology=topology)
    assert "host_holds_k_envelopes:h1" in report.refusals
    assert "host_holds_k_unlock_factors:h1" in report.refusals

    topology = _valid_topology()
    topology["shares"][2] = _share(
        "s3", "c3", "d1", "h2", "p3", "u3", 0x33, 0xA3
    )
    report = _report(topology=topology)
    assert "domain_spans_hosts:d1" in report.refusals


def test_envelope_bounds_and_unique_salts_nonces():
    topology = _valid_topology()
    topology["shares"][1]["envelope"]["salt"] = topology["shares"][0]["envelope"]["salt"]
    report = _report(topology=topology)
    assert "duplicate_salt:s2" in report.refusals

    topology = _valid_topology()
    topology["shares"][1]["envelope"]["nonce"] = topology["shares"][0]["envelope"]["nonce"]
    report = _report(topology=topology)
    assert "duplicate_nonce:s2" in report.refusals

    for mutate in [
        lambda t: t["shares"][0]["envelope"].__setitem__("version", 0),
        lambda t: t["shares"][0]["envelope"].__setitem__("kdf", "md5"),
        lambda t: t["shares"][0]["envelope"].__setitem__("kdf_floor", 22),
        lambda t: t["shares"][0]["envelope"].__setitem__("kdf_ceiling", 10_000_001),
        lambda t: t["shares"][0]["envelope"].__setitem__("salt", "11" * 31),
        lambda t: t["shares"][0]["envelope"].__setitem__("nonce", "a1" * 11),
    ]:
        topology = _valid_topology()
        mutate(topology)
        with pytest.raises(PP.ProductionPolicyError):
            PP.validate_production_profile(_valid_profile(), topology)


def test_unknown_provider_is_refused():
    topology = _valid_topology()
    topology["shares"][0]["provider"] = "p9"
    assert "unknown_provider:p9" in _report(topology=topology).refusals


def test_endpoint_schemes_and_local_broker_variants_are_restricted():
    profile = _valid_profile()
    profile["audit"]["sink"] = "http://audit.example/sink"
    assert "audit_sink_insecure" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["anchor"]["endpoint"] = "http://anchor.example:8443"
    assert "anchor_endpoint_insecure" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["broker"]["endpoint"] = "unix://run/broker.sock"
    assert "broker_endpoint_invalid" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["broker"].update(
        {
            "endpoint": "tls:///",
            "transport": "tls",
            "authentication": "mtls",
        }
    )
    assert "broker_endpoint_invalid" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["providers"][0]["kind"] = "local_broker"
    assert "local_broker_client:p1" in _report(profile=profile).refusals


def test_provider_policy_refusals_and_hardware_verifier():
    profile = _valid_profile()
    profile["providers"][0]["sandbox_only"] = True
    assert "sandbox_provider:p1" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["providers"][0]["kind"] = "local_broker_client"
    assert "local_broker_client:p1" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["providers"][0]["in_process"] = True
    assert "in_process_provider:p1" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["providers"][0]["hardware"] = True
    assert "hardware_without_verifier:p1" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["providers"][0]["hardware"] = True
    profile["providers"][0]["hardware_verifier"] = "p1"
    assert "hardware_verifier_not_independent:p1" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["providers"][0]["hardware"] = True
    profile["providers"][0]["hardware_verifier"] = "attestor-1"
    report = _report(profile=profile)
    assert report.ok is True

    profile = _valid_profile()
    profile["providers"][0]["hardware_verifier"] = "attestor-without-hardware"
    with pytest.raises(PP.ProductionPolicyError):
        PP.validate_production_profile(profile, _valid_topology())


def test_broker_transport_authentication_allowlist_and_pin():
    profile = _valid_profile()
    profile["broker"]["transport"] = "tcp"
    assert "unsupported_transport" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["broker"]["authentication"] = "none"
    assert "broker_unauthenticated" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["broker"]["endpoint"] = "tls://broker.example:8443"
    assert "broker_endpoint_transport_mismatch" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["broker"]["caller_allowlist"] = []
    assert "empty_caller_allowlist" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["broker"]["caller_allowlist"] = ["app-a", "app-a"]
    assert "duplicate_caller:app-a" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["broker"]["pinned_key_fingerprint"] = ""
    assert "unpinned_broker_key" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["broker"]["envelopes_held"] = 3
    assert "broker_holds_k_envelopes:3" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["broker"]["unlock_factors_held"] = 4
    assert "broker_holds_k_unlock_factors:4" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["broker"]["host"] = "h1"
    assert "broker_on_custodian_host:h1" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["broker"].update(
        {
            "endpoint": "tls://broker.example:8443",
            "transport": "tls",
            "authentication": "mtls",
        }
    )
    assert _report(profile=profile).ok is True


def test_audit_and_anchor_preflight_and_independence():
    profile = _valid_profile()
    profile["audit"]["sink"] = ""
    assert "audit_sink_missing" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["audit"]["reachable"] = False
    assert "audit_unreachable" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["audit"]["append_only"] = False
    assert "audit_not_append_only" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["audit"]["signed"] = False
    assert "audit_not_signed" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["anchor"]["endpoint"] = ""
    assert "anchor_endpoint_missing" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["anchor"]["reachable"] = False
    assert "anchor_unreachable" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["anchor"]["independent_host"] = False
    assert "anchor_not_independent" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["anchor"]["key_id"] = ""
    assert "anchor_key_missing" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["anchor"]["host"] = "h1"
    assert "anchor_on_custodian_host:h1" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["anchor"]["host"] = "h-broker"
    assert "anchor_on_broker_host:h-broker" in _report(profile=profile).refusals


def test_private_file_mode_and_project_tree_refusals():
    profile = _valid_profile()
    profile["files"][0]["mode"] = "0640"
    assert "private_file_permissions:/etc/bubble/key" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["files"][0]["mode"] = "0666"
    assert "private_file_permissions:/etc/bubble/key" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["files"][0]["path"] = "/srv/bubble/app/keys/key.pem"
    assert (
        "private_file_in_project_tree:/srv/bubble/app/keys/key.pem"
        in _report(profile=profile).refusals
    )

    profile = _valid_profile()
    profile["files"].append(
        {
            "path": "/etc/bubble/readme",
            "mode": "0644",
            "private_material": False,
        }
    )
    assert _report(profile=profile).ok is True

    for bad_path in ["relative/key", "/etc/../key", "/etc//key"]:
        profile = _valid_profile()
        profile["files"][0]["path"] = bad_path
        with pytest.raises(PP.ProductionPolicyError):
            PP.validate_production_profile(profile, _valid_topology())

    profile = _valid_profile()
    profile["files"].append(copy.deepcopy(profile["files"][0]))
    with pytest.raises(PP.ProductionPolicyError):
        PP.validate_production_profile(profile, _valid_topology())


def test_provider_concentration_and_malformed_mode_are_refused():
    topology = _valid_topology()
    for share in topology["shares"]:
        share["provider"] = "p1"
    report = _report(topology=topology)
    assert report.ok is False
    assert "provider_holds_k_envelopes:p1" in report.refusals
    assert "provider_holds_k_unlock_factors:p1" in report.refusals

    profile = _valid_profile()
    profile["threshold"]["k"] = 2
    profile["threshold"]["min_domains"] = 2
    topology = _valid_topology()
    topology["shares"][0]["provider"] = "p1"
    topology["shares"][1]["provider"] = "p1"
    report = _report(profile=profile, topology=topology)
    assert "provider_holds_k_envelopes:p1" in report.refusals

    for bad_mode in ([], {}, ["production"]):
        profile = _valid_profile()
        profile["deployment"]["mode"] = bad_mode
        with pytest.raises(PP.ProductionPolicyError):
            PP.validate_production_profile(profile, _valid_topology())


def test_anchor_key_and_endpoint_shapes_are_validated():
    for bad_key in ("   ", "\n", "a\x00b", "x" * 65):
        profile = _valid_profile()
        profile["anchor"]["key_id"] = bad_key
        with pytest.raises(PP.ProductionPolicyError):
            PP.validate_production_profile(profile, _valid_topology())

    for bad_endpoint in ("tls://", "https://", "tls:///", "https:///path"):
        profile = _valid_profile()
        profile["anchor"]["endpoint"] = bad_endpoint
        report = _report(profile=profile)
        assert "anchor_endpoint_invalid" in report.refusals

    for bad_sink in ("https://", "tls://", "https:///path", "unix://relative", "unix:///"):
        profile = _valid_profile()
        profile["audit"]["sink"] = bad_sink
        report = _report(profile=profile)
        assert "audit_sink_invalid" in report.refusals

    profile = _valid_profile()
    profile["audit"]["sink"] = "unix:///run/audit.sock"
    assert _report(profile=profile).ok is True


def test_deployment_mode_and_platform_and_diagnostic_never_passes():
    profile = _valid_profile()
    profile["deployment"]["mode"] = "read_only_diagnostic"
    report = _report(profile=profile)
    assert report.ok is False
    assert "diagnostic_only" in report.refusals

    profile = _valid_profile()
    profile["deployment"]["platform"] = "windows"
    assert "unsupported_platform" in _report(profile=profile).refusals

    profile = _valid_profile()
    profile["deployment"]["mode"] = "unsafe"
    with pytest.raises(PP.ProductionPolicyError):
        PP.validate_production_profile(profile, _valid_topology())


def test_optional_controls_are_recorded_but_never_required():
    profile = _valid_profile()
    profile["optional_controls"] = ["os_keystore", "tpm"]
    report = _report(profile=profile)
    assert report.ok is True
    assert profile["optional_controls"] == ["os_keystore", "tpm"]

    profile = _valid_profile()
    profile["optional_controls"] = ["tpm", "tpm"]
    with pytest.raises(PP.ProductionPolicyError):
        PP.validate_production_profile(profile, _valid_topology())


def test_refusals_are_deterministic_and_assert_reports_them():
    profile = _valid_profile()
    profile["broker"]["pinned_key_fingerprint"] = ""
    profile["audit"]["signed"] = False
    profile["anchor"]["reachable"] = False
    first = _report(profile=profile)
    second = _report(profile=profile)
    assert first.refusals == second.refusals
    assert list(first.refusals) == sorted(first.refusals)
    with pytest.raises(PP.ProductionPolicyError) as excinfo:
        PP.assert_production_ready(profile, _valid_topology())
    for refusal in first.refusals:
        assert refusal in str(excinfo.value)


def test_example_profile_and_topology_are_ready():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    profile = json.loads((root / "examples" / "production-profile.json").read_text())
    topology = json.loads((root / "examples" / "production-topology.json").read_text())
    report = PP.validate_production_profile(profile, topology)
    assert report.ok is True
    assert report.refusals == ()


def test_cli_json_exit_codes(tmp_path, capsys):
    profile_file = tmp_path / "profile.json"
    topology_file = tmp_path / "topology.json"
    profile_file.write_text(json.dumps(_valid_profile()), encoding="utf-8")
    topology_file.write_text(json.dumps(_valid_topology()), encoding="utf-8")

    rc = PP.main(
        ["--profile", str(profile_file), "--topology", str(topology_file), "--json"]
    )
    out = capsys.readouterr().out
    assert rc == 0
    payload = json.loads(out)
    assert payload["ok"] is True
    assert payload["refusals"] == []

    bad = _valid_profile()
    bad["audit"]["reachable"] = False
    profile_file.write_text(json.dumps(bad), encoding="utf-8")
    rc = PP.main(
        ["--profile", str(profile_file), "--topology", str(topology_file), "--json"]
    )
    out = capsys.readouterr().out
    assert rc == 1
    payload = json.loads(out)
    assert payload["ok"] is False
    assert "audit_unreachable" in payload["refusals"]

    profile_file.write_text("{not json", encoding="utf-8")
    rc = PP.main(
        ["--profile", str(profile_file), "--topology", str(topology_file), "--json"]
    )
    out = capsys.readouterr().out
    assert rc == 2
    payload = json.loads(out)
    assert payload["ok"] is False
    assert payload["refusals"]

    duplicate_key_json = json.dumps(_valid_profile()).replace(
        '"schema": "bubble-production-profile-v1"',
        '"schema": "bubble-production-profile-v1", "schema": "bubble-production-profile-v1"',
    )
    profile_file.write_text(duplicate_key_json, encoding="utf-8")
    rc = PP.main(
        ["--profile", str(profile_file), "--topology", str(topology_file), "--json"]
    )
    out = capsys.readouterr().out
    assert rc == 2
    payload = json.loads(out)
    assert payload["ok"] is False
    assert any("duplicate JSON key" in refusal for refusal in payload["refusals"])

    rc = PP.main(["--json"])
    out = capsys.readouterr().out
    assert rc == 2
    assert json.loads(out)["ok"] is False
