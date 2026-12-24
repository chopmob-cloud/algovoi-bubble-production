# SPDX-License-Identifier: Apache-2.0
from dataclasses import replace
import json
from pathlib import Path

import pytest

import era_production_flow as EF


def _example_profile():
    root = Path(__file__).resolve().parents[1]
    return json.loads((root / "examples" / "production-profile.json").read_text())


def test_era_flow_runs_complete_lifecycle_end_to_end():
    report = EF.run_era_flow(_example_profile())
    assert report.ok is True
    assert report.profile_refusals == ()
    assert report.threshold == 3
    assert report.shares == 3
    assert report.initial_era == 1
    assert report.rotated_era == 2
    assert report.initial_generation == 0
    assert report.rotated_generation == 1
    checks = dict(report.checks)
    assert len(checks) >= 18
    assert all(checks.values()), [name for name, ok in checks.items() if not ok]
    for name in (
        "production_profile_ready",
        "root_split_matches_metadata",
        "below_threshold_refused",
        "tampered_shard_refused",
        "reconstruct_matches_soma_root",
        "era_key_matches_soma_and_bubble_life",
        "era_kdf_fields_bound",
        "era_seal_open_round_trip",
        "wrong_era_and_habitat_refused",
        "cross_root_open_refused",
        "quorum_requires_both_phases",
        "surfacing_complete_for_era",
        "missing_surfacing_quarantines_without_destroying",
        "rotation_approved_by_germline",
        "rotation_requires_quorum",
        "rotation_advances_lineage",
        "old_and_new_roots_are_domain_separated",
        "rotated_split_and_seal_round_trip",
        "old_ciphertext_old_root_limit",
        "era_store_shred_refuses_open",
        "shred_removes_store_copy_and_shares_cannot_rederive",
    ):
        assert name in checks
        assert checks[name] is True


def test_era_flow_supports_three_of_five_threshold():
    profile = _example_profile()
    profile["threshold"] = {"k": 3, "n": 5, "min_domains": 3}
    base = profile["providers"][0]
    profile["providers"] = [
        {**base, "id": f"p{i}"} for i in range(1, 6)
    ]
    report = EF.run_era_flow(profile)
    assert report.ok is True
    assert report.threshold == 3
    assert report.shares == 5
    assert dict(report.checks)["root_split_matches_metadata"] is True
    assert dict(report.checks)["rotated_split_and_seal_round_trip"] is True


def test_era_flow_refuses_single_share_phase_model():
    profile = _example_profile()
    profile["threshold"] = {"k": 1, "n": 1, "min_domains": 1}
    profile["providers"] = [profile["providers"][0]]
    with pytest.raises(EF.EraFlowError, match="threshold and share count"):
        EF.run_era_flow(profile)


def test_era_flow_refuses_unready_profile_and_asserts_report():
    profile = _example_profile()
    profile["audit"]["reachable"] = False
    with pytest.raises(EF.EraFlowError, match="production profile refused"):
        EF.run_era_flow(profile)

    report = EF.run_era_flow(_example_profile())
    EF.assert_era_flow(report)
    with pytest.raises(EF.EraFlowError):
        EF.assert_era_flow(replace(report, ok=False))


def test_era_flow_fails_closed_when_quorum_refused(monkeypatch):
    real_quorum = EF._quorum

    def deny_action(**kwargs):
        if kwargs.get("request_id") == "flow-action":
            return {}, {}, False, False
        return real_quorum(**kwargs)

    monkeypatch.setattr(EF, "_quorum", deny_action)
    with pytest.raises(EF.EraFlowError, match="action quorum refused"):
        EF.run_era_flow(_example_profile())
    monkeypatch.setattr(EF, "_quorum", real_quorum)

    def deny_rotation(**kwargs):
        if kwargs.get("request_id") == "flow-rotation":
            return {}, {}, False, False
        return real_quorum(**kwargs)

    monkeypatch.setattr(EF, "_quorum", deny_rotation)
    with pytest.raises(EF.EraFlowError, match="rotation quorum refused"):
        EF.run_era_flow(_example_profile())


def test_era_flow_refuses_era_above_bubble_limit():
    import bubble_life as BL

    with pytest.raises(EF.EraFlowError, match="era exceeds supported maximum"):
        EF.run_era_flow(_example_profile(), era=BL.MAX_EPOCH + 1)


def test_era_flow_terminal_custodian_path_is_optional_and_proven():
    import era_destroy as ED

    report = EF.run_era_flow(
        _example_profile(),
        terminal_custodian=ED.ReferenceCustodian(allow_insecure_sandbox=True),
    )
    checks = dict(report.checks)
    for name in (
        "terminal_era_custodian_round_trip",
        "terminal_era_destroy_refused",
        "terminal_era_backup_cannot_resurrect",
    ):
        assert checks[name] is True
    EF.assert_era_flow(report)

    with pytest.raises(EF.EraFlowError, match="terminal era flow refused"):
        EF.run_era_flow(
            _example_profile(),
            terminal_custodian=object(),  # type: ignore[arg-type]
        )
