# SPDX-License-Identifier: Apache-2.0
import json
import os

import pytest

import ceremony as CE
import ceremony_launcher as CL
import production_common as PC
import production_metrics as PM


def _policy_dict():
    domains = {}
    for name in ("alpha", "beta", "gamma"):
        domains[name] = PC.HybridKeyPair.generate().public.to_dict()
    return {
        "k": 2,
        "n": 3,
        "domain_keys": domains,
        "allowed_actions": ["derive_era_key", "seal"],
    }


def _write(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")
    return str(path)


def test_load_policy_accepts_valid_policy(tmp_path):
    policy = CL.load_policy(_write(tmp_path / "policy.json", _policy_dict()))
    assert policy.k == 2 and policy.n == 3
    assert set(policy.allowed_actions) == {"derive_era_key", "seal"}


def test_load_policy_refuses_unknown_field_and_missing(tmp_path):
    data = _policy_dict()
    data["unexpected"] = 1
    with pytest.raises(CL.CeremonyLauncherError):
        CL.load_policy(_write(tmp_path / "policy.json", data))
    data = _policy_dict()
    del data["allowed_actions"]
    with pytest.raises(CL.CeremonyLauncherError):
        CL.load_policy(_write(tmp_path / "policy.json", data))


def test_load_policy_refuses_root_action(tmp_path):
    data = _policy_dict()
    data["allowed_actions"] = ["root"]
    with pytest.raises(CL.CeremonyLauncherError):
        CL.load_policy(_write(tmp_path / "policy.json", data))


def test_run_executes_one_request_and_writes_snapshot(tmp_path, monkeypatch):
    class FakeCoordinator:
        def __init__(self):
            self.calls = []

        def execute(self, request, approvals, *, operation):
            self.calls.append((request, approvals, operation))
            return {"era_key": "00"}

    metrics = PM.ProductionMetrics()
    metrics.set_value("ceremony_latency_seconds", 0.5)
    fake = FakeCoordinator()
    monkeypatch.setattr(CL, "build", lambda policy, state: (fake, metrics))
    request = _write(tmp_path / "request.json", {"action": "derive_era_key"})
    approvals = _write(tmp_path / "approvals.json", {"approvals": [{"domain": "alpha"}]})
    operation = _write(tmp_path / "operation.json", {"kind": "derive"})
    snapshot = tmp_path / "metrics.prom"
    result = CL.run(
        policy_path="policy.json",
        state_path=str(tmp_path / "state.json"),
        request_path=request,
        approvals_path=approvals,
        operation_path=operation,
        metrics_snapshot=str(snapshot),
    )
    assert result == {"era_key": "00"}
    assert len(fake.calls) == 1
    assert "ceremony_latency_seconds 0.5" in snapshot.read_text(encoding="utf-8")


def test_destination_failures_are_refused_before_execution(tmp_path, monkeypatch):
    called = []

    class FakeCoordinator:
        def execute(self, request, approvals, *, operation):
            called.append(True)
            return {"era_key": "00"}

    monkeypatch.setattr(
        CL, "build", lambda policy, state: (FakeCoordinator(), PM.ProductionMetrics())
    )
    request = _write(tmp_path / "request.json", {})
    approvals = _write(tmp_path / "approvals.json", {"approvals": []})
    operation = _write(tmp_path / "operation.json", {})
    existing = tmp_path / "existing.json"
    existing.write_text("x", encoding="utf-8")
    with pytest.raises(CL.CeremonyLauncherError):
        CL.run(
            policy_path="policy.json",
            state_path="state.json",
            request_path=request,
            approvals_path=approvals,
            operation_path=operation,
            result_file=str(existing),
        )
    with pytest.raises(CL.CeremonyLauncherError):
        CL.run(
            policy_path="policy.json",
            state_path="state.json",
            request_path=request,
            approvals_path=approvals,
            operation_path=operation,
            metrics_snapshot=str(tmp_path / "missing" / "metrics.prom"),
        )
    with pytest.raises(CL.CeremonyLauncherError):
        CL.run(
            policy_path="policy.json",
            state_path="state.json",
            request_path=request,
            approvals_path=approvals,
            operation_path=operation,
            metrics_snapshot=str(tmp_path),
        )
    same = str(tmp_path / "same.out")
    with pytest.raises(CL.CeremonyLauncherError):
        CL.run(
            policy_path="policy.json",
            state_path="state.json",
            request_path=request,
            approvals_path=approvals,
            operation_path=operation,
            metrics_snapshot=same,
            result_file=same,
        )
    if hasattr(os, "symlink"):
        real = tmp_path / "real-parent"
        real.mkdir()
        link = tmp_path / "link-parent"
        try:
            os.symlink(real, link)
        except OSError:
            pass
        else:
            with pytest.raises(CL.CeremonyLauncherError):
                CL.run(
                    policy_path="policy.json",
                    state_path="state.json",
                    request_path=request,
                    approvals_path=approvals,
                    operation_path=operation,
                    metrics_snapshot=str(link / "out"),
                    result_file=str(real / "out"),
                )
    assert called == []


def test_main_never_prints_secret_result_values(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(
        CL,
        "run",
        lambda **kwargs: {"era_key": "secret-value"},
    )
    rc = CL.main(
        [
            "--policy",
            "p",
            "--state",
            "s",
            "--request",
            "r",
            "--approvals",
            "a",
            "--operation",
            "o",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert "secret-value" not in out
    assert json.loads(out) == {"ok": True, "result_keys": ["era_key"]}


def test_run_refuses_bad_approvals_shape(tmp_path, monkeypatch):
    monkeypatch.setattr(
        CL, "build", lambda policy, state: (object(), PM.ProductionMetrics())
    )
    request = _write(tmp_path / "request.json", {})
    approvals = _write(tmp_path / "approvals.json", {"approvals": "bad"})
    operation = _write(tmp_path / "operation.json", {})
    with pytest.raises(CL.CeremonyLauncherError):
        CL.run(
            policy_path="policy.json",
            state_path="state.json",
            request_path=request,
            approvals_path=approvals,
            operation_path=operation,
        )
