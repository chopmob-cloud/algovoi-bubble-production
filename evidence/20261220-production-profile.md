# Phase 1 production profile and hardening record

Date: 2026-12-20. Package: local unpublished `algovoi-bubble-production` 0.1.0.
Frozen Bubble dependency remains commit `1f92c3839ce562df403e6ee94f2fa95c3651e811`.

## Built

- `src/production_profile.py`: strict fail-closed deployment profile validator
  (`ProductionProfile`, `Topology`, `ProductionReport`,
  `validate_production_profile`, `assert_production_ready`) and
  `bubble-production-check` CLI.
- `tests/test_production_profile.py`: 18 tests covering schema bounds,
  topology and alias folding, co-location limits, envelope salts/nonces and
  KDF bounds, provider policy, broker transport/auth/allowlist/pinning and
  held-material limits, audit and anchor preflight and independence, private
  file modes/project tree, deployment mode/platform, deterministic refusals,
  duplicate JSON keys and CLI exit codes.
- Examples: `examples/production-profile.json`,
  `examples/production-topology.json`.
- Phase 0 documents: `docs/PRODUCTION-HARDENING.md`,
  `docs/PRODUCTION-THREAT-MODEL.md`, `docs/PRODUCTION-NON-CLAIMS.md`,
  `docs/OPERATIONS-RUNBOOK.md`.
- `pyproject.toml` adds the `production_profile` module and the
  `bubble-production-check` console script.

## Measured locally

- `pytest -q`: **41 passed** (Python 3.12, cryptography 51.0.1, including the
  23 prior overlay tests).
- `scripts/mutation_check.py`: **summary: caught=67 missed=0 total=67**; every
  source restore verified by matching SHA-256. Log:
  `evidence/mutation-check-20261220T093213Z.txt`.
- `python -m build --no-isolation`: sdist
  `algovoi_bubble_production-0.1.0.tar.gz` sha256
  `1833a0e6c97926439209d67cb14d722c45057b5fd32f8c40e899f86757f6023a`;
  wheel `algovoi_bubble_production-0.1.0-py3-none-any.whl` sha256
  `8a725e44edb43315d165a62205bbde388e4b3abaa93be9380a73ca146fd82ce8`.
  Wheel contains all five modules and the entry point.
- Fresh venv wheel install: `pip check` reports no broken requirements;
  `production_profile.__file__` resolves from `site-packages`;
  console script exits 0 on the example profile and topology with
  `{"ok": true, "refusals": []}`.

## Honest scope

Phase 1 validates declarations only. Reachability booleans, topology, file
modes and independent-host fields are not live probes or remote attestation.
The out-of-process broker, transient ceremony worker, rotation re-seal,
external witness, seeds/runbook drills and independent audit are not built in
this change. No claim of non-exportability, tamper resistance, hardware
equivalence, AI-proof or quantum-proof is made.
