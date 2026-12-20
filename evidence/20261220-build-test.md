# Build and test record: three Bubble production overlays

Date (UTC): 2026-12-20

Subject tree: `C:/algo/algovoi-bubble-production` (local, unpublished, not part of the
frozen Bubble v1.0.0 release). Frozen Bubble consumer: `C:/algo/bubble-v091`,
HEAD `1f92c3839ce562df403e6ee94f2fa95c3651e811`, working tree clean before this work.

Toolchain: Python 3.12.10, cryptography 51.0.1, setuptools build 1.5.0, Windows 11 host
using git-bash. Hybrid signatures use Ed25519 + ML-DSA-65 via the frozen Bubble
`sign_binding` construction and canonical JSON via `sats_canon`.

## Slices built

1. `src/germline_soma.py` — separate hybrid governance key; soma root consumed by
   unchanged `bubble_life.key_at`; governed rotation with commitment, generation and era
   binding; signed action veto; no root/era-key derivation exposed by the governance
   object; `era_custody` split/reconstruct compatibility verified.
2. `src/amphibious_quorum.py` — water/air phase approvals with registered domain binding,
   distinct-domain threshold, rejection of duplicate/unregistered/stale/tampered
   approvals and self-reported phase mismatch; weighted foam margin with coarsening,
   thin-margin and domain-count refusals.
3. `src/surfacing.py` — signed surfacing records with monotonic counters and required
   anchor binding; missing domains are quarantined and raise a rotation alarm only,
   with `shares_destroyed=False` and `destruction_independent=True`; signed burst
   receipts with reason/era/commitment checks.

Shared helper: `src/production_common.py`; tests under `tests/`; mutation harness at
`scripts/mutation_check.py`; design and limits at `docs/DESIGN.md`.

## Commands and observed results

```text
python -m compileall -q src tests
  exit 0

python -m pytest -q
  20 passed in 0.64s
  exit 0
  log: evidence/pytest-final.txt

python scripts/mutation_check.py
  summary: caught=11 missed=0 total=11
  exit 0
  every mutant restored=True with matching sha256
  log: evidence/mutation-check-20261220T085710Z.txt

python -m build --no-isolation
  exit 0
  dist/algovoi_bubble_production-0.1.0.tar.gz
    sha256 4f40ded9ab5232c8cd71a93b0e973e0850a0dcbd811a622341088e50a9799f3d
  dist/algovoi_bubble_production-0.1.0-py3-none-any.whl
    sha256 66f6ed4a6c01cc7ce25e373a9e3be71e64aebe9dcc16e98af7f899995182ab9f
  wheel contains the four modules (amphibious_quorum.py, germline_soma.py,
  production_common.py, surfacing.py) plus dist-info.

Distribution tracer: fresh venv at C:/tmp/bp-venv-20261220, wheel installed, then
`PYTHONPATH=C:/algo/bubble-v091/src` smoke exercising all three modules.
  import resolved to venv site-packages: DIST_TRACER_OK
  exit 0
  `pip check`: No broken requirements found. exit 0
```

The first wheel build produced an empty module payload because setuptools was not told
the modules live under `src/`; `package-dir = {"" = "src"}` was added and the final
wheel listing and tracer above are from the rebuilt artifact.

## Boundaries

- Same-author prototype; not a third-party audit or independent security review.
- Software custody only; the governance key is a single in-memory key pair in these
  tests. A production germline needs threshold custody and an independently operated
  ceremony.
- The anchor parameter is a local callable test seam, not an external witness or
  attestation that nothing was extracted.
- Phase/domain identities are registered metadata, not remote attestation.
- No physical-entropy, AI-proof, quantum-proof, HSM-equivalence or hardware-custody
  claim is made; no hardware HSM or out-of-process broker is exercised here.
- Frozen Bubble v1.0.0 remains unchanged (`git status --short` empty; HEAD
  `1f92c3839ce562df403e6ee94f2fa95c3651e811` was not altered by this work). Nothing was
  pushed, published or added to the v1.0.0 release evidence bundle.
