# Complete ERA production flow record

Date: 2026-12-20. Package: local unpublished `algovoi-bubble-production` 0.1.0.
Frozen Bubble dependency remains commit `1f92c3839ce562df403e6ee94f2fa95c3651e811`.

## Built

- `src/era_production_flow.py`: complete flow joining the frozen ERA
  primitives (`era_custody`, `bubble_life`, `era_kdf`, `epoch_store`,
  `era_verify`) with `germline_soma`, `amphibious_quorum`, `surfacing` and
  `production_profile`.
- `tests/test_era_production_flow.py`: 4 tests covering the complete
  lifecycle, 3-of-5 threshold, unready profile refusal and assertion failure,
  and refusal of a single-share phase model.

## Measured locally

- `pytest -q`: **45 passed** (Python 3.12, cryptography 51.0.1).
- `scripts/mutation_check.py`: **summary: caught=69 missed=0 total=69**; log
  `evidence/mutation-check-20261220T094631Z.txt`.
- The flow report contains 23 named checks covering profile gate, split,
  below-threshold and tampered-shard refusal, reconstruction, era key and KDF
  binding, seal/open, wrong era/habitat, cross-root refusal, quorum phases,
  surfacing completeness, quarantine without destruction, germline rotation,
  rotation quorum, lineage advance, post-rotation profile and seal, domain
  separation, old-ciphertext limit, rotated-era quorum, shred refusal and
  shares-rederive after shred.

## Honest scope

The flow is an in-process integration harness. It does not provide an
out-of-process broker, transient ceremony worker, external witness or
independent audit. Shredding the epoch store refuses normal opens but shares
still rederive and old ciphertext remains readable with the old root. No
non-exportability, tamper resistance, hardware equivalence, AI-proof or
quantum-proof claim is made.
