# AlgoVoi Bubble production overlays

Local, additive production-strand prototype for the three ranked design slices.
It consumes the frozen AlgoVoi Bubble v1.0.0 source without changing the ERA
KDF, the seal format, or the independent I9 destruction path.

**Status:** local prototype, unpublished, not part of the v1.0.0 release or its
evidence bundle. It requires Bubble v1.0.0 source on `PYTHONPATH` (the frozen
tree at `C:/algo/bubble-v091/src` here).

## Slices

1. **Germline/soma split** (`germline_soma.py`) — a governance hybrid key
   (Ed25519 + ML-DSA-65) signs soma rotation approvals and action vetoes. The
   operational soma is a separate 32-byte root consumed by unchanged
   `bubble_life.key_at`. The governance object exposes no root, era key or
   derivation method. A rotation needs a matching old/new commitment, next
   generation, next era and valid hybrid signature before the new root becomes
   active.
2. **Amphibious quorum and foam margin** (`amphibious_quorum.py`) — approvals
   must verify against registered hybrid keys, carry matching request/domain/
   phase fields, and cover every required phase (water and air) across distinct
   domains. `assess_foam_margin` calculates the minimum number of domains needed
   to reach the threshold and refuses coarsened or thin-margin distributions.
3. **Surfacing and burst receipts** (`surfacing.py`) — custodians sign
   surfacing records bound to domain, share commitment, era and a strictly
   increasing counter. Acceptance requires a caller-supplied anchor receipt
   that binds the record digest. Missing domains are quarantined and raise a
   rotation alarm only; `shares_destroyed` is always false and destruction is
   independent. Burst receipts sign the end of an authority.

## Honest limits

- Software custody, not hardware non-exportability: a host holding a threshold
  of shares, or a compromised quorum/ceremony host, can still reconstruct what
  it is authorised to use.
- The governance key is a single in-memory key pair in these fixtures. A
  production germline needs threshold custody; otherwise its compromise is a
  denial-of-service or malicious-rotation risk.
- Phase and domain identities are registered metadata, not remote attestation.
  A missing surfacing record proves only that nothing was submitted.
- The anchor parameter is a local callable interface, not evidence of an
  external witness. A production deployment must supply a separately operated
  anchor and authenticate its receipt format.
- No physical-entropy, AI-proof, quantum-proof or hardware-equivalence claim is
  made. The hybrid signatures use library CSPRNG keys and fail closed when
  ML-DSA-65 is unavailable.
- This is same-author work; it is not a third-party audit or an independent
  security review.
- Stage 4 live issuance remains outside scope and adopter-owned.

## Test and build

```bash
# Python 3.12 with cryptography 51.x; BUBBLE_SRC defaults to C:/algo/bubble-v091/src
python -m pytest -q
python scripts/mutation_check.py
python -m build
```

Expected: 23 tests pass; mutation check catches all listed guards and restores
every source file with a matching SHA-256; wheel builds locally.
