# Deep adversarial review record

Date: 2026-12-20. Package: local unpublished `algovoi-bubble-production` 0.1.0.
Frozen dependency remains `algovoi-bubble` v1.0.0 commit
`1f92c3839ce562df403e6ee94f2fa95c3651e811`.

## Threat-driven review classes

The adversarial pass thought in the terms an attacker or automated agent
would use: corrupt or hostile input types, malformed registries, declaration
gaming to concentrate custody, missing validation on security-relevant fields,
and authorization decisions that are recorded in a report rather than enforced
before a state change.

## Findings fixed

1. **Quorum mapping registry crashed on non-approver values.** A mapping such
   as `{"w1": None}` raised `AttributeError` in `_registry_map` instead of
   returning a fail-closed `malformed_registry` decision. Fixed by validating
   each mapping value with `isinstance(value, Approver)` before attribute
   access.
2. **Surfacing mapping registry crashed on non-custodian values.** A mapping
   such as `{"c1": None}` raised `AttributeError` instead of
   `SurfacingError`. Fixed by validating each mapping value with
   `isinstance(value, Custodian)`.
3. **Profile deployment mode crashed on unhashable values.** A JSON mode of
   `[]` or `{}` raised `TypeError` from a set-membership check instead of
   `ProductionPolicyError`. Fixed by checking `isinstance(mode, str)` first.
4. **Profile accepted concentrated provider custody.** Three shares on
   distinct hosts and domains using the same provider `p1` passed the gate,
   even though that one provider held `k` envelopes and unlock factors. Fixed
   with `provider_holds_k_envelopes` and `provider_holds_k_unlock_factors`
   refusals, using the same counting model as hosts.
5. **Profile accepted malformed anchor and audit declarations.** Blank or
   control-bearing anchor key IDs passed, and hostless endpoints such as
   `tls://`, `https://`, `https:///path` and relative `unix://relative` audit
   sinks passed. Fixed by safe-token validation for anchor key IDs and a
   parsed endpoint-shape check with `audit_sink_invalid` and
   `anchor_endpoint_invalid` refusals.
6. **Complete ERA flow recorded quorum decisions without failing closed.**
   Action and rotation quorum results were written into the report but did not
   stop sealing or rotation when refused. Fixed with `action quorum refused`
   and `rotation quorum refused` exceptions before sealing/rotation. The flow
   also now refuses an era above Bubble's `MAX_EPOCH` with `EraFlowError`
   instead of leaking a lower-level `LifeError`.

## Measured locally

- `pytest -q`: **51 passed** (Python 3.12, cryptography 51.0.1).
- `scripts/mutation_check.py`: **caught=80 missed=0 total=80**; every source
  file restored byte-identically; log
  `evidence/mutation-check-20261220T101127Z.txt`.
- New mutation rows cover the mapping-type guards, deployment mode type,
  provider concentration, anchor key token, audit/anchor endpoint shape, flow
  era ceiling and action/rotation quorum guards.

## Honest limits

- These are same-author internal adversarial results, not an independent
  security review or multi-lane consensus verdict.
- Profile validation remains a declaration check: it cannot prove remote host
  or provider placement, reachability, file modes or attestation.
- The flow remains an in-process harness; software cannot stop `k` colluding
  custodians, `k` driven approvers, or a host that can read process memory.
- The frozen Bubble v1.0.0 tree was not changed.
