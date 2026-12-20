# Production hardening overview

This package is the post-v1 software-only production strand for AlgoVoi Bubble.
It consumes the frozen public v1.0.0 source on `PYTHONPATH`; it does not change
the ERA KDF, seal format, I9 destruction path, tag or release assets.

## Six properties targeted without an HSM

1. Threshold separation by default: at least `k` shares and unlock factors
   across `k` distinct custody domains, hosts and providers; no host or
   provider holds `k` envelopes or `k` unlock factors; co-location and alias
   folding are refused.
2. No root in the serving process. The current overlays keep the root inside
   the caller's `SomaState`; an out-of-process ceremony worker that returns
   only a scoped result is Phase 3 work and is not implemented here.
3. Authenticated least-privilege operations. Phase 1 validates the broker
   declaration (endpoint, transport, authentication, caller allowlist, pinned
   fingerprint and held-envelope limits). The out-of-process broker service and
   authenticated client are Phase 2 work and are not implemented here.
4. Evidence before authority. Phase 1 requires a declared reachable, signed,
   append-only audit sink and a reachable external anchor on a separate host.
   Durable signed audit records and the anchor client are Phase 2 and 3 work;
   the reachability booleans in the profile are preflight declarations.
5. Revocation by rotation. The germline/soma overlay implements a
   governance-approved rotation of one soma root. Re-sealing active data and
   verify-before-retire are Phase 3 work and are not implemented here.
6. Operable and recoverable. Runbooks, drills, SBOM, signed builds and a
   reference deployment are Phase 4 work. Phase 1 supplies the fail-closed
   deployment profile and CLI that those operations must satisfy.

## Implemented slices

| Slice | Module | Status |
|---|---|---|
| Germline/soma governance and rotation approval | `germline_soma.py` | local prototype, tested |
| Amphibious quorum, foam margin | `amphibious_quorum.py` | local prototype, tested |
| Surfacing records and burst receipts | `surfacing.py` | local prototype, tested |
| Production profile and `bubble-production-check` | `production_profile.py` | local prototype, tested |
| Complete ERA production flow and report | `era_production_flow.py` | local prototype, tested |
| Out-of-process broker, ceremony worker, rotation re-seal, witness | not built | planned Phases 2 and 3 |

## Threat model summary

| Asset | Attacker | Current control | Detection and residual |
|---|---|---|---|
| Soma root / era keys | Host compromise, debugger, root, swap or core dump | Separate 32-byte soma root; governance key cannot derive it; threshold quorum overlay | No hard non-exportability; root exists in RAM when used; old ciphertext remains old-root readable |
| Governance key | Theft or coercion of one key | Single in-memory hybrid Ed25519 + ML-DSA-65 key; rotation approval binds old/new commitments | No threshold governance ceremony yet; callers must pin veto action and era |
| Custody domain independence | One key registered twice, alias coalescing, co-location | Duplicate public-key refusal; alias folding; host/envelope/unlock limits; topology checks | Topology is a declaration until Phase 3 per-domain approval keys authenticate it |
| Broker authority | Substitute broker, replay, unauthorised caller, broker holding shares | Profile requires authenticated transport, non-empty allowlist, pinned fingerprint, separate host and `< k` envelopes/unlocks | Broker service and replay state are Phase 2; current check is declaration only |
| Audit and witness evidence | Rollback, truncation, equivocation, audit suppression | Profile requires signed append-only reachable sink and independent reachable anchor host | Local callable anchor seam is not an external witness; anchor service is Phase 3 |
| Private key files | Group/world-readable file or key checked into project tree | Profile refuses non-owner-only private modes and paths under the project root | Filesystem state is not probed by the offline validator; deployment preflight must compare it |
| Destruction | Broker or witness outage, coerced veto | I9 remains unchanged and independent; overlays never destroy shares | Missing surfacing only quarantines and raises a rotation alarm |

## Explicit non-claims

See `PRODUCTION-NON-CLAIMS.md`. In short: no non-exportability, tamper
resistance, hardware equivalence, HSM substitution, physical entropy, AI-proof
or quantum-proof claim; software cannot stop `k` colluding custodians or `k`
driven approvers; this is same-author internal work, not an independent audit.

## Next build steps

1. Phase 2: out-of-process broker service and client, persistent nonce and
   rate-limit state, signed hash-chained audit, external anchor failure path.
2. Phase 3: transient ceremony worker that never returns the root, rotation
   re-seal with verify-before-retire, separate-host witness.
3. Phase 4: Linux reference deployment, runbooks, backup and restore drills,
   SBOM, signed reproducible build.
4. Phase 5: clean-room gate and external audit before any production adoption
   claim.
