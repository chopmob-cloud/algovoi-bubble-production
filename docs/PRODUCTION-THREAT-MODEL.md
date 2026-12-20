# Production threat model register

This register accompanies `PRODUCTION-HARDENING.md`. It records what the
current local overlays control, what they only declare, and what remains
exposed. A profile declaration is not remote attestation.

| # | Threat | Current control (file) | Detection | Residual / next step |
|---|---|---|---|---|
| T1 | One host or provider holds `k` share envelopes or unlock factors | Profile refuses `host_holds_k_envelopes`, `host_holds_k_unlock_factors`, `provider_holds_k_envelopes` and `provider_holds_k_unlock_factors`; host/domain mapping is one-to-one | Phase 1 report refusals | Self-reported topology until Phase 2/3 domain approvals authenticate placement |
| T2 | Alias or repeated key inflates distinct-domain count; malformed registry mappings | Alias folding, self/chained alias refusals, duplicate public-key refusals in quorum and surfacing registries; non-object registry mappings fail closed with own errors or malformed-registry decisions | Deterministic refusal list and tests | Alias map is a declaration; registry authorisation is still local metadata |
| T3 | Sandbox, in-process or local-broker provider used in production | Profile refuses `sandbox_provider`, `in_process_provider`, `local_broker_client` | CLI exit 1 and refusal code | Provider process isolation is not built; Phase 2 broker owns worker spawning |
| T4 | Substitute or unauthenticated broker | Profile requires unix peer credentials or TLS mTLS/signed request, caller allowlist and pinned 64-hex fingerprint | CLI refusal | Only declaration; no live broker handshake or response verification yet |
| T5 | Broker aggregates `k` shares | Profile refuses `broker_holds_k_envelopes` and `broker_holds_k_unlock_factors`; broker host must differ from custodian hosts | CLI refusal | Counts are declarations; real broker design must never hold shares |
| T6 | Rollback, truncation or audit suppression | Profile requires reachable signed append-only audit sink and independent reachable anchor host | CLI refusal when reachable or signed flags are false | No durable journal, anchor client or external witness exists yet |
| T7 | Key material group/world-readable or inside project tree | Profile refuses private-file modes outside 0400/0600 and paths under project root | CLI refusal | Offline validator checks declaration; deployment preflight must inspect live filesystem modes |
| T8 | Root returned to a serving path | Current overlay returns `SomaState` by design; docs state root exists in RAM | Not controlled yet | Phase 3 transient ceremony worker; root-return call refusal test required |
| T9 | Old root or unsealed ciphertext retained after rotation | Germline rotation changes lineage; README and design warn to re-seal old ciphertext | Operator warning only | Phase 3 resumable re-seal, verify-before-retire and retirement workflow |
| T10 | Surfacing silence silently destroys shares or blocks I9 | Missing surfacing only quarantines and raises rotation alarm; monitor has no destroy method | `SurfacingReport` fields and tests | Anchor is a local callable seam, not a separate-host witness |

## Attacker assumptions

- A host root or debugger can read process memory; software controls cannot
  prevent that. Phase 4 will document process isolation and best-effort mlock
  as exposure reduction, never as a guarantee.
- A border or API caller who controls `k` custodian domains or `k` approvers
  can authorise reconstruction. Threshold policy changes blast radius and
  detection time, not the mathematical threshold.
- The profile JSON is trusted input to the validator. The validator refuses an
  internally inconsistent profile, but it cannot prove a remote host's claimed
  topology or reachability without the Phase 2/3 services.
