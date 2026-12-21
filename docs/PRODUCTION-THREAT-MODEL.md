# Production threat model register

This register accompanies `PRODUCTION-HARDENING.md`. It records what the
current local overlays control, what they only declare, and what remains
exposed. A profile declaration is not remote attestation.

| # | Threat | Current control (file) | Detection | Residual / next step |
|---|---|---|---|---|
| T1 | One host or provider holds `k` share envelopes or unlock factors | Profile refuses `host_holds_k_envelopes`, `host_holds_k_unlock_factors`, `provider_holds_k_envelopes` and `provider_holds_k_unlock_factors`; host/domain mapping is one-to-one | Phase 1 report refusals | Self-reported topology until Phase 2/3 domain approvals authenticate placement |
| T2 | Alias or repeated key inflates distinct-domain count; malformed registry mappings | Alias folding, self/chained alias refusals, duplicate public-key refusals in quorum and surfacing registries; non-object registry mappings fail closed with own errors or malformed-registry decisions | Deterministic refusal list and tests | Alias map is a declaration; registry authorisation is still local metadata |
| T3 | Sandbox, in-process or local-broker provider used in production | Profile refuses `sandbox_provider`, `in_process_provider`, `local_broker_client` | CLI exit 1 and refusal code | Provider process isolation is not built; Phase 2 broker owns worker spawning |
| T4 | Substitute or unauthenticated broker | Profile requires unix peer credentials or TLS mTLS/signed request, caller allowlist and pinned 64-hex fingerprint. `BrokerEngine` verifies signed caller requests, operation/algorithm policy, body bounds; `BrokerClient` pins the fingerprint and checks signed response binding; `transport_tls` enforces TLS 1.3 mutual authentication, CA/EKU/expiry/name/SAN checks, caller Common Name binding, total deadlines, bounded framing with session tickets disabled, mandatory fresh CRL and optional fail-closed OCSP | CLI refusal; `broker_service` / `broker_client` / `transport_tls` / `tls_revocation` tests and mutation checks | Software signer fixture and TLS transport are reference implementations; delegated OCSP responders and KMS/PKCS#11 adapters remain milestone work |
| T5 | Broker aggregates `k` shares | Profile refuses `broker_holds_k_envelopes` and `broker_holds_k_unlock_factors`; broker host must differ from custodian hosts | CLI refusal | Counts are declarations; real broker design must never hold shares |
| T6 | Rollback, truncation or audit suppression | Profile requires signed append-only reachable sink and independent reachable anchor host. `AuditLog` fsyncs signed hash-chained records at mode 0600, authenticates anchor receipts under the witness key and truncates on anchor failure; `Witness` normalises host comparison, locks and reloads state before writes, and refuses rollback, gaps and conflicts with its own key. `witness_client`/`witness_service` add a TLS 1.3 mutual-authentication witness channel with allowlisted caller CN, total deadlines, bounded framing and pinned-key receipt verification with stream/sequence/digest binding | Audit/anchor/witness transport tests and mutation checks; broker blocks authority on audit failure | Host separation and operational separation are declared and packaged, not remotely attested; the witness keeps only the latest receipt per stream and exposes no history; reachability booleans remain declarations |
| T7 | Key material group/world-readable or inside project tree | Profile refuses private-file modes outside 0400/0600 and paths under project root | CLI refusal | Offline validator checks declaration; deployment preflight must inspect live filesystem modes |
| T8 | Root returned to a serving path | `CeremonyCoordinator` validates distinct signed domain approvals, one-time certificate/nonce and topology; `ceremony_worker.py` reconstructs root transiently in a subprocess and returns only scoped era-key, seal or open results; root actions and wrong commitments refused | Ceremony tests and mutation checks; root-return call refusal | Worker is a subprocess on the same host by default; software memory wiping is best effort, not HSM equivalence |
| T9 | Old root or unsealed ciphertext retained after rotation | `rotation.py` re-seals in resumable batches, verifies old/new plaintext before finalize and retire, enforces routine vetoes and signed owner plus threshold quorum revocation authorisation (caller booleans refused); retirement is logical | Rotation tests and mutation checks | Old shares are not physically destroyed; old ciphertext remains old-root readable until re-sealed and shares destroyed independently |
| T10 | Surfacing silence silently destroys shares or blocks I9 | Missing surfacing only quarantines and raises rotation alarm; monitor has no destroy method | `SurfacingReport` fields and tests | Anchor is a local callable seam or separate-host witness reference, not remote attestation |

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
