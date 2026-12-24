# Production hardening overview

This package is the post-v1 software-only production strand for AlgoVoi Bubble.
It consumes the pinned v1.0.1 source (r12 + F4/F5 and `era_destroy`, code commit
`da3bfef`, tag point `c6ee5ba`) via `BUBBLE_SRC` (not `PYTHONPATH`); it does not
change the ERA KDF, seal format, I9 destruction path, version or release tag.
Apply the updated source at the pinned tag with `BUBBLE_SRC` set to it and
re-run the suite.

## Six properties targeted without an HSM

1. Threshold separation by default: at least `k` shares and unlock factors
   across `k` distinct custody domains, hosts and providers; no host or
   provider holds `k` envelopes or `k` unlock factors; co-location and alias
   folding are refused.
2. No root in the serving process (Phase 3). `ceremony.py` validates a
   short-lived request and distinct domain approvals, consumes one-time
   certificate and nonce state, then runs `ceremony_worker.py` as a separate
   subprocess. The worker reconstructs the root only inside a frozen
   `era_custody.RootCustody` context and returns only a scoped era key,
   era-vault sealed blob or plaintext; root-return actions and mismatched
   root commitments are refused. This is a subprocess boundary on one host by
   default, not an HSM or separate security domain.
3. Authenticated least-privilege operations (Phase 2). `broker_service.py`
   implements signed caller requests with per-caller operation and algorithm
   policy, persistent nonce and rate state, body bounds, request-digest
   binding and audit-before-authority. `broker_client.py` pins the 64-hex
   broker fingerprint and verifies the response signature and request digest.
   `BrokerUnixServer` offers a Unix-socket transport with optional peer
   credential checks, and `BrokerTLSServer`/`BrokerTLSClientTransport` add a
   TLS 1.3 mutual-authentication channel with CA, EKU, expiry, name/SAN and
   caller Common Name checks, disabled session tickets, total exchange/request
   deadlines and bounded framing; the software signer is a fixture, not
   production custody.
4. Evidence before authority (Phases 2 and 3). `audit_log.py` writes fsynced
   hybrid-signed hash-chained records at mode 0600, authenticates the anchor
   receipt under the witness verification key, and rolls the record back on
   anchor failure before `append` returns. `witness.py` provides a durable
   monotonic separate-host head anchor with its own key, refusing rollback,
   gaps and equivocation, with case-normalised host separation and a
   cross-process lock plus reload before writes. `witness_client.py` and
   `witness_service.py` wrap that store in a TLS 1.3 mutual-authentication
   channel: pinned witness public key, allowlisted client Common Name matched
   to the request caller id, total deadlines, bounded framing, serialised
   witness calls and local receipt verification with stream/sequence/digest
   binding. The client returns no receipt on failure. Host separation is
   declared, not remote attestation; the service retains only the latest head
   per stream and exposes no history; the broker signs no response if audit
   anchoring fails.
5. Revocation by rotation (Phase 3). `rotation.py` re-seals active items in
   resumable persisted batches, verifies old/new plaintext equality before
   finalize and retirement, enforces routine vetoes and requires signed owner
   plus threshold distinct signed quorum authorisation for revocation.
   Retiring the old root is logical, not physical destruction; old shares
   remain until destroyed independently.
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
| Signed hash-chained audit log and anchor rollback | `audit_log.py` | Phase 2 prototype, tested |
| Broker engine, Unix/TLS transport and pinned client | `broker_service.py`, `broker_client.py`, `transport_tls.py` | Phase 2/M2 prototype, tested |
| Separate-host witness anchor and remote TLS service | `witness.py`, `witness_client.py`, `witness_service.py` | Phase 3/M2 prototype, tested |
| Ceremony coordinator and isolated worker | `ceremony.py`, `ceremony_worker.py` | Phase 3 prototype, tested |
| Resumable rotation re-seal and verify-before-retire | `rotation.py` | Phase 3 prototype, tested |

## Threat model summary

| Asset | Attacker | Current control | Detection and residual |
|---|---|---|---|
| Soma root / era keys | Host compromise, debugger, root, swap or core dump | Separate 32-byte soma root; governance key cannot derive it; threshold quorum overlay | No hard non-exportability; root exists in RAM when used; old ciphertext remains old-root readable |
| Governance key | Theft or coercion of one key | Single in-memory hybrid Ed25519 + ML-DSA-65 key; rotation approval binds old/new commitments | No threshold governance ceremony yet; callers must pin veto action and era |
| Custody domain independence | One key registered twice, alias coalescing, co-location | Duplicate public-key refusal; alias folding; host/envelope/unlock limits; topology checks; ceremony requires k distinct signed domain approvals | Topology is a declaration until domain approval keys are operated on separate custody domains |
| Broker authority | Substitute broker, replay, unauthorised caller, broker holding shares | Signed caller requests with operation/algorithm allowlist, persistent nonce/rate state, request body bounds, pinned broker fingerprint, signed response bound to request digest, audit before authority; TLS 1.3 mTLS transport enforces CA, EKU, expiry, name/SAN and caller CN binding with tickets disabled, mandatory fresh CRL and optional fail-closed OCSP | Software signer fixture and composite signer adapter are implemented; concrete PKCS#11/SoftHSM backend is exercised and red-team PASS, while the concrete cloud KMS client and delegated OCSP responder certificates remain milestone work |
| Audit and witness evidence | Rollback, truncation, equivocation, audit suppression | Fsynced signed hash-chained audit log at mode 0600 with signature-authenticated anchor receipts and truncation rollback on failure; monotonic separate-host witness with own key refusing rollback, gaps and conflicts, with case-normalised host separation and locked reload before writes; remote witness TLS service with allowlist, total deadlines, bounded framing and pinned-key receipt verification | Host separation is declared on host names; witness is operationally separate in packaging, not remotely attested; latest head per stream only, no history |
| Private key files | Group/world-readable file or key checked into project tree | Profile refuses non-owner-only private modes and paths under the project root | Filesystem state is not probed by the offline validator; deployment preflight must compare it |
| Old root after rotation | Old root or unsealed ciphertext retained | Resumable re-seal, verify-before-retire, veto and signed owner plus threshold quorum revocation authorisation; old-root retirement is logical only | Old shares are not physically destroyed; old ciphertext remains old-root readable until re-sealed and old shares are destroyed independently |
| Destruction | Broker or witness outage, coerced veto | I9 remains unchanged and independent; overlays never destroy shares | Missing surfacing only quarantines and raises a rotation alarm |

## Explicit non-claims

See `PRODUCTION-NON-CLAIMS.md`. In short: no non-exportability, tamper
resistance, hardware equivalence, HSM substitution, physical entropy, AI-proof
or quantum-proof claim; software cannot stop `k` colluding custodians or `k`
driven approvers; this is same-author internal work, not an independent audit.

## Next build steps

1. Phase 2 and Phase 3 controls are implemented as local prototypes with tests
   and mutation coverage.
2. Milestone 2: transport revocation (mandatory fresh CRL, optional fail-closed
   OCSP) and certificate lifecycle rules are implemented; the remote witness
   client and TLS witness service are built with latest-head semantics only.
3. Stage 4: Linux reference deployment units, LUKS/allowlist checks and
   operational runbooks are in progress; live-fire drills, the concrete cloud
   KMS client, SBOM and signed reproducible build remain outstanding.
4. Phase 5: clean-room gate and external audit before any production adoption
   claim.
