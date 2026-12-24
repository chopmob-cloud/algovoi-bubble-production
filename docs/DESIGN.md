# Design notes and limits

## Where this sits

The pinned Bubble v1.0.1 release carries the r12 shredding fix, the F4/F5
provenance documentation and the custodian-bound `era_destroy` module: code
commit `da3bfef5aa67` (gated), followed by a docs-only tag point `c6ee5ba`;
wheel sha256
`c946526a2059ad481806e6a0a938bc60236a2c6ba74536f9b3dde627b6f24147`.
The package is a post-v1 production strand: its modules add policy and
visibility around ERA custody and use the r12 `EpochStore.create()` /
`bubble_life.seal()` era-vault path for data sealing. The v1.0.0 release
remains at code commit `84a9320`, tag point `9c0b1843`, wheel sha256
`4a8be00c7d7309dad47aa25250caa87419e78fed144e2b9d38dba6a4b3cf9d1a`.

## Threat model for the three slices

- **Germline/soma** separates governance from operational use. The germline key
  can approve a rotation or sign a veto over an action digest. It cannot derive
  the soma root or era keys. A soma compromise still exposes every era derived
  from that root until rotation is applied, and old ciphertext needs re-sealing
  before the old root is retired.
- **Amphibious quorum** requires approvals from both configured phases and from
  distinct custody domains. The approval payload is bound to request id, action
  digest, era, nonce, approver id, domain and phase, and the verifier rejects
  self-reported phase mismatches, duplicates, stale eras, tampered payloads and
  a registry that repeats one public key across entries.
- **Foam margin** computes how many distinct domains must be compromised to
  reach the share threshold. A concentrated distribution is refused even if the
  raw count meets the threshold. The calculation is static over supplied
  weights; it is not a live probe and does not reshare anything. Non-finite
  totals and numbers too large to represent as finite floats are refused.
- **Surfacing and burst receipts** make custody activity visible. Missing
  surfacing quarantines a domain and raises a rotation alarm. It never destroys
  a share and never blocks I9. Burst receipts bind the end of an authority to
  the custodian key, era, commitment, counter and a non-empty bounded reason;
  duplicates of a custodian public key across domains are refused at registry
  construction.

## Production profile gate (Phase 1)

`production_profile.py` adds the fail-closed deployment gate:

- Strict schema with unknown-field refusal, bounded lists, tokens, paths,
  endpoints and integers; the CLI also refuses duplicate JSON keys and
  non-finite JSON constants.
- Threshold topology: `k <= n`, `min_domains >= k`, exact share count, alias
  folding (self and chained aliases refused), one host per domain, no host
  shared between domains, `k` distinct effective domains and hosts, and no
  host or provider holding `k` envelopes or `k` unlock factors.
- Envelope checks: version, Argon2id KDF floor/ceiling, distinct 32-byte salts
  and 12-byte nonces in lowercase hex.
- Provider policy: refuses sandbox-only, in-process, local-broker variants and
  hardware without an independent verifier; optional controls are recorded but
  never required.
- Broker policy: configured endpoint with scheme/structure match, unix peer
  credentials or TLS mTLS/signed request, non-empty unique caller allowlist,
  pinned 64-hex key fingerprint, broker host distinct from custodian hosts,
  and fewer than `k` envelopes/unlock factors held.
- Audit and anchor policy: signed, append-only, reachable audit sink with
  secure scheme and non-empty host or absolute unix path; reachable independent
  anchor on a host distinct from broker and custodian hosts; secure anchor
  endpoint with a non-empty host; anchor key id is a non-empty safe token.
- Private files: normalized absolute paths, owner-only 0400/0600 modes and no
  private file inside the declared project root; duplicate paths refused.
- Deployment: Linux production mode only; diagnostic mode never returns ready.
  Refusals are deduplicated and sorted so reports are deterministic.

The profile checks declarations. It does not itself perform network probes or
inspect live filesystem modes, and it does not authenticate the declared
topology. Those are Phase 2/3/4 controls.

## Phase 2: broker, audit and pinned client

`broker_service.py` and `broker_client.py` add the authenticated broker path:

- Callers sign a canonical request payload (protocol, caller id, operation,
  key id, algorithm, 64-hex nonce, timestamp, body, body digest) with the
  existing hybrid Ed25519 + ML-DSA-65 helpers. The broker looks up the caller
  policy, verifies the signature, rejects unknown callers, disallowed
  operations/algorithms, stale timestamps, oversized or malformed bodies and
  digest mismatches before consuming state.
- `BrokerState` persists nonces and per-caller rate timestamps atomically so
  replay and rate refusals survive a broker restart. Refusals are audited with
  `policy_refusal` records.
- Every authorized operation writes and anchors an audit record before any
  signing or ceremony authority is returned. `AuditLog` fsyncs each canonical
  record, checks the chain, enforces mode 0600, checks anchor receipt binding
  and authenticates the receipt signature under the witness verification key
  (explicit `anchor_public` or a bound/single-witness wrapper; unsigned echo
  receipts and missing verification keys are refused). On any anchoring
  failure it truncates the record back, raising `AuditAnchorError` without
  advancing the held head. The broker signs no response on that path.
- Responses are hybrid-signed by the broker, carry the request digest, and are
  checked by `BrokerClient` against the pinned 64-hex broker fingerprint and
  the original request. Substituted, wrongly signed or misdirected responses
  are refused. `BrokerUnixServer` uses an `AF_UNIX` socket, mode 0600 and
  optional peer-credential allowlisting. `BrokerTLSServer` and
  `BrokerTLSClientTransport` in `transport_tls.py` add TLS 1.3 mutual
  authentication with explicit CA files, server name/SAN verification,
  client-certificate EKU/expiry checks, exact single Common Name matching the
  signed caller id, disabled session tickets, total exchange/request
  deadlines, bounded framing and owner-only private key file checks on POSIX;
  the signed requests and pinned broker response checks still apply.

This is a software signing fixture and local Unix/TLS transports, not an HSM or
a complete production deployment. Broker and witness TLS revocation use a
mandatory fresh CRL and optional fail-closed OCSP; the KMS/PKCS#11 signer
adapters, delegated OCSP responders and live certificate rotation remain open;
the remote witness channel is built in `witness_client.py` and
`witness_service.py`. The profile's broker declarations still require a
production deployment to operate the broker and signer outside custodian hosts.

## Phase 3: witness, ceremony and rotation

- `witness.py` is a durable monotonic head witness with its own hybrid key and
  JSON store. Construction refuses a witness host equal to the declared broker
  host after case-folding and trailing-dot normalisation; anchoring requires
  genesis sequence 1, refuses rollback, sequence gaps and same-sequence digest
  conflicts, reloads persisted state under a cross-process lock before each
  read or write so stale instances cannot overwrite a newer head, treats an
  identical retry as idempotent and signs a receipt verifiable with the witness
  public key. Host separation is on declared host names and is not remote
  attestation. `witness_client.py` and `witness_service.py` expose that store
  over a TLS 1.3 mutual-authentication channel with an allowlisted caller
  Common Name, total deadlines, bounded framing, serialised witness calls and
  local receipt verification binding stream, sequence and digest. The service
  exposes `anchor` and `checkpoint` only; it retains the latest head per
  stream and claims no history.
- `ceremony.py` validates a short-lived request bound to the ceremony policy
  (allowed action, target era, topology, root commitment, certificate id,
  nonce and timestamp), verifies at least `k` distinct registered domain
  approvals over the exact request digest, consumes the one-time certificate
  and nonce in durable state, then invokes `ceremony_worker.py` as a separate
  subprocess. The worker reconstructs the root only inside frozen
  `era_custody.RootCustody` for one scoped operation (`derive_era_key`,
  `seal`, `open`) and returns only that result. Seal/open use `era_vault.py`:
  root shares derive a per-root vault key, random per-era keys live in
  `EpochStore`, and data is sealed with `bubble_life.seal()`. Root-return
  actions, mismatched root commitments and below-threshold shard sets fail
  closed. The worker is a
  separate process on the same host by default; software memory wiping is best
  effort and not HSM equivalence.
- `rotation.py` plans a germline-approved rotation, re-seals active items in
  resumable persisted batches, and stores ciphertexts, habitat and commitments
  but no root material. `verify_reseal` opens every old legacy ciphertext and
  every new era-vault ciphertext and compares plaintext, and refuses while any
  expected item is un-re-sealed. `finalize` verifies before applying the lineage change
  and enforces governance: routine rotations are blocked by a valid veto,
  while revocation requires a hybrid-signed owner authorisation and threshold
  distinct hybrid-signed quorum authorisations, each bound to the revocation
  action digest and commitments. Caller-supplied boolean approvals are
  refused. `retire_old_root` refuses before finalize and marks the old root
  retired logically; it never claims the old shares were destroyed.

## Complete ERA flow (Phase 1 integration)

`era_production_flow.py` wires the production overlays through the pinned
v1.0.1 ERA primitives:

- Production profile gate before any root or share work.
- Root split via frozen `era_custody.split_root`, reconstruction checks and
  tamper/below-threshold refusals.
- `era_custody.RootCustody.key_at` and `era_kdf.derive_era_key` compared with
  `bubble_life.key_at` and `SomaState.era_key`; every KDF field is varied to
  show it is bound.
- Seal and open through `era_vault.seal_with_shares` /
  `open_with_shares` on top of `EpochStore.create()` and `bubble_life.seal()`,
  with wrong era/habitat and cross-root refusals.
- Amphibious quorum (water and air, distinct domains) for the action and the
  rotation, fail-closed before sealing and before rotation if either quorum is
  refused; anchored surfacing for every custodian; missing surfacing only
  quarantines and raises a rotation alarm.
- Germline-approved rotation to a new root and era, new split and re-seal,
  old/new cross-open refusals, and the disclosed old-ciphertext limit.
- Era-vault store seal verification and shred refusal; destroying the random
  era key removes the stored copy, and root shares cannot rederive it.
- Optional custodian-bound terminal branch (`terminal_custodian` argument):
  `era_vault.TerminalEraVault` seals and opens the rotated era, destroys it
  through `era_destroy`, refuses opens after destruction, and still refuses
  after restoring a pre-destroy store-index backup. Terminal destruction holds
  only with a real non-exportable custodian that has no restorable key backup;
  `ReferenceCustodian` is an explicitly sandboxed test double.

The base flow is a local integration and test harness; Phases 2 and 3 add
the broker, audit, witness, ceremony and rotation controls as separate tested
modules, integrated in `tests/test_phase23_integration.py`. It does not add
key custody and does not change the legacy destructive-key-erasure limits; the
optional terminal branch exercises custodian-bound destruction but supplies no
real custodian. Its report exposes every named check so a red-team probe can
exercise the complete path rather than only isolated modules.

## What is explicitly rejected or deferred

- Changing HKDF salt/info or era derivation on an attack event; destroying shares
  on heartbeat silence; multiple active roots; chaotic iteration in key paths;
  and HSM/TEE dependency as a prerequisite.
- Automatic destruction from an observed contradiction (the "cavitation"
  proposal) is not implemented: a bug could burn an era and it conflicts with
  destruction-by-quorum semantics.
- Running the witness as an independently operated third-party service,
  threshold custody of the germline key, delegated OCSP responders, hot
  certificate reload and a production signer integration are deployment work;
  the TLS witness service is operationally separate packaging, the in-process
  witness, single in-memory key pairs, Unix/TLS reference transports and
  software signer here are reference seams, not production assurance.
