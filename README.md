# AlgoVoi Bubble production overlays

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)](https://pypi.org/project/algovoi-bubble-production/)
[![PyPI](https://img.shields.io/pypi/v/algovoi-bubble-production)](https://pypi.org/project/algovoi-bubble-production/)
[![Bubble core v1.0.1](https://img.shields.io/badge/Bubble%20core-v1.0.1-238636)](https://github.com/chopmob-cloud/algovoi-bubble/releases/tag/v1.0.1)
[![GitHub release](https://img.shields.io/github/v/release/chopmob-cloud/algovoi-bubble-production)](https://github.com/chopmob-cloud/algovoi-bubble-production/releases/tag/v0.1.2)

Additive production-strand implementation for the ranked design slices.
It consumes the pinned AlgoVoi Bubble v1.0.1 source without changing the ERA
KDF, the seal format, or the independent I9 destruction path.

**Status:** version 0.1.2; PyPI 0.1.0
remains yanked and no new package was published. Separate
from the v1.0.1 core release and its evidence bundle. It requires the pinned
Bubble v1.0.1 source (`da3bfef`, tag point `c6ee5ba`) via `BUBBLE_SRC`;
`conftest.py` verifies the pinned source digest before tests run. Stage 6
shadow-pilot status is recorded in `docs/SHADOW-PILOT.md`.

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
4. **Production profile and CLI** (`production_profile.py`) — a strict,
   fail-closed validator for the deployment profile around the overlays. It
   refuses co-located or alias-collapsed domains, hosts or a broker holding
   `k` envelopes/unlock factors, a provider holding `k` envelopes or `k`
   unlock factors, duplicate salts/nonces, sandbox or in-process or
   local-broker providers, hardware without an independent verifier,
   unauthenticated or unpinned brokers, unreachable/unsigned/non-append-only
   audit, malformed or hostless audit/anchor endpoints, blank or unsafe anchor
   key IDs, unreachable/non-independent anchors, private key files with group
   or world bits, private key files inside the project tree, and diagnostic-only
   profiles. `bubble-production-check` returns JSON and exit 0 only when every
   check passes.
5. **Complete ERA production flow** (`era_production_flow.py`) — wires the
   production overlays through pinned Bubble ERA primitives end to end:
   profile gate, k-of-n root split, custodians and anchored surfacing,
   amphibious quorum, `era_custody` reconstruction and the era vault
   (`EpochStore.create()` plus `bubble_life.seal()`), `era_kdf` field binding,
   germline-approved rotation, new split and re-seal, old/new root separation,
   and ERA store shred refusal where the random era key is destroyed. The flow
   returns a named check report and `assert_era_flow` fails closed on any false
   check. Passing `terminal_custodian` additionally runs the custodian-bound
   `era_vault.TerminalEraVault` path: seal/open, terminal destroy, refusal after
   destroy, and refusal after restoring a pre-destroy index backup. The legacy
   share-derived `era_vault` functions remain the `EpochStore` path and retain
   the E1 limits; `TerminalEraVault` is terminal only with a real non-exportable
   custodian and no restorable key backup. `ReferenceCustodian` is a test double.
6. **Phase 2 broker and audit** (`broker_service.py`, `broker_client.py`,
   `audit_log.py`) — an out-of-process broker engine and Unix-socket transport
   with hybrid-signed caller requests, per-caller operation/algorithm policy,
   persistent nonce and rate state, request body bounds, replay refusal, and a
   pinned-key client that checks response signatures and request binding.
   `AuditLog` writes fsynced hybrid-signed hash-chained records (mode 0600),
   authenticates the anchor receipt under the witness verification key, and
   requires the validated receipt before `append` returns; unsigned echo
   receipts, missing verification keys and anchor failures roll the record
   back by truncation. Audit-and-anchor happens before authority is returned.
   Signing is a software signer fixture, not an HSM claim.
7. **Phase 3 separate-host witness** (`witness.py`) — a durable monotonic head
   witness with its own key and store. It refuses same-host construction
   (case-insensitive and trailing-dot host normalisation), rollback, sequence
   gaps and same-sequence digest conflicts, reloads persisted head state under
   a cross-process lock before every read or write so a stale instance cannot
   overwrite a newer head, returns verifiable signed receipts and treats an
   identical retry as idempotent. Host separation is enforced on declared host
   names; this is an in-process reference seam, not remote attestation.
8. **Phase 3 ceremony and rotation** (`ceremony.py`, `ceremony_worker.py`,
   `rotation.py`) — a short-lived ceremony request bound to signed distinct
   domain approvals, one-time certificate and nonce replay state; a separate
   worker subprocess reconstructs the root only transiently through frozen
   `era_custody` and returns scoped era-key, era-vault seal or open results,
   refusing root-return actions and wrong root commitments. Rotation re-seals items in
   resumable persisted batches, verifies old/new plaintext equality before
   finalize and retirement, enforces routine vetoes, and requires signed owner
   authorisation plus threshold distinct signed quorum authorisations for
   revocations; caller-supplied boolean approvals are refused. Retirement is
   logical: old shares are not physically destroyed.
9. **Signer adapter contract** (`signer_adapter.py`) — a minimal
   `SignerProvider` boundary with an opaque `KeyRef`, strict health check and
   pinned identity, message-bound statement verification in the broker. The
   reference `SoftwareSigner` stays a fixture; KMS and PKCS#11 adapters remain
   future work. See `docs/ADAPTERS.md`.
10. **TLS mutual-authentication transport** (`transport_tls.py`) — TLS 1.3-only
    broker channel with server and client certificate verification, CA,
    EKU/expiry, server name/SAN checks, exact client Common Name matching the
    signed caller id, disabled session tickets, total exchange/request
    deadlines, bounded request/response framing, serialised engine calls,
    owner-only private key files on POSIX, mandatory fresh CRL checks and
    optional fail-closed OCSP checks. See `docs/TRANSPORT-TLS.md`.
11. **Remote witness client and TLS service** (`witness_client.py`,
    `witness_service.py`) — a TLS 1.3 mutual-authentication witness channel
    that wraps the durable `Witness` store, pins the witness public key,
    authenticates client Common Name against an allowlist and the request
    caller id, enforces total deadlines and bounded framing, and verifies
    every receipt and its stream/sequence/digest binding before returning it.
    It exposes `anchor` and `checkpoint` only; the witness retains the latest
    head per stream and does not offer history. See
    `docs/WITNESS-TRANSPORT.md`, `docs/WITNESS-AUTHORITY.md` and
    `docs/RETENTION.md`.

## Honest limits

- Software custody, not hardware non-exportability: a host holding a threshold
  of shares, or a compromised quorum/ceremony host, can still reconstruct what
  it is authorised to use. The ceremony worker is a separate subprocess on the
  same host by default; it is not a separate security domain or HSM.
- The governance key is a single in-memory key pair in these fixtures. A
  production germline needs threshold custody; otherwise its compromise is a
  denial-of-service or malicious-rotation risk.
- Phase and domain identities are registered metadata, not remote attestation.
  A missing surfacing record proves only that nothing was submitted.
- The witness and audit anchor are reference implementations on declared host
  names. The remote witness service adds a TLS 1.3 mutual-authentication
  channel and pinned-key receipt verification; the systemd unit is a
  packaging template and ships the reference witness launcher
  (`deploy/reference/run_witness.py` with `src/witness_launcher.py`), with
  provisioning and timed drills still Stage 4 work; a production deployment
  must operate the witness on a separately controlled host, account and key.
  It is "operationally separate", not independent or remotely attested, and it
  retains only the latest receipt per stream, not a history.
- The production profile validates declarations. Reachability booleans,
  topology, provider kind and file modes are not live probes; deployment
  preflight must observe them. The broker Unix transport requires `AF_UNIX`
  (POSIX); the TLS transports require a fresh CRL for each peer CA on every
  handshake and support optional fail-closed OCSP; the POSIX owner-only key
  file check is skipped on Windows. The software signer and in-process witness
  are test seams, not production assurance.
- Rotation retirement does not erase old shares. Old ciphertext remains
  readable with the old root until re-sealed and the old shares are destroyed
  through the existing independent destruction path.
- Terminal era destruction is available in this overlay through
  `era_vault.TerminalEraVault` (and the optional `terminal_custodian` argument
  to `run_era_flow`), backed by the pinned core `era_destroy` module. It needs
  a real non-exportable custodian with no restorable key backup; the shipped
  `ReferenceCustodian` is a test double. The share-derived `era_vault`
  functions remain the legacy `EpochStore` path and retain the E1 limits in
  the core ERRATA.
- No physical-entropy, AI-proof, quantum-proof or hardware-equivalence claim is
  made. The hybrid signatures use library CSPRNG keys and fail closed when
  ML-DSA-65 is unavailable.
- This is same-author work; it is not a third-party audit or an independent
  security review.
- Stage 4 live issuance remains outside scope and adopter-owned.

## Test and build

```bash
# Python 3.12 with cryptography 51.x; BUBBLE_SRC points at the pinned Bubble v1.0.1 src tree
python -m pytest -q
python scripts/mutation_check.py
python -m build --no-isolation
# after installing the wheel, or with PYTHONPATH=src:
bubble-production-check --profile examples/production-profile.json \
  --topology examples/production-topology.json --json
```

Expected on Windows: 259 tests run: 256 pass with 3 skipped (248 passed before
the eight terminal-vault and optional-flow tests; `AF_UNIX` unavailable,
the POSIX-only private key mode test and the POSIX-only mlock test); the three
skips are platform-specific to Windows. The mutation check catches all 225 listed guards and restores
every source file with a matching SHA-256; the wheel builds locally and
exposes the `bubble-production-check` console script.

Docs: [production hardening overview](docs/PRODUCTION-HARDENING.md),
[threat model](docs/PRODUCTION-THREAT-MODEL.md),
[TLS transport](docs/TRANSPORT-TLS.md),
[witness transport](docs/WITNESS-TRANSPORT.md),
[witness authority](docs/WITNESS-AUTHORITY.md),
[retention](docs/RETENTION.md),
[non-claims](docs/PRODUCTION-NON-CLAIMS.md),
[runbook skeleton](docs/OPERATIONS-RUNBOOK.md),
[shadow pilot plan (not active)](docs/SHADOW-PILOT.md).

## Related

<!-- related:begin -->
Part of the AlgoVoi **security** category — [browse the security category](https://github.com/chopmob-cloud?tab=repositories&q=topic%3Asecurity).

- [`algovoi-bubble`](https://github.com/chopmob-cloud/algovoi-bubble): the Bubble protocol reference release (v1.0.1 current)
- [`algovoi-bubble-production-ts`](https://github.com/chopmob-cloud/algovoi-bubble-production-ts): TypeScript port of the post-v1 production overlays, bound to the pinned v1.0.1 core
- [`algovoi-bubble-production-go`](https://github.com/chopmob-cloud/algovoi-bubble-production-go): Go port of the post-v1 production overlays, bound to the pinned v1.0.1 core
- [`algovoi-bubble-production-rust`](https://github.com/chopmob-cloud/algovoi-bubble-production-rust): Rust port of the post-v1 production overlays, bound to the pinned v1.0.1 core
- [`algovoi-agent-trust-bench`](https://github.com/chopmob-cloud/algovoi-agent-trust-bench): the open adversarial x402 security test suite
- [`algovoi-secure-hub`](https://github.com/chopmob-cloud/algovoi-secure-hub): the self-hosted security and trust hub
- [`algovoi-advisories`](https://github.com/chopmob-cloud/algovoi-advisories): Public security advisories for AlgoVoi software and services
- [`algovoi-fabric`](https://github.com/chopmob-cloud/algovoi-fabric): Security composition core for agentic commerce
- [`algovoi-keystone`](https://github.com/chopmob-cloud/algovoi-keystone): the Keystone L2 SDK
- [`algovoi-substrate`](https://github.com/chopmob-cloud/algovoi-substrate): the JCS (RFC 8785) canonicalisation substrate underneath

_Foundation: [`algovoi-keystone`](https://github.com/chopmob-cloud/algovoi-keystone) (Keystone L2 SDK), [`algovoi-substrate`](https://github.com/chopmob-cloud/algovoi-substrate) (JCS substrate)._
<!-- related:end -->
