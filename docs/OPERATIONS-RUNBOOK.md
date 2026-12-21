# Operations runbook skeleton

Status: skeleton for Phase 4. No service deployment is shipped yet. This page
lists the checks an operator must complete before a deployment can be called
production-ready; it is not evidence that they have been drilled.

## Pre-deployment

1. Generate a profile JSON and topology JSON (see `examples/` for shape).
2. Run `bubble-production-check --profile ... --topology ... --json` and
   require exit 0 and `"ok": true`.
3. Replace every declaration with an observed preflight result before signing
   off: audit and anchor reachability, broker endpoint, pinned broker
   fingerprint, key file modes and host placement.
4. Confirm each custodian domain holds at most one share envelope and one
   unlock factor, and that the broker holds fewer than `k` of each.
5. Confirm the anchor runs on a separate host and key from the broker and all
   custodian domains.
6. Supply unlock factors out of band; never store them beside envelopes.

## Rotation

1. Record the current soma generation, era and commitments.
2. Obtain a germline-approved rotation plan (`rotation.plan_rotation`) over the
   old and new commitments and choose routine or revocation mode.
3. Run `RotationManager.reseal_batch` over active items until every item is
   re-sealed. Batches persist atomically and can resume after a crash.
4. Call `verify_reseal()` and require every old/new plaintext pair to match
   before `finalize()`. Routine rotations stop on a valid veto; revocation
   requires a signed owner authorisation and threshold distinct signed quorum
   authorisations (boolean approval flags are refused).
5. Call `retire_old_root()` only after finalize. Retirement is logical: old
   shares are not physically destroyed. Retire or destroy old shares through
   the existing independent destruction path, and warn that unopened old
   ciphertext remains old-root readable.

## Ceremony and broker operations

- Run the broker with `BrokerUnixServer` on a POSIX host, socket mode 0600 and
  peer-credential allowlisting where available; pin the broker fingerprint in
  `BrokerClient` and keep caller private keys off the broker host.
- Keep `AuditLog` anchored before returning authority; if anchoring fails, stop
  privileged operations and reconcile the audit log head with the witness.
  Supply the witness verification key (`anchor_public`) or use the bound
  witness anchor; unsigned echo anchor callables are refused. For a remote
  witness, use `WitnessClient` with the pinned witness public key and a client
  certificate whose exactly one Common Name is in the service allowlist and
  matches the configured `caller_id`; the service exposes `anchor` and
  `checkpoint` only and retains the latest head per stream. Confirm
  `audit.jsonl` is mode 0600 and the witness store is on a separately operated
  host and account, not the broker host.
- TLS revocation: provide a fresh CRL for each client and server CA at
  `<ca-file>.crl` (or configure an explicit `TLSRevocationPolicy`), with a
  future `nextUpdate`; add an `ocsp_url` only when the responder is operated
  and tested. On certificate rotation, replace the leaf/key or CA files,
  atomically replace the CRL and restart the listeners; a revoked serial must
  refuse new connections and fail closed. See `docs/TRANSPORT-TLS.md`.
- For revocation, collect a hybrid-signed owner authorisation and at least the
  configured threshold of distinct signed quorum authorisations bound to the
  revocation action; do not pass boolean approval flags. A routine veto cannot
  authorise a routine rotation and does not replace the signed revocation
  proofs.
- Ceremony requests are short lived and carry one-time certificate and nonce
  values; approvals must come from distinct registered domain keys. Confirm the
  worker is the intended subprocess and that no root-return action is
  configured. A worker refusal consumes the certificate; issue a new request.

## Lost material and outages

- Lost share or unlock factor: do not lower `k` or `min_domains` in place.
  Rotate to a new root and re-split with a fresh ceremony.
- Broker or anchor outage: privileged operations must fail closed; I9
  destruction must remain available and independent.
- Audit chain or anchor mismatch: stop privileged operations, preserve logs and
  treat as incident evidence. Do not delete or rewrite the audit sink.

## Incident response

- Suspected host compromise: isolate the host, preserve memory/logs where
  lawful, rotate affected keys and add a new germline/soma lineage.
- Stolen share or collusion report: rotate root, re-seal active data, retire
  old shares and record the incident in the audit chain.
- Witness equivocation or rollback: compare anchored heads with the local
  chain, fail closed and escalate before resuming authority operations.

## Evidence to retain

Profile and topology files, CLI JSON output and exit code, preflight probe
outputs, rotation approval statement, re-seal verification record, audit chain
head and external anchor receipt. None of these is an independent audit; state
the scope and operator clearly.
