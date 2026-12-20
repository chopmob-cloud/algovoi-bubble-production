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
2. Obtain a germline-approved rotation over the old and new commitments.
3. Keep the old root until every active record has been re-sealed with the new
   root and the new seals are verified. This is Phase 3 work; the current
   overlay only applies the lineage change.
4. Retire the old shares only through the existing destruction path. Warn that
   unopened old ciphertext remains old-root readable.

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
