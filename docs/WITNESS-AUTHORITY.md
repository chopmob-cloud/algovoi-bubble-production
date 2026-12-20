# Witness authority and limits

This page states what a witness receipt proves, what it does not prove, and
where the boundary of the reference witness service lies.

## What the witness is

`witness.py` is a durable monotonic head anchor. It stores the latest
`(sequence, digest, receipt)` for each stream under its own key and store,
refuses rollback, sequence gaps and same-sequence digest conflicts, and signs
an anchored receipt with a hybrid Ed25519 + ML-DSA-65 statement.

`witness_service.py` exposes that store through a TLS 1.3 mutual-authentication
service. `witness_client.py` calls it with an authenticated, bounded request and
verifies every returned receipt under the pinned witness public key before
returning it to `AuditLog`.

## What a receipt proves

A receipt returned by `WitnessClient` proves that, at the time the receipt was
created, the holder of the witness key recorded that exact `stream_id`,
`sequence`, `digest`, `previous_digest` and `anchor_id` as the stream head.
The client checks the hybrid signature, the schema and the requested stream,
sequence and digest binding before returning the receipt. `AuditLog` checks the
receipt again before an audit record is accepted.

## What it does not prove

- It does not prove that the witness host is operated by an independent third
  party. In this repository the witness is **operationally separate** when it
  runs with its own key, store, account and host. Reserve "independent" for a
  third-party operator.
- It does not prove that the witness is honest for all history. It proves the
  signed head it returns. A witness that signs conflicting heads is detected by
  comparing anchored heads, not prevented by one receipt.
- It does not retain history. The `Witness` store keeps only the latest receipt
  per stream, so the remote service exposes `anchor` and `checkpoint` only and
  does not offer a history request. An append-only receipt journal is future
  work if history is required.
- It does not provide remote attestation of the witness host or its key
  custody. The host separation in the `Witness` constructor is checked on
  declared host names; the TLS service enforces network authentication but not
  the operator's platform integrity.
- It does not make the broker's audit log tamper-proof. It anchors the head so
  truncation or substitution can be detected when heads are compared.

## Failure semantics

If anchoring fails, `AuditLog` rolls back the record and the broker returns no
authority. If the witness is unreachable or refuses an anchor, privileged
operations must stop. I9 destruction remains independent and must not depend on
the witness service.

A receipt is accepted only from the configured TLS peer, with a valid client
certificate whose exactly one Common Name is in the server allowlist and equals
the request `caller_id`, and only if the receipt verifies under the pinned
witness public key and binds the request fields.

## Wording

Use "operationally separate witness service" for this deployment. Do not call
it "independent", "remote attestation", "tamper-proof" or "audited" until a
third party operates it or an external audit covers it.
