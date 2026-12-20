# Retention and deletion boundaries

This page records the intended retention rules for audit, witness and custody
material in the production profile. It is a design record, not legal advice;
an operator must confirm jurisdiction-specific duties before a pilot.

## Audit records

- `audit.jsonl` is an append-only signed hash chain at mode 0600. Each accepted
  record is fsynced and anchored before authority is returned.
- Keep audit records for the retention period defined in the deployment profile
  and at least as long as any anchored head may be used as evidence. Do not
  delete or rewrite a live audit sink. Archive a closed segment with its head
  receipt and verify the chain before relying on it.
- A truncation caused by failed anchoring is a refusal rollback, not a
  retention deletion; the broker returns no authority for that operation.

## Witness store

- The witness store (`witness.json` by default) holds the latest
  `(sequence, digest, receipt)` per stream at mode 0600. It is backed up with
  its key material in a separate custody domain from the broker.
- The service retains only the latest receipt per stream. If history is
  required, retain signed receipts received by the broker or add an append-only
  receipt journal in a later slice; do not describe the current service as
  keeping history.
- Keep the witness key and store until every receipt that depends on it is no
  longer needed. Key retirement must preserve old public keys for verifying
  historical receipts.

## Custody material

- Share envelopes, unlock factors and ceremony records follow the deployment
  policy and the retention period agreed for the pilot. The broker must not
  hold `k` envelopes or `k` unlock factors; the profile enforces the declared
  counts.
- Old root shares and old ciphertext are not erased by rotation. Retirement is
  logical; destroy old shares only through the independent I9 destruction path
  and record the destruction separately. Old unsealed ciphertext remains
  readable with the old root until re-sealed.
- Ceremony requests are short lived and one-time; expired requests are refused
  rather than retained as usable authority.

## Backups

- Back up the broker audit log and witness store separately, encrypt backups,
  restrict restore credentials to the owning role, and record restore drills in
  the operations evidence. A backup is not evidence until a restore has been
  verified and its head matches the anchored head.
- Do not store unlock factors beside share envelopes. Backup retention must
  match the profile's separation rules.

## Deletion

- Stage 4 live issuance and adopter key custody are out of scope. No deletion
  procedure in this repository authorises destruction of a live adopter's
  records; the adopter owns that policy.
- I9 destruction remains available when the broker or witness is down, and
  overlays never destroy shares as a side effect of a failed anchor or a
  missing surfacing record.
