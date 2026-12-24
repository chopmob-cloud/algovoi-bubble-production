# Signer adapter contract

The production broker talks to signing implementations through
`signer_adapter.SignerProvider`. This is the first adapter seam in the
post-v1 production line; it does not change the pinned Bubble v1.0.1 core or
the ERA custody format.

## Contract

| Member | Contract |
|---|---|
| `algorithm_id` | Must equal `bubble-production-hybrid-v1`; any other value is refused at broker construction, and later mutation is refused before approval. |
| `key_id` | Stable bounded token matching the broker's signer map key; `key_ref.key_id` must also match. |
| `key_ref` | A `KeyRef(key_id, version)` value; no private key material crosses the boundary, and the reference is pinned at construction. |
| `public` | `HybridPublicKey` with Ed25519 and ML-DSA-65 public keys; the key is pinned at construction and used for verification. |
| `health()` | Returns exactly `True` only while the provider is ready to sign. Any other value, or an exception, refuses the operation. |
| `sign(message)` | Returns a hybrid-signed statement over non-empty bytes with payload `{"message_hex": message.hex()}`. The broker verifies it under the pinned `public` key before returning authority. |

`KeyRef` carries an opaque identifier and version only. Private key bytes,
PKCS#11 session handles and KMS credentials stay inside the adapter object and
are never passed to or returned by the broker.

## Reference adapter

`SoftwareSigner` implements the contract for tests and local reference use.
It is a software fixture, not an HSM or custody claim. Existing broker callers
that use `broker_service.SoftwareSigner` keep the same class, re-exported from
`signer_adapter`.

## Broker behaviour

- Signer type, algorithm, key reference, key identifier and public key are
  checked and pinned when `BrokerEngine` is constructed. Identity and binding
  comparisons use exact builtin types and field values, not adapter-controlled
  equality overrides. A post-construction change to the adapter's identity, key
  reference or public key is refused with `sign provider binding changed`
  before approval or signing, and the binding is rechecked after `sign` before
  authority is returned.
- A signing statement must be an exact `dict` whose payload is an exact
  `dict` containing only `message_hex`, and must verify under the pinned public
  key with that payload equal to the requested message bytes. Replayed,
  wrong-key, malformed, subclass-tampered or differently bound statements are
  refused with `sign provider returned invalid statement`.
- An unhealthy adapter or a health exception refuses `public_key` and `sign`
  with `sign provider unavailable`; the refusal is audited and `sign` is not
  called. A raising adapter `public` property is refused without an uncaught
  broker crash.
- A refused `sign` leaves only the refusal audit record, never an authorised
  sign record. A successful sign is audited and anchored before the response
  is returned; an anchor failure rolls back and returns no authority.
- The broker does not import vendor KMS or PKCS#11 libraries into the caller
  process; later adapters must keep provider failures inside the adapter.

## Stage 3 capability gate

Decision D1 selects PKCS#11/SoftHSM as the first exercised backend and keeps
cloud KMS as a first-class selectable backend under the same `SignerProvider`
contract. The Stage 3 capability probe found that SoftHSM 2.6.1 supports
Ed25519 (`EDDSA`, `EC-EDWARDS-KEY-PAIR-GEN`) but does not advertise an
ML-DSA-65 mechanism, so the adapter uses a composite signer facade with one
classical key reference and one ML-DSA-65 key reference, each selectable from
PKCS#11 or KMS. The probe, versions and design decision are recorded in
`docs/SIGNER-CAPABILITY.md`.

## Signer composite facade

`src/composite_signer.py` implements `CompositeHybridSigner`, which composes
one Ed25519 half and one ML-DSA-65 half behind `SignerProvider`. Each half is
selected by configuration from a `PKCS11SigningHalf` or `KmsSigningHalf`
`SigningBackend`. The facade pins both public halves at construction, checks
provider capability and health, produces the pinned hybrid statement, and
refuses malformed statements, provider failures, wrong roles and rotated keys
without leaking provider errors or handles. Contract tests are in
`tests/test_composite_signer.py`.

## Not yet built

- Concrete cloud KMS client backend and live-provider capability checks.
- Per-call provider timeout enforcement in the composite facade; a provider that
  never returns still blocks the caller until the concrete client adds its own
  bounded timeout.
- Stage 3 Qwen review and the follow-up red-team retest after the mutation,
  object-presence and documentation updates.

The remote witness client and separately operated TLS witness service are built
and documented in `WITNESS-TRANSPORT.md`. The TLS 1.3 mutual-authentication
broker transport is built and documented in `TRANSPORT-TLS.md`.
