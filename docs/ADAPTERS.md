# Signer adapter contract

The production broker talks to signing implementations through
`signer_adapter.SignerProvider`. This is the first adapter seam in the
private production line; it does not change the frozen Bubble v1.0.0 core or
the ERA custody format.

## Contract

| Member | Contract |
|---|---|
| `algorithm_id` | Must equal `bubble-production-hybrid-v1`; any other value is refused at broker construction. |
| `key_id` | Stable bounded token matching the broker's signer map key. |
| `key_ref` | A `KeyRef(key_id, version)` value; no private key material cross the boundary. |
| `public` | `HybridPublicKey` with Ed25519 and ML-DSA-65 public keys. |
| `health()` | Returns exactly `True` only while the provider is ready to sign. Any other value, or an exception, refuses the operation. |
| `sign(message)` | Returns a hybrid-signed statement over non-empty bytes. The broker verifies it under `public` before returning authority. |

`KeyRef` carries an opaque identifier and version only. Private key bytes,
PKCS#11 session handles and KMS credentials stay inside the adapter object and
are never passed to or returned by the broker.

## Reference adapter

`SoftwareSigner` implements the contract for tests and local reference use.
It is a software fixture, not an HSM or custody claim. Existing broker callers
that use `broker_service.SoftwareSigner` keep the same class, re-exported from
`signer_adapter`.

## Broker behaviour

- Signer type, algorithm, key reference and key identifier are checked when
  `BrokerEngine` is constructed.
- An unhealthy adapter or a health exception refuses `public_key` and `sign`
  with `sign provider unavailable`; the refusal is audited and `sign` is not
  called.
- A statement that does not verify under the adapter's `public` key is refused
  with `sign provider returned invalid statement` and is never returned as
  authority.
- The broker does not import vendor KMS or PKCS#11 libraries into the caller
  process; later adapters must keep provider failures inside the adapter.

## Not yet built

- KMS adapter and provider capability check for Ed25519 plus ML-DSA-65.
- PKCS#11 or SoftHSM adapter.
- mTLS broker transport and remote witness client.

Those are the remaining Milestone 1 and Milestone 2 deliverables.
