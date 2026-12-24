# Signer capability gate: PKCS#11/SoftHSM

Date: 2026-12-21

## Decision D1

Both **PKCS#11/SoftHSM** and **cloud KMS** are supported signer backends under
the same `SignerProvider` contract, selected by deployment configuration. D1
records **PKCS#11/SoftHSM as the first backend** exercised in the Stage 3
clean-room, because it can be tested without a cloud account; cloud KMS is a
first-class second backend, not a fallback or a later substitute. The adapter
must not hard-code one vendor.

The composite facade therefore accepts either backend for each half:
- a PKCS#11 half backed by a token session, or
- a KMS half backed by a provider client.

An operator chooses PKCS#11 or KMS per half through configuration; both paths
must pass the same contract, capability, negative and mutation tests. This
decision does not change the hybrid algorithm, the pinned Bubble v1.0.1 core
or the ERA custody format.

## Probe

Probe evidence is in
`C:/algo/red-team-results/bubble-production-0.1.0-stage3-capability/`:
`capability.txt` sha256
`6a0bb64e52847044f73753459c5a2539358340e585743d6a8747be8a2dd1a5e0`,
built from `Dockerfile` and `probe.sh` in the same folder. The probe ran on the
campaign server in a `python:3.12-slim` container with the distribution
`softhsm2` and `opensc` packages and a fresh SoftHSM token.

Observed versions:

- OpenSSL `3.5.10` (1 Dec 2026).
- SoftHSM `2.6.1`.
- Module `/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so` present.

Observed mechanisms relevant to the hybrid suite:

- `EDDSA`, `keySize={256,456}`, `sign`, `verify`.
- `EC-EDWARDS-KEY-PAIR-GEN`, `keySize={256,456}`, `generate_key_pair`.
- A `edwards25519` key pair generated successfully in the token; the private
  object was reported as `sensitive`, `always sensitive`, `never extractable`,
  `local` with label `ed25519-test`.
- No `ML-DSA`, `DILITHIUM`, `SLH-DSA`, `SPHINCS` or `FALCON` mechanism was
  listed by `pkcs11-tool --list-mechanisms`.

## Result and composite design

The probe supports the classical Ed25519 half in SoftHSM and does not support
the ML-DSA-65 half of `bubble-production-hybrid-v1`. Under I10 there is no
classical-only fallback. SoftHSM alone therefore cannot satisfy the hybrid
signer contract, and the Stage 3 adapter must not claim that it does.

Stage 3 will use a composite signer facade behind the existing
`SignerProvider` boundary, with PKCS#11 and cloud KMS as selectable backends:

- one classical Ed25519 key reference and one ML-DSA-65 key reference, each
  backed by either a PKCS#11 token or a cloud KMS provider chosen by
  configuration;
- the PKCS#11 backend holds keys in the token and never returns private key
  material; the KMS backend holds opaque key identifiers and credentials only
  inside the adapter process;
- both halves sign the exact `sign_binding` message
  `bubble-sig-v1|bubble-production-hybrid-v1|era=0 || sha256(payload)` and the
  combined statement must verify under the pinned `HybridPublicKey`;
- missing capability, an unhealthy or missing half, a key-reference mismatch,
  a provider timeout or a malformed half signature fails closed before any
  authority is returned;
- no private key bytes, PKCS#11 session handles, PINs, KMS credentials or
  provider tokens cross the adapter boundary or enter audit records,
  exceptions or response bodies.

Parity is required: the contract and negative suites run against the software
fixture, PKCS#11/SoftHSM and a cloud KMS backend where available, and a backend
that cannot produce both halves is refused at adapter construction with a
capability error, not silently used for one half. Physical HSM remains optional
and is not claimed unless a token is actually exercised.

## Implemented

- `src/composite_signer.py`: `CompositeHybridSigner`, `SigningHalf`,
  `SigningBackend`, `PKCS11SigningHalf` and `KmsSigningHalf`; contract tests
  in `tests/test_composite_signer.py`.
- `src/pkcs11_backend.py`: `PKCS11TokenBackend` over a token library with
  pinned key references, CKA_ID/label lookup, Ed25519 EdDSA signing and
  fail-closed capability checks; fake-library tests in
  `tests/test_pkcs11_backend.py`.
- Real SoftHSM 2.6.1 clean-room exercise of `PKCS11TokenBackend` at commit
  `0d96138`: 32-byte public key, 64-byte Ed25519 signature verified with
  `cryptography`; `pqc_capability=false`.
- Red-team Stage 3 probe at `0d96138`: PASS, 0 findings, 1237 checks.
- Local Windows suite: 210 passed, 2 skipped.

## Next build steps

1. Add the concrete cloud KMS `SigningBackend` client with pinned key
   references, bounded timeouts, provider capability and health checks, and a
   live-provider parity test.
2. Add mutation coverage and negative tests for provider timeouts, credential
   leakage, backend substitution and downgrade.
3. Run the Qwen review and a follow-up red-team test for the cloud KMS client,
   mutation guards and note-driven fixes.
