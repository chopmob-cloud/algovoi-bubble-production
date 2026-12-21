# Signer capability gate: PKCS#11/SoftHSM

Date: 2026-12-21

## Decision D1

The first concrete signer target for Stage 3 is **PKCS#11 first, using
SoftHSM 2.6.1 in the Linux clean-room**. This keeps the capability gate and
adapter tests exercisable without a cloud KMS account. KMS remains a later
adapter target. This decision does not change the hybrid algorithm, the frozen
Bubble v1.0.0 core or the ERA custody format.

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
`SignerProvider` boundary:

- one PKCS#11 key reference for the Ed25519 half, held in the token and used
  through a provider session that never returns private key material;
- one ML-DSA-65 key reference for the PQC half, provided by a second backend
  that genuinely supports ML-DSA-65 (a token that advertises it, or a KMS
  target once selected); the software fixture may appear only in tests and
  must be labelled as the software half, never as hardware custody;
- both halves sign the exact `sign_binding` message
  `bubble-sig-v1|bubble-production-hybrid-v1|era=0 || sha256(payload)` and the
  combined statement must verify under the pinned `HybridPublicKey`;
- missing capability, an unhealthy or missing half, a key-reference mismatch,
  a provider timeout or a malformed half signature fails closed before any
  authority is returned;
- no private key bytes, PKCS#11 session handles, PINs or provider credentials
  cross the adapter boundary or enter audit records, exceptions or response
  bodies.

The capability probe is rerun as part of the Stage 3 clean-room gate. A token
that cannot produce both halves is refused at adapter construction with a
capability error, not silently used for one half. Physical HSM remains optional
and is not claimed unless a token is actually exercised.

## Next build steps

1. Add the PKCS#11 half interface and composite signer adapter with explicit
   capability check, pinned key references and fail-closed health/sign paths.
2. Add contract and negative tests, including provider timeout, unavailable
   provider, substituted key reference, downgrade and private-material leak
   checks, plus mutation coverage.
3. Run the adapter and capability probe in the Linux clean-room, then the
   independent model review and red-team Stage 3 probe.
