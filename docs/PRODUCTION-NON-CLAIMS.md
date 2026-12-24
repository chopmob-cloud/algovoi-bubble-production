# Production non-claims

The software-only production strand must not be described as any of the
following. These are standing non-claims for this package, its README and any
summary derived from it.

- Not non-exportable, hardware equivalent, tamper resistant or an HSM
  substitute. A running software key can be copied by root, a debugger, a core
  dump, swap or a VM snapshot.
- Not physical entropy, AI-proof or quantum-proof. Hybrid signatures use
  library CSPRNG keys; the ERA KDF, seal format and I9 path are unchanged from
  pinned v1.0.1.
- Not protection against `k` colluding custodians or `k` driven approvers.
  Distinct domains, policy, audit and fast rotation reduce duration and blast
  radius, not the threshold.
- Not an independent security audit. This is same-author internal work and
  red-team-style probe results are internal testing results.
- Not live issuance and not an adopter-owned Stage 4 path. No runtime flag or
  action path lifts the Stage 4 boundary.
- Not a claim that delegated OCSP responder certificates, external CA
  revocation feeds or live certificate rotation without restart are supported.
  The reference transports require a fresh CRL on every handshake and accept
  OCSP only from a responder signing with the issuer CA key.
- Not a claim that declared reachability, topology, file modes or independent
  hosts are remotely attested. Phase 1 validates declarations; the broker,
  ceremony worker, rotation re-seal and TLS witness service are follow-on
  reference work. The witness service is operationally separate packaging, not
  a third-party independent service, and keeps only the latest head per
  stream, not history.

Corresponding design requirements:

- Missing surfacing records quarantine a domain and raise a rotation alarm.
  They never destroy shares, never reshape shares and never block I9.
- Threshold governance is not a claim that one in-memory governance key is
  sufficient; its compromise is a denial-of-service or malicious-rotation risk
  until a threshold ceremony holds it.
- Old ciphertext that was not re-sealed remains readable with the old root.
  Rotation changes the lineage; it does not erase copied ciphertext.
