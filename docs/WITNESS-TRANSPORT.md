# Witness TLS client and service

This document describes the authenticated remote witness channel added in the
M2 remote witness slice. It wraps the durable `Witness` store in
`witness_service.py` and calls it through `witness_client.py`.

## Channel boundary

The witness service is a separate channel type, not a flag on the broker
channel. It has its own port, certificate identity and allowlist. There is no
plaintext fallback and no shared broker endpoint.

## TLS and caller authentication

- Both client and server pin TLS 1.3 (minimum and maximum).
- The server requires a client certificate (`ssl.CERT_REQUIRED`), trusts only
  the configured client CA, and disables TLS session tickets (`num_tickets = 0`).
- The client verifies the server certificate against the configured CA, checks
  the hostname/SAN, requires server-auth EKU and a current validity period.
- The server reads the client certificate's Common Name. It must be exactly one
  Common Name, must be in `allowed_callers`, and must equal the request
  `caller_id`.
- Private key files must be owner-only on POSIX; configuration values are
  type- and range-checked and refuse booleans, control characters and
  non-finite timeouts.
- Every handshake performs the mandatory CRL check from `tls_revocation.py`,
  using an explicit `revocation=TLSRevocationPolicy(...)` or the sibling file
  `<ca-file>.crl`, and optionally a fail-closed OCSP check when `ocsp_url` is
  configured. The CRL is verified against the trusted CA, checked for
  freshness and checked for the peer serial; the OCSP response must be
  `SUCCESSFUL`, bind the peer serial, have a fresh validity window, be signed
  by the issuer CA key and return `GOOD`. Missing, malformed, stale, revoked or
  failed OCSP data closes the channel and never falls back to the CRL result.

## Protocol

Requests and responses are canonical JSON objects framed by a newline. Schema:
`bubble-production-witness-rpc-v1`.

`anchor`:
```json
{"schema":"bubble-production-witness-rpc-v1","operation":"anchor","caller_id":"app-a","stream_id":"broker-audit","sequence":1,"digest":"<64 lowercase hex>"}
```

Response:
```json
{"schema":"bubble-production-witness-rpc-v1","ok":true,"receipt":{"schema":"bubble-production-witness-v1", "...":"..."}}
```

`checkpoint`:
```json
{"schema":"bubble-production-witness-rpc-v1","operation":"checkpoint","caller_id":"app-a","stream_id":"broker-audit"}
```

Response carries `receipt` for the current head or `null` when the stream has
no anchored head. A witness refusal returns `{"ok":false,"error":"witness refused request"}`.

The service exposes `anchor` and `checkpoint` only. It does not expose the
history operation because `Witness` keeps only the latest receipt per stream;
see `WITNESS-AUTHORITY.md` and `RETENTION.md`.

## Client verification

`WitnessClient` pins the witness public key passed as `anchor_public`. Every
returned receipt is verified with `witness.verify_receipt` and must bind the
requested `stream_id`, `sequence` and `digest`. A missing, malformed,
wrong-key, wrong-stream or wrong-sequence receipt raises `WitnessClientError`;
no receipt is returned to `AuditLog` and no authority is granted.

`WitnessClient.anchor` has the `(stream_id, sequence, digest) -> receipt`
signature expected by `AuditLog`, so an audit log can pass `anchor=client.anchor`
with `anchor_public=witness.public`.

## Limits and bounds

- Request body: `MAX_WITNESS_REQUEST_BYTES` (4096) by default, configurable down
  to 1 via `max_request_bytes`; larger requests are closed without a response.
- Response body: `MAX_WITNESS_RESPONSE_BYTES` (32768); larger or malformed
  responses are refused by the client.
- One total monotonic deadline per client exchange and per server request,
  applied before handshake, reads and response send. Per-read timeout resets
  are not used.
- Server concurrency is bounded by `max_connections` (default 16, maximum 128)
  and witness operations are serialised inside the service; `Witness` also
  holds its own cross-process file lock and reloads state before each call.
- Mandatory CRL revocation checking and optional OCSP checking are configured
  as described above for both client and service. A missing or expired CRL
  stops the handshake. Delegated OCSP responder certificates are not accepted;
  the responder must sign with the issuer CA key. HTTPS responder connections
  use the platform trust store.
- No remote attestation and no history retention. Host separation is declared
  in the `Witness` constructor and enforced by deployment, not proved by TLS.
- Leaf certificate, key and CA rotation requires restarting the witness
  service; CRL files are reread per handshake and OCSP is queried per
  handshake. See `docs/TRANSPORT-TLS.md` for the shared lifecycle rules.

## Separately operated service

The reference packaging is in `deploy/witness/`. It runs the service under a
dedicated account, with its own state directory and key material, no broker
credentials, a read-only root, no new privileges and network access limited to
the broker caller. The unit is a packaging template and ships
`deploy/reference/run_witness.py` (with `src/witness_launcher.py`);
provisioning and timed drills remain Stage 4 work. The wording is
"operationally separate", not "independent", unless a third party operates
the host.
