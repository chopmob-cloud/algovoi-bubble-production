# TLS mutual-authentication broker transport

`src/transport_tls.py` adds a TLS 1.3 mutually authenticated channel for the
existing signed broker request/response protocol. It is the transport slice of
Milestone 2; it does not change `BrokerEngine`, the signed request payload or
the audit format.

## Channel boundary

`BrokerTLSServer` wraps a `BrokerEngine` behind a TLS listener and
`BrokerTLSClientTransport` implements the client side of the newline-framed
canonical-JSON protocol, matching `UnixTransport`. It is a different channel
type from Unix or direct transports; there is no plaintext fallback flag.

The server and client both pin TLS 1.3 (`minimum_version` and
`maximum_version` set to `TLSv1_3`), require certificate verification and
disable TLS session tickets. The client verifies the server certificate chain
against the supplied CA file and checks the configured server name (defaulting
to the connect host) through the platform hostname/IP SAN check. The server
requires a client certificate signed by the supplied client CA and, after the
handshake, requires exactly one Common Name attribute and compares it with the
`payload.caller_id` of the signed request. A mismatch or malformed certificate
closes the connection without calling the broker engine.

Both sides additionally enforce the broker engine's existing signed-request
checks: caller allowlist, hybrid request signature, operation and algorithm
allowlist, timestamp skew, nonce replay and rate state, body digest and audit
evidence before authority. The broker response remains signed by the broker
key and checked against the client's pinned 64-hex fingerprint and request
digest.

Client exchanges and server request handling use one total deadline derived
from the configured timeout, not a per-read timeout: the remaining budget is
re-applied before connect, TLS handshake, each read and the response send, so
a slow-trickle peer cannot keep a connection or a `max_connections` slot alive
past the deadline.

## Revocation

`tls_revocation.py` performs a mandatory CRL check on every TLS handshake in
both directions (client checking the server certificate, server checking the
client certificate). Without an explicit `revocation=TLSRevocationPolicy(...)`,
the transport uses the sibling file `<ca-file>.crl` and verifies it with the
CA certificate in the CA file. An explicit policy can be supplied instead.

CRL checking fails closed on a missing, empty, unreadable or malformed CRL,
an issuer that does not match the peer certificate, a signature that does not
validate under the trusted issuer, a stale `nextUpdate`, a future `lastUpdate`,
or a revoked peer serial. The CRL file is reread on each handshake, so an
atomic CRL replacement takes effect on the next connection without restarting
the listener.

OCSP is optional and configured with `ocsp_url` on the policy. When configured,
a signed request is posted to the responder over HTTP or HTTPS with a total
deadline bounded by both the policy's `ocsp_timeout` and the remaining
transport exchange/request budget, and a bounded response; the response must be `SUCCESSFUL`, bind the peer
serial, have a fresh `thisUpdate`/`nextUpdate` window, carry a valid responder
signature under the trusted issuer key, and return `GOOD`. `REVOKED`, `UNKNOWN`,
malformed data, an unrecognised signature algorithm, non-200 HTTP status,
timeout, network failure or a bad signature fails closed and never falls back
to the CRL result. Delegated OCSP responder
certificates are not accepted in this slice; the responder must sign with the
issuer CA key. HTTPS responder connections use the platform trust store.

## Use

```python
from broker_client import BrokerClient
from broker_service import BrokerEngine
from transport_tls import BrokerTLSClientTransport, BrokerTLSServer

server = BrokerTLSServer(
    engine,
    "127.0.0.1",
    8443,
    certfile="/etc/algovoi/broker/server.pem",
    keyfile="/etc/algovoi/broker/server.key",
    client_ca_file="/etc/algovoi/broker/client-ca.pem",
)
server.start()

transport = BrokerTLSClientTransport(
    "127.0.0.1",
    server.port,
    server_name="broker.example",
    ca_file="/etc/algovoi/broker/server-ca.pem",
    certfile="/etc/algovoi/client/app-a.pem",
    keyfile="/etc/algovoi/client/app-a.key",
)
client = BrokerClient(
    caller_id="app-a",
    caller_keypair=caller_keypair,
    broker_public=broker_public,
    pinned_fingerprint=pinned_hex64,
    transport=transport,
)
response = client.request("health", key_id="k1", body={})
```

The client certificate Common Name must equal the signed request `caller_id`
(for example `app-a`). A deployment profile using `broker.transport: tls` with
`broker.authentication: mtls` or `signed_request` names the same policy; the
transport enforces both a client certificate and signed requests. The CA files
must have a fresh CRL at `<ca-file>.crl` unless an explicit `revocation`
policy is passed. For example, place `/etc/algovoi/broker/server-ca.pem.crl`
beside `/etc/algovoi/broker/server-ca.pem` and
`/etc/algovoi/broker/client-ca.pem.crl` beside the client CA file.

## Certificate lifecycle

Leaf certificates, private keys and CA files are loaded when the client or
server is constructed. Rotate a server leaf/key or CA by replacing the files
and restarting the listener; rotate a client leaf/key under the same CA by
replacing the client files, because the next connection loads them from the
client configuration. CRLs are reread per handshake, so replacing the CRL file
atomically does not require a restart; keep `nextUpdate` in the future and do
not let an expired or missing CRL sit in place. An OCSP policy is queried per
handshake. Never rely on a stale listener after an unplanned CA or leaf
compromise: rotate the affected files, restart the listeners and publish a CRL
that revokes the old serial.

## Refusals covered by tests

- plaintext connection to the TLS listener;
- missing client certificate;
- client certificate signed by an untrusted CA;
- client certificate without `clientAuth` EKU, a CA certificate used as a leaf,
  expired client certificate, missing Common Name or multiple Common Names;
- client Common Name that does not equal the signed request `caller_id`;
- TLS 1.2 clients and TLS 1.2-only servers;
- server certificate with wrong name/SAN, untrusted server CA, expired server
  certificate or client-only EKU;
- revoked client or server certificate, missing/empty/malformed/stale/
  future-dated/wrong-issuer/badly-signed CRL, CRL rotation and CRL reload;
- optional OCSP `GOOD`, `REVOKED`, `UNKNOWN`, malformed response, non-success
  status, wrong serial, stale/future window, invalid responder signature,
  non-200 HTTP status, timeout and network failure;
- substituted broker signing key over a valid TLS channel;
- replayed signed request over a new TLS connection;
- oversized request and oversized/malformed/empty broker response;
- slow-trickle client request and slow-trickle server response exceeding the
  total deadline, including release of the only connection slot;
- non-owner-only private key files on POSIX (group or world bits refused);
- invalid configuration values, missing files and hostile path objects.

## Limits

- Revocation requires a fresh CRL for the configured CA on every handshake;
  there is no opt-out flag in the transport. If no explicit policy is passed,
  the CRL path is the CA file path plus `.crl`, so a deployment that forgets to
  provision that file fails closed at startup and handshake rather than
  skipping revocation. OCSP is optional and never replaces the CRL requirement.
- Transport-level TLS refusals close the connection before `BrokerEngine` is
  called, so they do not write broker audit records; deployment monitoring must
  observe TLS listener/handshake failures separately.
- On Windows the POSIX owner-only key file mode check is not enforced; the
  clean-room Linux gate exercises it.
- Server certificate/key and CA rotation require restarting the broker or
  witness server; client leaf/key rotation under the same CA is accepted when
  the new client files are loaded at construction. CRL files are reread per
  handshake; OCSP is queried per handshake. A live listener does not hot-reload
  its leaf certificate, private key or CA file.
- The server serialises broker engine calls with a lock, preserving the
  engine's single-request semantics; TLS handshakes are handled concurrently up
  to `max_connections` (16 by default, maximum 128).
- This is a same-author reference transport, not an independent audit. The
  remote witness client and separately operated witness service remain to be
  built.
