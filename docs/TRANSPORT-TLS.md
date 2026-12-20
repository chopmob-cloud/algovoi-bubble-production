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
transport enforces both a client certificate and signed requests.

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
- substituted broker signing key over a valid TLS channel;
- replayed signed request over a new TLS connection;
- oversized request and oversized/malformed/empty broker response;
- slow-trickle client request and slow-trickle server response exceeding the
  total deadline, including release of the only connection slot;
- non-owner-only private key files on POSIX (group or world bits refused);
- invalid configuration values, missing files and hostile path objects.

## Limits

- Certificate revocation (CRL) and OCSP checking are not implemented in this
  slice. Trust is withdrawn by reissuing the CA/certificate configuration;
  revocation checking is a deployment gap to close before production use.
- Transport-level TLS refusals close the connection before `BrokerEngine` is
  called, so they do not write broker audit records; deployment monitoring must
  observe TLS listener/handshake failures separately.
- On Windows the POSIX owner-only key file mode check is not enforced; the
  clean-room Linux gate exercises it.
- Server certificate rotation requires restarting `BrokerTLSServer`; client
  certificate rotation under the same CA is accepted on the next connection.
- The server serialises broker engine calls with a lock, preserving the
  engine's single-request semantics; TLS handshakes are handled concurrently up
  to `max_connections` (16 by default, maximum 128).
- This is a same-author reference transport, not an independent audit. The
  remote witness client and separately operated witness service remain to be
  built.
