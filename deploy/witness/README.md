# Separately operated witness packaging

`witness_service.WitnessTLSServer` wraps the durable `Witness` store. This
directory holds the systemd packaging template and operator notes for running
it as an operationally separate service. Full reference deployment, process
wrapper and timed drills are Stage 4 work; this template does not claim to be a
drilled deployment.

## Separation rules

- Run under a dedicated non-root account (`bubble-witness`) on a host separate
  from the broker and every custodian domain.
- Give the service its own witness key material, state directory, TLS
  certificate and backups. It must not hold broker caller keys, unlock factors,
  share envelopes or adopter credentials.
- Allow only the broker caller certificate Common Name in `allowed_callers`.
- Provision a fresh CRL beside the client CA at `<client-ca-file>.crl` (or pass
  an explicit `TLSRevocationPolicy`); the service fails closed at construction
  without it. Keep `nextUpdate` in the future and replace the CRL atomically
  when rotating certificates; leaf, key and CA rotation requires a restart.
- Use a read-only root filesystem, `NoNewPrivileges`, dropped capabilities,
  private temporary space and a network allowlist limited to the broker.

## Files

- `bubble-witness.service` — systemd unit template with state directory,
  private temp, read-only system protection, no new privileges and a restricted
  address family set.
- `witness.env.example` — non-secret configuration names. Certificate and key
  paths point at mode 0600 files outside the project tree; the witness store
  lives under `/var/lib/bubble-witness`.

The unit expects an operator-provided entrypoint that constructs a `Witness`
with the operator's key and opens `WitnessTLSServer` with the configured
certificate, key, client CA and allowlist. Do not start the service without
that entrypoint; the module is a library boundary, not a daemon yet.

## Health and outage

A refused connection, failed anchor or invalid receipt must stop privileged
broker operations. I9 destruction must remain available while the witness is
down. Record the witness host, key identifier, store path, certificate expiry
and backup location in the deployment evidence.
