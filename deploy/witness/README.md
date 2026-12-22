# Separately operated witness packaging

`witness_service.WitnessTLSServer` wraps the durable `Witness` store. This
directory holds the systemd packaging template and operator notes for running
it as an operationally separate service. The reference launcher is
`deploy/reference/run_witness.py` with `src/witness_launcher.py`; timed drills
remain Stage 4 work and this template does not claim to be a drilled
deployment.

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

`deploy/reference/run_witness.py` is the installed entrypoint for the unit. It
requires these environment names, as shown in `witness.env.example`:
`BUBBLE_WITNESS_KEY_FILE`, `BUBBLE_WITNESS_STATE_PATH`,
`BUBBLE_WITNESS_HOST`, `BUBBLE_WITNESS_BROKER_HOST`,
`BUBBLE_WITNESS_BIND_HOST`, `BUBBLE_WITNESS_PORT`,
`BUBBLE_WITNESS_CERTFILE`, `BUBBLE_WITNESS_KEYFILE`,
`BUBBLE_WITNESS_CLIENT_CA_FILE`, `BUBBLE_WITNESS_ALLOWED_CALLERS`,
and `BUBBLE_WITNESS_STREAM_GRANTS`.
The launcher loads the owner-only hybrid key seeds, refuses memory-lock failure
on Linux, and stops cleanly on SIGTERM/SIGINT.

## Health and outage

A refused connection, failed anchor or invalid receipt must stop privileged
broker operations. I9 destruction must remain available while the witness is
down. Record the witness host, key identifier, store path, certificate expiry
and backup location in the deployment evidence.
