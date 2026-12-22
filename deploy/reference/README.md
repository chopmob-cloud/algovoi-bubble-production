# Reference deployment (Stage 4)

Status: reference configuration for private validation. It is not a live
issuance deployment, not an external audit and not a claim about a physical
HSM.

## Layout

- Broker: Unix-domain socket listener only (no TCP listener), mode 0600,
  peer-UID allowlist. Its restricted address families are `AF_UNIX`,
  `AF_INET` and `AF_INET6` so it can make outbound TLS connections to the
  separately operated witness; inbound TCP is denied by the host firewall.
  State and audit log live under `/var/lib/bubble-broker` (systemd
  `StateDirectory`, mode 0700, UMask 0077). `RequiresMountsFor` and
  `AssertPathIsMountPoint` refuse start if the encrypted volume is absent.
- Witness: TLS 1.3 mutual-authentication service on a separately operated
  host/account, `AF_INET AF_INET6` only. Certificates and CRLs are under
  `/etc/bubble-witness/tls`; state is under `/var/lib/bubble-witness`.
- Both units use a dedicated non-root account, `NoNewPrivileges`,
  `ProtectSystem=strict`, `ProtectHome`, private `/tmp` and devices, dropped
  capabilities, `MemoryDenyWriteExecute`, a system-call filter, read-only
  system paths, `LimitCORE=0` and `LimitMEMLOCK` for page locking.
- Provide `ExecStart` launchers from the operator's packaging; they must build
  only the component named in their unit and read their environment file.
  The reference witness launcher is `deploy/reference/run_witness.py` with
  `witness_launcher.py`; it requires `BUBBLE_WITNESS_KEY_FILE`,
  `BUBBLE_WITNESS_STATE_PATH`, `BUBBLE_WITNESS_HOST`,
  `BUBBLE_WITNESS_BROKER_HOST`, `BUBBLE_WITNESS_BIND_HOST`,
  `BUBBLE_WITNESS_PORT`, `BUBBLE_WITNESS_CERTFILE`,
  `BUBBLE_WITNESS_KEYFILE`, `BUBBLE_WITNESS_CLIENT_CA_FILE`,
  `BUBBLE_WITNESS_ALLOWED_CALLERS` and
  `BUBBLE_WITNESS_STREAM_GRANTS`. The witness launcher starts
  `WitnessTLSServer` with pinned certificates and CRLs. The broker launcher is
  `deploy/reference/run_broker.py` with `broker_launcher.py`; it requires
  `BUBBLE_BROKER_KEY_FILE`, `BUBBLE_BROKER_STATE`, `BUBBLE_BROKER_AUDIT`,
  `BUBBLE_BROKER_SOCKET`, `BUBBLE_BROKER_ALLOWED_UID`,
  `BUBBLE_BROKER_CALLERS_FILE`, `BUBBLE_WITNESS_ENDPOINT`,
  `BUBBLE_WITNESS_CA_FILE`, `BUBBLE_WITNESS_CERTFILE`,
  `BUBBLE_WITNESS_KEYFILE` and `BUBBLE_WITNESS_ANCHOR_PUBLIC_FILE`, and binds
  only the Unix socket. The anchor public file is JSON with schema
  `bubble-production-anchor-public-v1` and fields `classical_public_hex` and
  `pqc_public_hex`. Signer backend variables are rejected by this reference
  launcher, not silently ignored.

## Encrypted data volume

Provision an encrypted volume for each service account before installing the
units. Example (operator performs this on the host, not in the repository):

    cryptsetup luksFormat /dev/disk/by-id/<volume>
    cryptsetup open /dev/disk/by-id/<volume> bubble-broker-data
    mkfs.ext4 /dev/mapper/bubble-broker-data
    mkdir -p /var/lib/bubble-broker
    mount /dev/mapper/bubble-broker-data /var/lib/bubble-broker
    chown bubble-broker:bubble-broker /var/lib/bubble-broker
    chmod 0700 /var/lib/bubble-broker

Do the same for `/var/lib/bubble-witness` on its separate host. The `check_hardening.sh` script requires both data directories to exist, to be
their own mount points, and to have a dm-crypt/LUKS backing device in their
`lsblk` chain; it fails closed on a missing directory, a plain root-filesystem
directory or a non-dm-crypt filesystem. Keep keys for the encrypted volume out
of the broker/witness environment files and out of the audit directory.

## Network allowlist and TLS

- Deny all inbound and outbound traffic by default on both hosts; allow only
  the witness TLS port from broker/custodian addresses and the operator
  management path. The broker has no TCP listener.
- Witness must run TLS 1.3 with mutual authentication and a fresh CRL; never
  run plaintext. OCSP is optional and fail-closed; see `docs/TRANSPORT-TLS.md`.
- Pin the witness public key and broker fingerprint in client configuration;
  never trust a discovered key.

## Core dumps and memory

`LimitCORE=0` suppresses core files. `MemoryDenyWriteExecute=true` prevents
writable executable mappings. `LimitMEMLOCK` is set for page locking; the
process must call `mlockall(MCL_CURRENT|MCL_FUTURE)` or an equivalent locked
buffer before handling key material and fail closed if locking is refused.
Core files must not be enabled by `/etc/security/limits*`, and crash dumps
must be disabled at the host level.

## Verification

Run `bash deploy/reference/check_hardening.sh` (or `chmod +x` first) on the
target host after installing the units and encrypted mounts. It must print
`REFERENCE_HARDENING_UNITS_OK` and exit 0. A missing unit, missing, duplicated,
misplaced or inline-commented hardening directive, weakened value, non-empty
capability set or wrong address-family set, missing encrypted mount point or
non-dm-crypt backing device fails closed.

## Drills and evidence

Follow `docs/OPERATIONS-RUNBOOK.md` for pre-deployment, backup/restore, rotation,
revocation, outage, monitoring and incident steps. Record each drill with
timings, operator, commit, commands and outcomes under the evidence room; a
drill record is not proof until it contains observed output and exit codes.
Stage 4 remains on HOLD for live issuance.
