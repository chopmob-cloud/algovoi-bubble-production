#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
for unit in "$ROOT/bubble-broker.service" "$ROOT/bubble-witness.service"; do
  test -f "$unit" || { echo "missing $unit"; exit 1; }
done
for directive in 'NoNewPrivileges=true' 'ProtectSystem=strict' 'ProtectHome=true' 'PrivateTmp=true' 'MemoryDenyWriteExecute=true' 'CapabilityBoundingSet=' 'RestrictSUIDSGID=true' 'LockPersonality=true' 'LimitCORE=0' 'SystemCallFilter=@system-service' 'SystemCallArchitectures=native'; do
  grep -Fq "$directive" "$ROOT/bubble-broker.service" || { echo "broker missing $directive"; exit 1; }
  grep -Fq "$directive" "$ROOT/bubble-witness.service" || { echo "witness missing $directive"; exit 1; }
done
grep -Fq 'RestrictAddressFamilies=AF_UNIX' "$ROOT/bubble-broker.service"
grep -Fq 'RestrictAddressFamilies=AF_INET AF_INET6' "$ROOT/bubble-witness.service"
# Data paths must be operator-provisioned encrypted mounts under systemd StateDirectory.
for path in /var/lib/bubble-broker /var/lib/bubble-witness; do
  if [ -d "$path" ]; then
    findmnt -no FSTYPE -T "$path" | grep -Eq '^(crypto_LUKS|dm-crypt|ecryptfs)$' || {
      echo "data path is not on an encrypted filesystem: $path"; exit 1; }
  fi
done
echo "REFERENCE_HARDENING_UNITS_OK"
