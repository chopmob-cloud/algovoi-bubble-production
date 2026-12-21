#!/usr/bin/env bash
# Stage 4 reference hardening preflight. Run as root on the target host.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
BROKER="$ROOT/bubble-broker.service"
WITNESS="$ROOT/bubble-witness.service"
ENV="$ROOT/bubble-broker.env.example"

for file in "$BROKER" "$WITNESS" "$ENV"; do
  [ -r "$file" ] || { echo "missing or unreadable file: $file"; exit 1; }
done

# Section-aware exact single-assignment parser. Comment-only lines are ignored;
# inline comments on directive lines are rejected because systemd does not
# treat them as comments. A directive must appear exactly once, in the required
# section, with the exact value.
exact() {
  local file="$1" section="$2" key="$3" want="$4"
  awk -v key="$key" -v want="$want" -v wantsec="$section" '
    function trim(s) { gsub(/^[ \t\r]+|[ \t\r]+$/, "", s); return s }
    BEGIN { section = "" }
    {
      line = trim($0)
      if (line == "") next
      if (substr(line, 1, 1) == "#") next
      if (substr(line, 1, 1) == "[") {
        if (line == "[Unit]" || line == "[Service]" || line == "[Install]") {
          section = line
        } else {
          bad = 1
          section = "INVALID"
        }
        next
      }
      if (index(line, key "=") == 1) {
        count++
        if (section != wantsec) bad = 1
        if (index(line, "#") > 0) bad = 1
        value = trim(substr(line, length(key) + 2))
        if (value != want) bad = 1
      }
    }
    END { exit ((count == 1 && !bad) ? 0 : 1) }' "$file"
}

require() {
  local file="$1" section="$2" key="$3" want="$4"
  exact "$file" "$section" "$key" "$want" || {
    echo "hardening directive missing, duplicated, misplaced or wrong in $file [$section]: $key=$want"
    exit 1
  }
}

for spec in \
  "NoNewPrivileges=true" \
  "ProtectSystem=strict" \
  "ProtectHome=true" \
  "PrivateTmp=true" \
  "PrivateDevices=true" \
  "ProtectKernelTunables=true" \
  "ProtectKernelModules=true" \
  "ProtectKernelLogs=true" \
  "ProtectControlGroups=true" \
  "ProtectClock=true" \
  "ProtectHostname=true" \
  "ProtectProc=invisible" \
  "ProcSubset=pid" \
  "RestrictSUIDSGID=true" \
  "RestrictRealtime=true" \
  "RestrictNamespaces=true" \
  "LockPersonality=true" \
  "MemoryDenyWriteExecute=true" \
  "CapabilityBoundingSet=" \
  "AmbientCapabilities=" \
  "SystemCallFilter=@system-service" \
  "SystemCallArchitectures=native" \
  "LimitCORE=0" \
  "UMask=0077" \
  "StateDirectoryMode=0700" \
  "RuntimeDirectoryMode=0700"; do
  key="${spec%%=*}"
  value="${spec#*=}"
  require "$BROKER" "[Service]" "$key" "$value"
  require "$WITNESS" "[Service]" "$key" "$value"
done

require "$BROKER" "[Service]" "RestrictAddressFamilies" "AF_UNIX AF_INET AF_INET6"
require "$WITNESS" "[Service]" "RestrictAddressFamilies" "AF_INET AF_INET6"
require "$BROKER" "[Unit]" "RequiresMountsFor" "/var/lib/bubble-broker"
require "$BROKER" "[Unit]" "AssertPathIsMountPoint" "/var/lib/bubble-broker"
require "$WITNESS" "[Unit]" "RequiresMountsFor" "/var/lib/bubble-witness"
require "$WITNESS" "[Unit]" "AssertPathIsMountPoint" "/var/lib/bubble-witness"
require "$BROKER" "[Service]" "ReadWritePaths" "/var/lib/bubble-broker /run/bubble-broker"
require "$WITNESS" "[Service]" "ReadWritePaths" "/var/lib/bubble-witness"

# The env example must contain only non-secret configuration names.
if grep -Eiq '(PRIVATE[ _-]?KEY|PASSWORD|SECRET|TOKEN|PIN)[[:space:]]*=' "$ENV"; then
  echo "env example contains a secret-like assignment"; exit 1
fi

# Data paths must exist, be real mount points themselves, and be backed by a
# dm-crypt (LUKS) device. Missing directories or plain directories on the root
# filesystem fail closed.
for path in /var/lib/bubble-broker /var/lib/bubble-witness; do
  [ -d "$path" ] || { echo "data path does not exist: $path"; exit 1; }
  command -v findmnt >/dev/null || { echo "findmnt is required"; exit 1; }
  command -v lsblk >/dev/null || { echo "lsblk is required"; exit 1; }
  target="$(findmnt -no TARGET -T "$path")"
  [ "$target" = "$path" ] || { echo "data path is not its own mount point: $path (got $target)"; exit 1; }
  source="$(findmnt -no SOURCE -T "$path")"
  [ -n "$source" ] || { echo "data path has no backing device: $path"; exit 1; }
  lsblk -no TYPE -s "$source" 2>/dev/null | grep -qx 'crypt' || {
    echo "data path is not backed by dm-crypt/LUKS: $path (source $source)"; exit 1; }
done

echo "REFERENCE_HARDENING_UNITS_OK"
