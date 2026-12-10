#!/usr/bin/env bash
# Atomic test - rule 15cb5c1c-6efa-4efd-824d-55d00e267e99
#   "Root Shell Spawned Through a Sudo-Allowed GTFOBins Binary"  (process_creation)
#
# Runs `sudo find /dev/null -maxdepth 0 -exec /bin/sh -c true \;` so Rustinel
# observes /bin/sh with EffectiveUserId 0, ParentImage .../find, and
# GrandparentImage .../sudo (or sudo.ws / sudo-rs). Completely inert.
set -u
SUDO=$(command -v sudo || command -v sudo.ws || true)
[ -n "$SUDO" ] || { echo "sudo not found" >&2; exit 1; }
"$SUDO" /usr/bin/find /dev/null -maxdepth 0 -exec /bin/sh -c 'true' \; >/dev/null 2>&1 || true
sleep 2
exit 0
