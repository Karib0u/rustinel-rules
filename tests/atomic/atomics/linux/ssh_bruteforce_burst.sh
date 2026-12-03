#!/usr/bin/env bash
# Atomic test - rule afab4907-4036-4a90-b7c2-5a14780c8e46
#   "SSH Brute Force From a Single Address"  (auth_log, event_count)
#
# Twelve failed logins for one nonexistent user from the host's own primary
# address cross the threshold of ten in five minutes. Each connection is
# refused at authentication.
set -u
. "$(dirname "$0")/ssh_auth_fixture.sh"
ssh_atomic_start_sshd
addr=$(ssh_atomic_source_address)
[ -n "$addr" ] || { echo "no non-loopback address" >&2; exit 1; }
for _ in $(seq 1 12); do
    ssh_atomic_fail "$addr" rustinel-atomic-brute
done
sleep 2
exit 0
