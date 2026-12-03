#!/usr/bin/env bash
# Atomic test - rule 2208ec48-7a5f-4ab2-aaf8-0632a4d34f10
#   "SSH Password Spray or User Enumeration From a Single Address"  (auth_log, value_count)
#
# One failed login for each of six nonexistent users from the host's own
# primary address crosses the threshold of five distinct users in ten minutes.
set -u
. "$(dirname "$0")/ssh_auth_fixture.sh"
ssh_atomic_start_sshd
addr=$(ssh_atomic_source_address)
[ -n "$addr" ] || { echo "no non-loopback address" >&2; exit 1; }
for i in 1 2 3 4 5 6; do
    ssh_atomic_fail "$addr" "rustinel-atomic-spray$i"
done
sleep 2
exit 0
