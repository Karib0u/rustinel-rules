#!/usr/bin/env bash
# Shared helper for the SSH authentication-log atomics.
#
# Starts sshd if it is not listening, then makes failed SSH logins to the
# host's own primary address, so sshd logs a non-loopback SourceIp. The client
# offers no key and BatchMode forbids passwords, so every connection fails at
# authentication; for a nonexistent user sshd logs `Invalid user <name> from
# <address>` (EventID 3). Nothing is written to the host's accounts.

ssh_atomic_start_sshd() {
    if ! ss -ltn 2>/dev/null | grep -qE '[:.]22[[:space:]]'; then
        systemctl start ssh >/dev/null 2>&1 || systemctl start sshd >/dev/null 2>&1 || true
        sleep 2
    fi
}

ssh_atomic_source_address() {
    # The address the host uses to reach the outside world; never loopback.
    ip -4 route get 192.0.2.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}' | head -n 1
}

# ssh_atomic_fail <address> <user>
ssh_atomic_fail() {
    timeout 10 ssh -n -o BatchMode=yes -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null \
        -o IdentityFile=/dev/null -o IdentitiesOnly=yes -o ConnectTimeout=5 \
        -o LogLevel=ERROR "$2@$1" true >/dev/null 2>&1 || true
}
