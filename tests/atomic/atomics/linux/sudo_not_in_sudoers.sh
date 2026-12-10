#!/usr/bin/env bash
# Atomic test - rule b8584e26-8113-49fe-8edb-cf51379f2295
#   "Sudo Refused for a User Not in Sudoers"  (auth_log, sudo EventID 8)
#
# Only classic sudo logs this refusal; sudo-rs, the default `sudo` on recent
# Ubuntu runners, writes nothing. Ubuntu installs classic sudo beside it as
# sudo.ws, so the script prefers that binary. Classic sudo authenticates a user
# before it refuses one who is not in sudoers, so the script creates a
# throwaway account with a random password, no sudo rights and no login shell,
# runs `sudo -S true` as it with that password on stdin, then deletes the
# account.
set -u
SUDO=$(command -v sudo.ws || true)
if [ -z "$SUDO" ]; then
    if sudo --version 2>/dev/null | head -n 1 | grep -q '^sudo-rs'; then
        echo "classic sudo (sudo.ws) is not installed; sudo-rs logs no refusal" >&2
        exit 1
    fi
    SUDO=$(command -v sudo)
fi
USER_NAME=rustinel-atomic-nosudo
PASSWORD=$(head -c 18 /dev/urandom | base64 | tr -d '/+=')
trap 'userdel "$USER_NAME" >/dev/null 2>&1 || true' EXIT
id "$USER_NAME" >/dev/null 2>&1 || useradd --no-create-home --shell /usr/sbin/nologin "$USER_NAME"
printf '%s:%s\n' "$USER_NAME" "$PASSWORD" | chpasswd
printf '%s\n' "$PASSWORD" | runuser -u "$USER_NAME" -- "$SUDO" -S -k -p '' true >/dev/null 2>&1 || true
sleep 2
exit 0
