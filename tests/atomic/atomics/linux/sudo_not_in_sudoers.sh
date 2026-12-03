#!/usr/bin/env bash
# Atomic test - rule b8584e26-8113-49fe-8edb-cf51379f2295
#   "Sudo Refused for a User Not in Sudoers"  (auth_log, sudo EventID 8)
#
# Classic sudo authenticates a user before it refuses one who is not in
# sudoers, so `sudo -n` only logs that a password is required. The script
# creates a throwaway account with a random password, no sudo rights and no
# login shell, runs `sudo -S true` as it with that password on stdin so sudo
# logs `user NOT in sudoers`, then deletes the account.
set -u
USER_NAME=rustinel-atomic-nosudo
PASSWORD=$(head -c 18 /dev/urandom | base64 | tr -d '/+=')
id "$USER_NAME" >/dev/null 2>&1 || useradd --no-create-home --shell /usr/sbin/nologin "$USER_NAME"
printf '%s:%s\n' "$USER_NAME" "$PASSWORD" | chpasswd
printf '%s\n' "$PASSWORD" | runuser -u "$USER_NAME" -- sudo -S -k -p '' true >/dev/null 2>&1 || true
sleep 2
# DIAG (temporary)
journalctl -q --no-pager -n 4 _COMM=sudo -o json 2>/dev/null | python3 -c 'import json,sys
for l in sys.stdin:
 d=json.loads(l); print(d.get("MESSAGE"), d.get("_UID"), d.get("_CAP_EFFECTIVE"), d.get("SYSLOG_FACILITY"))'
sudo --version | head -1
userdel "$USER_NAME" >/dev/null 2>&1 || true
exit 0
