#!/usr/bin/env bash
# Atomic test - rule b8584e26-8113-49fe-8edb-cf51379f2295
#   "Sudo Refused for a User Not in Sudoers"  (auth_log, sudo EventID 8)
#
# Creates a throwaway account with no sudo rights and no login shell, runs
# `sudo -n true` as it so classic sudo refuses and logs `user NOT in sudoers`
# without prompting, then deletes the account.
set -u
USER_NAME=rustinel-atomic-nosudo
id "$USER_NAME" >/dev/null 2>&1 || useradd --no-create-home --shell /usr/sbin/nologin "$USER_NAME"
runuser -u "$USER_NAME" -- sudo -n true >/dev/null 2>&1 || true
sleep 2
userdel "$USER_NAME" >/dev/null 2>&1 || true
exit 0
