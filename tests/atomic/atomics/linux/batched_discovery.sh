#!/usr/bin/env bash
# Atomic test - rule 16d95dc2-6723-49f2-9d7a-4d86de50b19b
#   "Batched Host Discovery in One Shell Command (Hunting)"
#
# Read-only discovery commands in one inline shell command.
set -u
/bin/sh -c 'id; uname -a; cat /etc/passwd; ps aux; true' >/dev/null 2>&1
exit 0
