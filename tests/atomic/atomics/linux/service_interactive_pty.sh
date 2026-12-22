#!/usr/bin/env bash
# Atomic test - rule 977ec650-622c-48b9-a300-650bf296b674
#   "Interactive PTY or TTY Shell Spawned Under a Web or Database Service (Linux)"
#
# A copied shell named php-fpm8.2 allocates a PTY via script -qc so neither
# script nor its /bin/sh child is shadowed by the direct web-to-shell rule.
set -u
DIR=$(mktemp -d)
trap 'rm -rf "$DIR"' EXIT
cp /bin/sh "$DIR/php-fpm8.2"
timeout 5 "$DIR/php-fpm8.2" -c "script -qc '/bin/sh -c true' /dev/null >/dev/null 2>&1; sleep 1"
exit 0
