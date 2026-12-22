#!/usr/bin/env bash
# Atomic test - rule 859a0dc6-f813-487d-9fa3-f320e9579b95
#   "Web Server Wrote a Script Then Started a Shell (Linux)"
#
# A copied shell named php-fpm8.2 writes a harmless .php file, waits past the
# one-second ordering granularity, then starts a shell.
set -u
DIR=$(mktemp -d)
trap 'rm -rf "$DIR"' EXIT
cp /bin/sh "$DIR/php-fpm8.2"
timeout 10 "$DIR/php-fpm8.2" -c "echo atomic > $DIR/a.php; sleep 2; /bin/sh -c true; sleep 1"
exit 0
