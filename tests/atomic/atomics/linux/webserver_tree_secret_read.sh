#!/usr/bin/env bash
# Atomic test - rule 45f2eed2-69f3-4d4c-b747-8f8517006e3c
#   "Secret File Named on a Command Line Below a Web Server"
#
# A copied shell named php-fpm8.2 starts cat on a dummy .env file.
set -u
DIR=$(mktemp -d)
trap 'rm -rf "$DIR"' EXIT
cp /bin/sh "$DIR/php-fpm8.2"
echo DUMMY=1 > "$DIR/.env"
timeout 5 "$DIR/php-fpm8.2" -c "cat $DIR/.env; true" >/dev/null
exit 0
