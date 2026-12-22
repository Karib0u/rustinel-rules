#!/usr/bin/env bash
# Atomic test - rule bc2aeb52-e378-4859-a9d0-b2988df34980
#   "Web Server Account Progressing Through an Intrusion (Linux)"
#
# A copied shell named php-fpm8.2 starts a shell, reads a dummy .env file and runs
# true with a webhook.site argument. No request is sent.
set -u
DIR=$(mktemp -d)
trap 'rm -rf "$DIR"' EXIT
cp /bin/sh "$DIR/php-fpm8.2"
echo DUMMY=1 > "$DIR/.env"
timeout 10 "$DIR/php-fpm8.2" -c "/bin/sh -c true; cat $DIR/.env; env true https://webhook.site/rustinel-atomic; sleep 1" >/dev/null
exit 0
