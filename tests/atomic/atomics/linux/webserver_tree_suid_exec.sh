#!/usr/bin/env bash
# Atomic test - rule 776dce23-abe1-4568-8c2a-2042cfa7dbb0
#   "SUID or SGID Binary Executed Under a Web Server (Linux)"
#
# A copied shell named php-fpm8.2 invokes a standard system SUID binary with --help/--version.
set -u
DIR=$(mktemp -d)
trap 'rm -rf "$DIR"' EXIT
cp /bin/sh "$DIR/php-fpm8.2"
SUID_BIN=""
for cand in /usr/bin/passwd /bin/su /usr/bin/su /usr/bin/chsh; do
    if [ -u "$cand" ]; then
        SUID_BIN="$cand"
        break
    fi
done
if [ -n "$SUID_BIN" ]; then
    timeout 5 "$DIR/php-fpm8.2" -c "$SUID_BIN --help >/dev/null 2>&1 || true; sleep 1"
fi
exit 0
