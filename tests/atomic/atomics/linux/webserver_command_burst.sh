#!/usr/bin/env bash
# Atomic test - rule fa9b4f19-2aa6-4123-aae2-2c78a8a7ac64
#   "Burst of Distinct Shell Commands From One Server Process (Linux)"
#
# A copied shell named php-fpm8.2 starts twelve different harmless shell commands.
set -u
DIR=$(mktemp -d)
trap 'rm -rf "$DIR"' EXIT
cp /bin/sh "$DIR/php-fpm8.2"
timeout 20 "$DIR/php-fpm8.2" -c 'for i in 1 2 3 4 5 6 7 8 9 10 11 12; do /bin/sh -c "true $i"; done'
exit 0
