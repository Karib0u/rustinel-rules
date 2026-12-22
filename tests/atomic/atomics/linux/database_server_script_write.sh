#!/usr/bin/env bash
# Atomic test - rule f40ab245-df91-4920-8e82-18de37e98629
#   "Server-Side Script Written by a Database Process (Linux)"
#
# A copied shell named mysqld writes a harmless .php file and stays alive briefly
# so the sensor can attribute the write.
set -u
DIR=$(mktemp -d)
trap 'rm -rf "$DIR"' EXIT
cp /bin/sh "$DIR/mysqld"
timeout 5 "$DIR/mysqld" -c "echo atomic > $DIR/a.php; sleep 1"
exit 0
