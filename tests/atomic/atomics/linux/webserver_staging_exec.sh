#!/usr/bin/env bash
# Atomic test - rule 21386c04-ea97-42bf-8402-9ed2f512569b
#   "Binary or Script Executed From Staging Path Under a Web Server (Linux)"
#
# A copied shell named php-fpm8.2 executes a harmless shebang script directly from /tmp.
set -u
DIR=$(mktemp -d /tmp/rustinel-webstage-XXXXXX)
trap 'rm -rf "$DIR"' EXIT
cp /bin/sh "$DIR/php-fpm8.2"
cat > "$DIR/stage.sh" <<'EOF'
#!/bin/sh
true
EOF
chmod +x "$DIR/stage.sh"
timeout 5 "$DIR/php-fpm8.2" -c "$DIR/stage.sh; sleep 1"
exit 0
