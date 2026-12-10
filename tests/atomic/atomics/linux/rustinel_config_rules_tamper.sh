#!/usr/bin/env bash
# Atomic test - rule ab0bf2b9-a0a2-4bd7-ab5f-33e930ad3b58
#   "Rustinel Configuration, Rules or Service File Modified by Unexpected Process (Linux)"  (file_event)
#
# Writes a throwaway file under /var/lib/rustinel/rules/ from bash and cleans up
# whatever it created on EXIT. The atomic harness runs Rustinel from
# tests/atomic/.engine/, never /var/lib/rustinel/.
set -u
BASE=/var/lib/rustinel
RULES="$BASE/rules"
TARGET="$RULES/rustinel-atomic-tamper-$$.yml"
BASE_EXISTED=0
RULES_EXISTED=0
[ -d "$BASE" ] && BASE_EXISTED=1
[ -d "$RULES" ] && RULES_EXISTED=1
cleanup() {
    rm -f "$TARGET" 2>/dev/null || true
    if [ "$BASE_EXISTED" -eq 0 ]; then
        rm -rf "$BASE" 2>/dev/null || true
    elif [ "$RULES_EXISTED" -eq 0 ]; then
        rm -rf "$RULES" 2>/dev/null || true
    fi
}
trap cleanup EXIT
mkdir -p "$RULES"
printf '# rustinel atomic tamper test\n' > "$TARGET"
sleep 2
exit 0
