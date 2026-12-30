#!/usr/bin/env bash
# shellcheck shell=bash
# A downgrade below 0.13.4 is refused while a project uses identity; a box
# without identity downgrades as before; 0.13.4 and later is never refused.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
export PYTHONPATH="$REPO_DIR/src"

installed() { echo "$1+abc1234" > "$BOXMUNGE_ROOT/config/version"; }

project() { # project <name> <manifest-body>
    mkdir -p "$BOXMUNGE_ROOT/projects/$1"
    printf '%s\n' "$2" > "$BOXMUNGE_ROOT/projects/$1/manifest.yml"
}

new_root a
installed 0.14.0
project shop $'schema_version: 5\nidentity:\n  realm: shop'
run_shim force-target 0.13.2
expect 1 "remove \`identity:\`" "identity in use refuses 0.13.2"
[[ "$OUT" == *"shop"* && "$OUT" == *"0.13.4 or later"* ]] && pass "refusal names the project and the safe target" || fail "refusal text: $OUT"
[[ "$OUT" == *"No blocklist entry"* ]] && pass "refusal says no blocklist entry" || fail "no blocklist wording"
[[ ! -e "$BOXMUNGE_ROOT/config/upgrade-blocklist" ]] && pass "no blocklist file written" || fail "blocklist written"
drop_root

new_root a
installed 0.14.0
project plain $'schema_version: 3\nname: plain'
PATH="$FAILVISUDO:$PATH" run_shim force-target 0.13.2
expect 1 "failed visudo" "a box without identity reaches the normal downgrade checks"
drop_root

# Manifest shapes that carry no identity must not trip the guard.
odd=0
for body in $'schema_version: 3\nservices:\n  db:\n    port: 5432' $'services:' $'services:\n  - web' \
            $'services:\n  web: nginx' $'services:\n  web:\n    routes:'; do
    odd=$((odd + 1))
    new_root a
    installed 0.14.0
    project odd "$body"
    PATH="$FAILVISUDO:$PATH" run_shim force-target 0.13.2
    expect 1 "failed visudo" "odd manifest shape $odd is not identity"
    drop_root
done

# force-target reaches the guard, and a downgrade asks nothing of the user and
# records no off-site acknowledgement.
new_root a
installed 0.14.0
mock_server a 'echo "$*" >> "$BOXMUNGE_ROOT/server-calls"; exit 0'
project shop $'schema_version: 5\nidentity:\n  realm: shop'
run_shim force-target 0.13.3
expect 1 "remove \`identity:\`" "force-target 0.13.3 reaches the identity guard"
[[ ! -e "$BOXMUNGE_ROOT/server-calls" ]] && pass "a downgrade runs no userns acknowledgement" || fail "server called: $(cat "$BOXMUNGE_ROOT/server-calls")"
drop_root

# 0.13.4 is not below the floor: the identity refusal does not apply.
new_root a
installed 0.14.0
project shop $'schema_version: 5\nidentity:\n  realm: shop'
PATH="$FAILVISUDO:$PATH" run_shim force-target 0.13.4
expect 1 "failed visudo" "0.13.4 with identity in use reaches the normal downgrade checks"
drop_root

finish
