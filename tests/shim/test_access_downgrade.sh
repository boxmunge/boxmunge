#!/usr/bin/env bash
# shellcheck shell=bash
# An owner's force-target to a release without the access file: refused before
# anything changes when the older files cannot be written; otherwise the write
# is one call, and a failure of it stops before the older release is installed.
# What the call does is in tests/test_access_downgrade.py.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
export PYTHONPATH="$REPO_DIR/src"

# A box on 0.14.1 whose access files cannot be used: the marker without the access file.
new_root a
echo "0.14.1+abc1234" > "$BOXMUNGE_ROOT/config/version"
mkdir -p "$BOXMUNGE_ROOT/access-state"
chmod 0751 "$BOXMUNGE_ROOT/access-state"
echo 0.14.1 > "$BOXMUNGE_ROOT/access-state/migrated"
run_shim force-target 0.14.0
expect 1 "No downgrade was started" "an unusable access file refuses the downgrade"
[[ "$OUT" == *"sudo boxmunge-server"* ]] && pass "the refusal names a command" || fail "no command: $OUT"
[[ ! -e "$BOXMUNGE_ROOT/config/upgrade-blocklist" ]] && pass "no blocklist file written" || fail "blocklist written"
PATH="$FAILVISUDO:$PATH" run_shim force-target 0.14.2
expect 1 "failed visudo" "an upgrade is not checked"
rm -r "$BOXMUNGE_ROOT/access-state"
PATH="$FAILVISUDO:$PATH" run_shim force-target 0.14.0
expect 1 "failed visudo" "a box without the marker reaches the normal downgrade checks"
drop_root

# write <exit>: access_downgrade alone, with a live slot whose python exits <exit>.
write() {
    new_root a
    rm "$BOXMUNGE_ROOT/env-a/bin/python"
    printf '#!/usr/bin/env bash\necho "$*" >> "$BOXMUNGE_ROOT/calls"\necho "said why"\nexit %s\n' "$1" \
        > "$BOXMUNGE_ROOT/env-a/bin/python"
    chmod +x "$BOXMUNGE_ROOT/env-a/bin/python"
    RC=0
    OUT="$(bash -euo pipefail -c '
        source "$1/scripts/boxmunge-upgrade.d/release.sh"
        active_venv() { echo "$BOXMUNGE_ROOT/env-a"; }
        standby_slot() { echo b; }
        remove_slot() { echo "removed $1"; }
        log() { echo "$*"; }
        bm_log() { :; }
        die() { echo "ERROR: $*"; exit 1; }
        access_downgrade 0.14.0
        echo went on' _ "$REPO_DIR" 2>&1)" || RC=$?
}
export BOXMUNGE_ROOT
write 0
expect 0 "went on" "a finished write lets the downgrade go on"
[[ "$(cat "$BOXMUNGE_ROOT/calls")" == "-P -m boxmunge.access.downgrade write $BOXMUNGE_ROOT 0.14.0" ]] \
    && pass "the write is one call" || fail "calls: $(cat "$BOXMUNGE_ROOT/calls")"
drop_root
write 1
expect 1 "said why" "a failed write stops the downgrade and says why"
[[ "$OUT" == *"removed b"* && "$OUT" == *"upgrade --apply"* && "$OUT" != *"went on"* ]] \
    && pass "the standby slot goes and the way to stay is named" || fail "$OUT"
drop_root

# The write comes after the stash and before anything of the older release.
order="$(grep -nE '^ +access_guard_target |^    cmd_install_sudoers|^[^#]*record_stash |^ +access_downgrade |^    self_update_shim |^    swap_to "\$standby"' "$SHIM" \
    | sed -E 's/^[0-9]+: *//; s/[ (].*//' | tr '\n' ' ')"
[[ "$order" == 'access_guard_target cmd_install_sudoers stash_problem="$ access_downgrade self_update_shim swap_to ' ]] \
    && pass "the guard and the write are in their places" || fail "order: $order"

finish
