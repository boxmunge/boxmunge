#!/usr/bin/env bash
# tests/shim/test_identity_recheck.sh — a realm that is away for a moment while
# install.sh probes the gate, before the slot swap, does not roll a good upgrade
# back; one that is still away after the apply does. The shim runs the whole hop
# from 0.14.0 (slot a) to 0.14.1 (slot b). The shim that runs it may be the older
# release's, so nothing here may depend on the shim: the new slot's `upgrade
# --apply` and `health` are this tree's real code (identity_hop_box.py), and the
# bundle's install.sh runs the real identity_install step.
# shellcheck disable=SC2015,SC2016  # pass() returns 0; stub bodies are literal bash
set -euo pipefail
# shellcheck source=tests/shim/lib.sh
source "$(dirname "$0")/lib.sh"

FIXTURE="$(mktemp -d)"
REAL_PYTHON3="$(command -v python3)"
export HOP_PYTHON="${TEST_PYTHON:-$REAL_PYTHON3}" HOP_REPO="$REPO_DIR"
BUNDLE="$FIXTURE/release/boxmunge"
mkdir -p "$FIXTURE/bin" "$BUNDLE/on-server" "$BUNDLE/bootstrap" "$FIXTURE/venv/bin"
stub() {  # stub <path> <bash body>
    printf '#!/usr/bin/env bash\n%s\n' "$2" > "$1"
    chmod +x "$1"
}
BOX='box() { PYTHONPATH="$HOP_REPO/src" "$HOP_PYTHON" "$HOP_REPO/tests/shim/identity_hop_box.py" "$1"; }'
stub "$FIXTURE/bin/python3" "if [[ \"\$1 \$2\" == '-m venv' ]]; then mkdir -p \"\$3\"; cp -R '$FIXTURE/venv/bin' \"\$3/\"; exit 0; fi
exec '$REAL_PYTHON3' \"\$@\""
stub "$FIXTURE/bin/curl" 'cp "'"$FIXTURE"'/release/$(basename "${@: -1}")" "$3"'
stub "$FIXTURE/bin/cosign" 'exit 0'
REAL_SHA256SUM="$(command -v sha256sum)"
stub "$FIXTURE/bin/sha256sum" "[[ \"\$*\" != *-c* ]] || { cat >/dev/null; exit 0; }; exec '$REAL_SHA256SUM' \"\$@\""
# systemd: the identity service is enabled, and starting a job's unit runs its real
# ExecStart line on whichever slot is live.
stub "$FIXTURE/bin/systemctl" 'case "$1 ${*: -1}" in
    "is-enabled boxmunge-idp.service") exit 0 ;;
    "is-active boxmunge-identity-"*) echo inactive; exit 3 ;;
    "reset-failed boxmunge-identity-"*) exit 0 ;;
    "start boxmunge-identity-"*) line="$(sed -n "s|^ExecStart=/opt/boxmunge|$BOXMUNGE_ROOT|p" "$HOP_REPO/systemd/${*: -1}")"
        exec $line ;;
esac
exec "'"$SYSTEMD_RUN_STUB"'/systemctl" "$@"'
stub "$FIXTURE/venv/bin/pip" 'exit 0'
stub "$FIXTURE/venv/bin/boxmunge-server" "$BOX"'
case "$1 ${2:-}" in
    "--version "*) echo "boxmunge 0.14.1" ;;
    "health --json") box health; exit ;;
    "upgrade --apply") box apply; exit ;;
esac
exit 0'
stub "$FIXTURE/venv/bin/python" "$BOX"'
ran() { echo "$1 on the new slot, live $(basename "$(readlink "$BOXMUNGE_ROOT/env-active")")" >> "$BOXMUNGE_ROOT/calls"; }
case "$*" in
    "-I -m boxmunge.commands.identity_ensure probe") ran probe; box probe; exit ;;
    "-I -m boxmunge.identity.journal_ship") ran journal; box journal; exit ;;
    -) cat >/dev/null; exit 0 ;;
esac
[[ -z "${BM_STAGE:-}" ]] || echo "report stage=$BM_STAGE detail=$BM_DETAIL" >> "$BOXMUNGE_ROOT/calls"
case "${2:-}" in
    *write_probation*)
        printf "{\"version\": \"%s\", \"previous_slot\": \"%s\", \"expires_at\": \"'"$SOON"'\"}\n" \
            "$BM_VERSION" "$BM_PREV_SLOT" > "$BOXMUNGE_ROOT/upgrade-state/probation.json" ;;
    *add_to_blocklist*) echo "blocklisted $BM_VERSION" >> "$BOXMUNGE_ROOT/calls" ;;
    *get_build_version*) echo "0.14.1" ;;
esac
exit 0'

for f in requirements-build.txt requirements-tui.txt requirements-mcp.txt; do echo "x==1" > "$BUNDLE/$f"; done
echo ops > "$BUNDLE/on-server/OPERATIONS.md"
cp "$REPO_DIR/bootstrap/"{identity-in-use,release-venv}.sh "$BUNDLE/bootstrap/"
{
    # The journal job's timer goes off during the install too (the journal case).
    printf '%s\n' '#!/usr/bin/env bash' 'set -euo pipefail' 'FROM_UPGRADE_SHIM=1' \
        'note_incomplete() { echo "INCOMPLETE: $*"; }' 'SCRIPT_DIR="$(dirname "$0")"' \
        'source "$SCRIPT_DIR/bootstrap/identity-in-use.sh"; source "$SCRIPT_DIR/bootstrap/release-venv.sh"' \
        '[[ ! -e "$BOXMUNGE_ROOT/journal-too" ]] || "$BOXMUNGE_ROOT/env-b/bin/python" -I -m boxmunge.identity.journal_ship || true'
    awk '/^identity_install\(\) \{/,/^}/' "$REPO_DIR/install.sh"
    echo '[[ -e "$BOXMUNGE_ROOT/no-probe" ]] || identity_install'
} > "$BUNDLE/install.sh"
grep -q 'identity_ensure probe' "$BUNDLE/install.sh" || { echo "FAIL: identity_install was not found in install.sh"; exit 1; }
tar czf "$FIXTURE/release/boxmunge-0.14.1.tar.gz" -C "$FIXTURE/release" boxmunge
echo "0000  boxmunge-0.14.1.tar.gz" > "$FIXTURE/release/SHA256SUMS"
release_notes "$FIXTURE/release" 0.14.1
touch "$FIXTURE/release/SHA256SUMS.sig" "$FIXTURE/release/SHA256SUMS.cert"
export PATH="$FIXTURE/bin:$PATH"

hop() {  # hop [<marker file>...]: 0.14.0 is live in slot a, a realm goes away, and the box upgrades
    new_root a
    mark_remapped
    echo "0.14.0" > "$BOXMUNGE_ROOT/config/version"
    mkdir "$BOXMUNGE_ROOT/identity"
    mock_server a 'case "$1" in
    --version) echo "boxmunge 0.14.0" ;;
    health) health-report 0; exit ;;
esac
exit 0'
    cp "$FIXTURE/venv/bin/python" "$BOXMUNGE_ROOT/env-a/bin/python"
    : > "$BOXMUNGE_ROOT/calls"
    local marker
    for marker in realm-down "$@"; do touch "$BOXMUNGE_ROOT/$marker"; done
    run_shim target 0.14.1
    CALLS="$(cat "$BOXMUNGE_ROOT/calls")"
    LIVE="$(basename "$(readlink "$BOXMUNGE_ROOT/env-active")")"
}

hop
expect 0 "probation started" "a realm that is back after the apply does not roll the upgrade back"
[[ "$LIVE" == env-b && "$CALLS" != *blocklisted* ]] && pass "0.14.1 is live and not blocklisted" || fail "live $LIVE: $CALLS"
[[ "$CALLS" == *"probe on the new slot, live env-a"*"apply: services refreshed"*"probe on the new slot, live env-b"*"apply: timers started"* ]] \
    && pass "the probe fails before the swap and runs again after the services, before the timers" || fail "calls: $CALLS"
[[ "$(grep -c '^probe' "$BOXMUNGE_ROOT/calls")" == 2 && "$CALLS" != *journal* ]] \
    && pass "the probe is repeated once, and a journal without a failure is not run" || fail "calls: $CALLS"
drop_root

hop journal-too
expect 0 "probation started" "a failed journal run is repeated as well"
[[ "$(grep -c '^journal' "$BOXMUNGE_ROOT/calls")" == 2 && "$LIVE" == env-b ]] \
    && pass "the journal job ran once more" || fail "calls: $CALLS"
drop_root

hop stays-down
expect 1 "Rollback complete" "a realm that is still away after the apply rolls the upgrade back"
[[ "$LIVE" == env-a && "$(grep -c '^probe' "$BOXMUNGE_ROOT/calls")" == 2 && "$CALLS" == *"blocklisted 0.14.1"* ]] \
    && pass "0.14.0 is live again and 0.14.1 blocklisted, after one repeat" || fail "live $LIVE: $CALLS"
grep -q "report stage=health_immediate detail=new_health_errors: identity (identity: The gate probe failed at .*realm shop answered 503" \
    "$BOXMUNGE_ROOT/calls" && pass "the reason names what the probe found, within its 300 characters" || fail "calls: $CALLS"
drop_root

# A journal failure on record, and then a start-up that outlasts the apply and several
# health runs in probation: nothing retried it, so it is a warning. Once a run retries
# it and fails, on two health runs, it does roll the release back.
journal_run() { "$BOXMUNGE_ROOT/env-active/bin/python" -I -m boxmunge.identity.journal_ship || true; }
hop journal-too no-probe starts-slowly
expect 0 "probation started" "a failure that could not be retried during a long start-up does not roll the upgrade back"
[[ "$(grep -c '^journal' "$BOXMUNGE_ROOT/calls")" == 2 ]] && grep -q not_retried "$BOXMUNGE_ROOT/identity/backups/state.json" \
    && pass "it is on record as not retried" || fail "calls: $CALLS"
for n in 1 2 3; do
    journal_run
    run_shim check-probation
    expect 0 "" "health run $n in probation, still starting"
    [[ "$OUT" != *"new health errors"* && "$OUT" != *"in a row"* && ! -e "$BOXMUNGE_ROOT/upgrade-root/health-failed" ]] \
        && pass "it is judged, and not counted against the release" || fail "out: $OUT"
done
rm "$BOXMUNGE_ROOT/starting"
touch "$BOXMUNGE_ROOT/realm-down"
journal_run
run_shim check-probation
expect 0 "new health errors since the upgrade: identity" "a retry that fails is an error"
journal_run
run_shim check-probation
expect 1 "New health errors since the upgrade: identity, on two runs in a row" "a failure that lasts rolls the release back"
[[ "$(basename "$(readlink "$BOXMUNGE_ROOT/env-active")")" == env-a ]] && grep -q "blocklisted 0.14.1" "$BOXMUNGE_ROOT/calls" \
    && pass "0.14.0 is live again" || fail "calls: $(cat "$BOXMUNGE_ROOT/calls")"
drop_root

hop no-probe
expect 0 "probation started" "a probe that never ran is a warning, not a failure"
[[ "$CALLS" != *"probe on"* && ! -e "$BOXMUNGE_ROOT/config/gate-probe.json" ]] \
    && pass "and it is not run or recorded by the apply" || fail "calls: $CALLS"
drop_root

finish
