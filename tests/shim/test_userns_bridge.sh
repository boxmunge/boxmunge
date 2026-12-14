#!/usr/bin/env bash
# The bridge step's refusal, resume, idempotence, health and acknowledgement.
# shellcheck disable=SC2015,SC2016,SC2329,SC2034,SC2153
# Indirect mocks and their variables are invoked by the sourced shim.
set -euo pipefail
# shellcheck source=tests/shim/lib.sh
source "$(dirname "$0")/lib.sh"

journal() {
    mkdir -p "$BOXMUNGE_ROOT/upgrade-root"
    printf '{"version":1,"direction":"%s","phase":"%s","offset":1048576}\n' "$1" "$2" > "$BOXMUNGE_ROOT/upgrade-root/userns-migration.json"
}
bridge_server() {
    mock_server a '# userns check
printf "%s fd9=%s\n" "$*" "$([[ -e /dev/fd/9 ]] && echo yes || echo no)" >> "$BOXMUNGE_ROOT/calls"
case "$*" in
    "userns check") echo "${USERNS_TEST_CHECK_OUTPUT-VERDICT: ready}" ;;
    "userns migrate --upgrade-target "*)
        [[ -z "${MIGRATE_OUT-}" ]] || printf "%s\n" "$MIGRATE_OUT"
        [[ -z "${MIGRATE_ERR-}" ]] || printf "%s\n" "$MIGRATE_ERR" >&2
        [[ -z "${FAIL_MIGRATE:-}" ]] || exit 1 ;;
esac'
}
step() {
    local baseline="report old-error"
    load_active_slot
    # The actual acquire_lock path is exercised by test_userns.sh; here an
    # inherited descriptor verifies the step does not close it itself.
    exec 9>"$BOXMUNGE_ROOT/upgrade-root/upgrade.lock"
    health_run() {
        echo "health $*" >> "$BOXMUNGE_ROOT/calls"
        HEALTH_VERDICT="${BRIDGE_HEALTH:-ok old-error}"
    }
    bm_log() { :; }
    send_notification() { echo alert >> "$BOXMUNGE_ROOT/calls"; printf '%s\n' "$2" >> "$BOXMUNGE_ROOT/alerts"; }
    userns_upgrade_step "${STEP_VERSION:-0.13.0}" "${STEP_MODE:-target}"
    echo "baseline=$baseline" >> "$BOXMUNGE_ROOT/calls"
}
run_step() {
    RC=0
    OUT="$(with_shim_functions step 2>&1)" || RC=$?
}
# applied: the step, then the upgrade's applied alert as upgrade_to sends it.
applied() {
    step
    send_notification() { printf 'alert %s|%s|%s\n' "$1" "$2" "${3:-}" >> "$BOXMUNGE_ROOT/calls"; }
    userns_send_applied "boxmunge upgrade applied" "Updated to 0.13.0"
}
orphan_journal() {  # orphan_journal <phase> [<upgrade-step>]
    mkdir -p "$BOXMUNGE_ROOT/upgrade-root"
    printf '{"version":1,"direction":"forward","phase":"%s","offset":1048576,"items":{"orphan:v1":"archived /x/userns-orphans/v1.tar 10240"%s}}\n' \
        "$1" "${2:+,\"upgrade-step\":\"$2\"}" > "$BOXMUNGE_ROOT/upgrade-root/userns-migration.json"
}

new_root a; mkdir -m 700 "$BOXMUNGE_ROOT/upgrade-root"; bridge_server
run_step
expect 0 "Migrating the Docker daemon" "unremapped bridge runs migration"
[[ "$(cat "$BOXMUNGE_ROOT/calls")" == *"userns check"*"userns migrate --upgrade-target 0.13.0 fd9=yes"*"health 180 report old-error"*"baseline=report old-error" ]] \
    && pass "check, migration with fd9, health comparison and the baseline from it run in order" || fail "step order: $(cat "$BOXMUNGE_ROOT/calls")"
[[ "$(grep -c '^health ' "$BOXMUNGE_ROOT/calls")" -eq 1 ]] \
    && pass "one health run after the migration" || fail "health runs: $(cat "$BOXMUNGE_ROOT/calls")"
drop_root
new_root a; mkdir -m 700 "$BOXMUNGE_ROOT/upgrade-root"; bridge_server
BRIDGE_HEALTH=ok run_step
[[ "$(tail -1 "$BOXMUNGE_ROOT/calls")" == "baseline=report" ]] \
    && pass "an error gone after the migration leaves the baseline" || fail "baseline: $(cat "$BOXMUNGE_ROOT/calls")"
drop_root

# A lock wait must reach the operator before migrate returns. The mock
# waits for this test to see its stderr, so a buffered shim cannot pass.
new_root a; mkdir -m 700 "$BOXMUNGE_ROOT/upgrade-root"
mock_server a 'case "$*" in
    "userns check") echo "VERDICT: ready" ;;
    "userns migrate --upgrade-target "*)
        echo "waiting up to 300s for '\''shop'\'', in use by health" >&2
        for ((i=0; i<200; i++)); do
            [[ ! -e "$BOXMUNGE_ROOT/release-migration" ]] || break
            sleep 0.05
        done
        touch "$BOXMUNGE_ROOT/migration-finished" ;;
esac'
with_shim_functions step >"$BOXMUNGE_ROOT/live-output" 2>&1 &
step_pid=$!
for ((i=0; i<200; i++)); do
    if grep -q "waiting up to 300s for 'shop'" "$BOXMUNGE_ROOT/live-output"; then break; fi
    [[ ! -e "$BOXMUNGE_ROOT/migration-finished" ]] || break
    sleep 0.05
done
if grep -q "waiting up to 300s for 'shop'" "$BOXMUNGE_ROOT/live-output" \
    && [[ ! -e "$BOXMUNGE_ROOT/migration-finished" ]]; then
    pass "the wait reaches the operator while migration is still running"
else
    fail "the wait was buffered until migration returned"
fi
touch "$BOXMUNGE_ROOT/release-migration"
if wait "$step_pid"; then pass "live stderr preserves migration success"; else fail "live stderr changed migration status"; fi
drop_root

# stderr is also retained in the refusal and alert, with one unchanged
# claim and no period immediately before a semicolon.
new_root a; mkdir -m 700 "$BOXMUNGE_ROOT/upgrade-root"; bridge_server
busy="FATAL: 'shop' stayed locked for 300s, held by health. Re-run when it has finished"
MIGRATE_ERR="$busy" FAIL_MIGRATE=1 run_step
expect 1 "$busy; the migration had not started, so nothing changed; re-run the upgrade" "a lock timeout keeps stderr and the retry remedy"
alert="$(cat "$BOXMUNGE_ROOT/alerts")"
[[ "$alert" == "Not upgrading to 0.13.0 (0.13.0 is not blocklisted). $busy; the migration had not started, so nothing changed; re-run the upgrade" ]] \
    && pass "the alert says nothing changed once, with clean punctuation" || fail "busy alert: $alert"
drop_root

# Other core refusals may still end in a period.
new_root a; mkdir -m 700 "$BOXMUNGE_ROOT/upgrade-root"; bridge_server
MIGRATE_ERR='FATAL: preflight refused.' FAIL_MIGRATE=1 run_step
expect 1 'FATAL: preflight refused; the migration had not started' "a refusal period is removed before the remedy's semicolon"
drop_root

for mode in target force; do
    new_root a; journal rollback rolled-back; bridge_server
    STEP_MODE="$mode" run_step
    expect 0 "Migrating" "rolled-back journal migrates in $mode mode"
    drop_root
done
for phase in started quiesced switched rebuilt; do
    new_root a; journal forward "$phase"; bridge_server
    run_step
    expect 0 "Migrating" "a migration stopped at $phase resumes"
    drop_root
done
for phase in applied committed; do
    new_root a; journal forward "$phase"; bridge_server
    run_step
    expect 0 "already remapped; nothing to migrate" "$phase journal is a no-op"
    [[ "$(cat "$BOXMUNGE_ROOT/calls")" != *userns* && "$(cat "$BOXMUNGE_ROOT/calls")" != *health* ]] && pass "$phase does not check, back up or restart" || fail "$phase ran core"
    drop_root
done

new_root a; journal rollback rolled-back; bridge_server
FAIL_MIGRATE=1 run_step
expect 1 "had not started, so nothing changed; re-run the upgrade" "a failure after an earlier completed rollback says nothing changed"
[[ "$OUT" != *'run userns-migrate to resume'* ]] && pass "a rolled-back journal gets no resume remedy" || fail "rolled-back remedy: $OUT"
drop_root

for phase in started quiesced; do
    new_root a; journal forward "$phase"; bridge_server
    FAIL_MIGRATE=1 run_step
    expect 1 "run userns-migrate to resume, or userns-rollback" "a failed resume from $phase keeps the resume-or-rollback remedy"
    drop_root
done

new_root a; mkdir -m 700 "$BOXMUNGE_ROOT/upgrade-root"; bridge_server
USERNS_TEST_CHECK_OUTPUT=$'NOTE: image tag REFUSED is carried\nVERDICT: ready' run_step
expect 0 "Migrating" "a note containing REFUSED is not a refusal row"
drop_root

for refusal in preflight migration health invalid invalid-note; do
    new_root a; mkdir -m 700 "$BOXMUNGE_ROOT/upgrade-root"; bridge_server
    case "$refusal" in
        preflight) USERNS_TEST_CHECK_OUTPUT=$'REFUSED: free space first\nVERDICT: not ready: 1 refusal(s) above' run_step ;;
        migration) FAIL_MIGRATE=1 run_step ;;
        health) BRIDGE_HEALTH='failed new-database-error' run_step ;;
        invalid) USERNS_TEST_CHECK_OUTPUT='' run_step ;;
        invalid-note) USERNS_TEST_CHECK_OUTPUT='NOTE: look for VERDICT: ready' run_step ;;
    esac
    expect 1 "not blocklisted" "$refusal stops on the box-state refusal path"
    [[ ! -d "$BOXMUNGE_ROOT/env-b" && "$(grep -c '^alert$' "$BOXMUNGE_ROOT/calls")" -eq 1 ]] \
        && pass "$refusal removes standby and sends one alert" || fail "$refusal cleanup or alert wrong"
    [[ "$(cat "$BOXMUNGE_ROOT/calls")" != *blocklist* && "$(cat "$BOXMUNGE_ROOT/calls")" != *report_failure* ]] \
        && pass "$refusal has no release-failure bookkeeping" || fail "$refusal reported as release failure"
    if [[ "$refusal" == preflight ]]; then
        [[ "$OUT" == *'free space first'* ]] && pass "the preflight refusal retains its remedy" \
            || fail "the preflight refusal lost its remedy: $OUT"
    fi
    if [[ "$refusal" == migration ]]; then
        [[ "$OUT" == *'had not started, so nothing changed; re-run the upgrade'* && "$OUT" != *'run userns-migrate to resume'* ]] \
            && pass "a migration that failed before its journal says nothing changed" \
            || fail "pre-journal failure remedy: $OUT"
    fi
    if [[ "$refusal" == health ]]; then
        [[ "$OUT" == *'new-database-error'*'userns-rollback, or fix and re-run'* ]] \
            && pass "new health error names the rows and recovery remedy" || fail "health remedy: $OUT"
    fi
    drop_root
done

# The migration's final checks reach the applied alert, at priority 1.
new_root a; orphan_journal started 0.13.0; bridge_server
RC=0
OUT="$(MIGRATE_OUT=$'Migration applied.\nUPGRADE-NOTE: migration final checks: cve-scan: exit 0, check-all: exit 2, self-test: exit 0\nUPGRADE-NOTE: ERROR: CrowdSec is not reading boxmunge-caddy\'s access log' \
    with_shim_functions applied 2>&1)" || RC=$?
expect 0 "Migrating" "a migration with a report completes the step"
grep -qxF "alert boxmunge upgrade applied|Updated to 0.13.0; migration final checks: cve-scan: exit 0, check-all: exit 2, self-test: exit 0; ERROR: CrowdSec is not reading boxmunge-caddy's access log; orphan archives: /x/userns-orphans/v1.tar|1" "$BOXMUNGE_ROOT/calls" \
    && pass "final checks, CrowdSec and orphan archives reach the applied alert at priority 1" || fail "applied alert: $(cat "$BOXMUNGE_ROOT/calls")"
drop_root
new_root a; mkdir -m 700 "$BOXMUNGE_ROOT/upgrade-root"; bridge_server
RC=0
OUT="$(MIGRATE_OUT=$'UPGRADE-NOTE: ERROR: the migration is applied, but its final checks failed: boom. Run check-all, security scan and self-test yourself.' \
    BRIDGE_HEALTH='failed new-error' with_shim_functions step 2>&1)" || RC=$?
expect 1 "not blocklisted" "a new health error after a migration with a report refuses"
[[ "$(cat "$BOXMUNGE_ROOT/alerts")" != *".."* ]] && pass "the refusal alert has no doubled period" \
    || fail "doubled period: $(cat "$BOXMUNGE_ROOT/alerts")"
[[ "$(cat "$BOXMUNGE_ROOT/alerts")" == *"final checks failed: boom"*"new health errors after migration"* ]] \
    && pass "the refusal alert names the failed final checks" || fail "refusal alert: $(cat "$BOXMUNGE_ROOT/alerts")"
drop_root
new_root a; journal forward applied; bridge_server
RC=0
OUT="$(with_shim_functions applied 2>&1)" || RC=$?
grep -qxF "alert boxmunge upgrade applied|Updated to 0.13.0|" "$BOXMUNGE_ROOT/calls" \
    && pass "with no migration the applied alert is unchanged" || fail "plain alert: $(cat "$BOXMUNGE_ROOT/calls")"
drop_root

# Orphan archives are reported by the upgrade whose migration made them (also
# after a kill between applied and stash), not by every later upgrade.
for target in 0.13.0 0.13.1; do
    new_root a; orphan_journal applied 0.13.0; bridge_server
    RC=0
    OUT="$(STEP_VERSION="$target" with_shim_functions applied 2>&1)" || RC=$?
    if [[ "$target" == 0.13.0 ]]; then
        want="alert boxmunge upgrade applied|Updated to 0.13.0; orphan archives: /x/userns-orphans/v1.tar|1"
    else
        want="alert boxmunge upgrade applied|Updated to 0.13.0|"
    fi
    grep -qxF "$want" "$BOXMUNGE_ROOT/calls" \
        && pass "an applied journal reports orphan archives to $target only if its migration ran for it" \
        || fail "orphan notes for $target: $(cat "$BOXMUNGE_ROOT/calls")"
    drop_root
done

# A journal the step cannot read stops on the box-state refusal path.
for broken in state archives; do
    new_root a; mkdir -m 700 "$BOXMUNGE_ROOT/upgrade-root"; bridge_server
    case "$broken" in
        state) echo '{not json' ;;
        archives) echo '{"version":1,"direction":"forward","phase":"applied","offset":1048576,"items":["x"]}' ;;
    esac > "$BOXMUNGE_ROOT/upgrade-root/userns-migration.json"
    run_step
    expect 1 "the migration journal cannot be read" "an unreadable journal ($broken) is a box-state refusal"
    [[ ! -d "$BOXMUNGE_ROOT/env-b" && "$(grep -c '^alert$' "$BOXMUNGE_ROOT/calls")" -eq 1 ]] \
        && pass "an unreadable journal ($broken) removes standby and alerts once" || fail "unreadable $broken: $(cat "$BOXMUNGE_ROOT/calls")"
    drop_root
done

new_root a; mkdir -m 700 "$BOXMUNGE_ROOT/upgrade-root"; bridge_server
STEP_VERSION=0.12.9 run_step
[[ "$(cat "$BOXMUNGE_ROOT/calls")" != *userns* ]] && pass "pre-threshold target never migrates" || fail "old target migrated"
drop_root

for target in 0.13.0-rc.1 0.13.0-rc.2+abc1234; do
    new_root a; mkdir -m 700 "$BOXMUNGE_ROOT/upgrade-root"; bridge_server
    STEP_VERSION="$target" run_step
    [[ "$(cat "$BOXMUNGE_ROOT/calls")" == *"userns migrate --upgrade-target $target"* ]] \
        && pass "a release candidate of 0.13.0 ($target) migrates too" || fail "candidate $target skipped migration: $(cat "$BOXMUNGE_ROOT/calls")"
    drop_root
done
new_root a; mkdir -m 700 "$BOXMUNGE_ROOT/upgrade-root"; bridge_server
STEP_VERSION=0.12.9-rc.1 run_step
[[ "$(cat "$BOXMUNGE_ROOT/calls")" != *userns* ]] && pass "a candidate below 0.13.0 never migrates" || fail "0.12.9-rc.1 migrated"
drop_root

new_root a; bridge_server
echo "0.12.8" > "$BOXMUNGE_ROOT/config/version"
run_shim run 0.13.1 https://example.invalid/x breakfix
expect 0 "0.13.x migrates the Docker daemon; run upgrade --target by hand" "timer defers before preparation"
[[ -d "$BOXMUNGE_ROOT/env-b" ]] && pass "timer never builds or removes standby" || fail "timer changed standby"
run_shim run 0.13.1 https://example.invalid/x breakfix
expect 0 "" "timer repeat succeeds"
[[ "$OUT" != *'run upgrade --target by hand'* ]] && pass "timer logs only once a day" || fail "timer repeated daily line"
drop_root

new_root a
mock_server a 'case "$*" in
    "userns offsite-needed") exit 0 ;;
    "userns offsite-ack "*) echo "$*" >> "$BOXMUNGE_ROOT/acks" ;;
esac'
run_shim target 0.13.0
expect 1 "--accept-no-offsite-backup" "headless refusal names supervisor flag before detach"
[[ ! -e "$BOXMUNGE_ROOT/acks" && ! -d "$BOXMUNGE_ROOT/upgrade-root" ]] \
    && pass "headless refusal records no acknowledgement and never detaches" || fail "headless refusal wrote state"
SUDO_USER=deploy run_shim target 0.13.0 --accept-no-offsite-backup
expect 1 "root supervisor only" "deploy cannot use the supervisor flag"
SUDO_USER=deploy run_shim userns-migrate --accept-no-offsite-backup
expect 1 "root supervisor only" "deploy cannot use manual migration flag"
run_shim target 0.13.0 --yes
expect 1 "Usage:" "generic --yes rejected for target"
run_shim userns-migrate --yes
expect 1 "Usage:" "generic --yes rejected for migration"
ROOTID="$(mktemp -d)"
printf '#!/usr/bin/env bash\nif [[ "$*" == -u ]]; then echo 0; else exec /usr/bin/id "$@"; fi\n' > "$ROOTID/id"
chmod +x "$ROOTID/id"
PATH="$FAILVISUDO:$ROOTID:$PATH" run_shim target 0.13.0 --accept-no-offsite-backup
expect 1 "failed visudo" "root flag passes acknowledgement then continues to upgrade"
[[ "$(cat "$BOXMUNGE_ROOT/acks")" == 'userns offsite-ack --how flag --target 0.13.0' ]] \
    && pass "target records flag with version before detach" || fail "flag record: $(cat "$BOXMUNGE_ROOT/acks")"
PATH="$ROOTID:$PATH" run_shim userns-migrate --accept-no-offsite-backup
expect 0 "" "root manual migration accepts supervisor flag"
[[ "$(cat "$BOXMUNGE_ROOT/acks")" == *'userns offsite-ack --how flag --target manual'* ]] \
    && pass "manual migration records flag once under lock" || fail "manual ack: $(cat "$BOXMUNGE_ROOT/acks")"
drop_root
rm -rf "$ROOTID"

new_root a
mock_server a 'case "$*" in
    "userns offsite-needed") exit 3 ;;
    "userns offsite-ack "*) echo ack >> "$BOXMUNGE_ROOT/acks" ;;
esac'
PATH="$FAILVISUDO:$PATH" run_shim target 0.13.0
expect 1 "failed visudo" "configured remote needs no prompt before detach"
[[ ! -e "$BOXMUNGE_ROOT/acks" ]] && pass "configured remote records no acknowledgement" || fail "remote box acknowledged"
drop_root

# A crash or the non-root refusal exits 1: never read as "no acknowledgement needed".
for code in 1 2; do
    new_root a
    mock_server a "case \"\$*\" in
        \"userns offsite-needed\") exit $code ;;
        \"userns offsite-ack \"*) echo ack >> \"\$BOXMUNGE_ROOT/acks\" ;;
    esac"
    run_shim target 0.13.0
    expect 1 "Cannot check the off-site backup state" "probe exit $code refuses before detach"
    [[ ! -e "$BOXMUNGE_ROOT/acks" && ! -d "$BOXMUNGE_ROOT/upgrade-root" ]] \
        && pass "probe exit $code records nothing and never detaches" || fail "probe exit $code went on"
    drop_root
done

# Probation and an interrupted upgrade refuse before the off-site prompt, so
# nobody types YES only to be refused.
for case in probation interrupted force-probation; do
    new_root a
    mock_server a 'case "$*" in
        "userns offsite-needed") echo probed >> "$BOXMUNGE_ROOT/acks"; exit 0 ;;
        "userns offsite-ack "*) echo ack >> "$BOXMUNGE_ROOT/acks" ;;
    esac'
    case "$case" in
        interrupted) echo 0.13.0 > "$BOXMUNGE_ROOT/env-a/upgrade-inflight" ;;
        *) write_probation 0.12.8 b "$SOON" ;;
    esac
    if [[ "$case" == force-probation ]]; then
        run_shim force-target 0.13.0
    else
        run_shim target 0.13.0
    fi
    case "$case" in
        interrupted) expect 1 "was interrupted" "an interrupted upgrade refuses target before the prompt" ;;
        *) expect 1 "0.12.8 is on probation" "$case refuses before the prompt" ;;
    esac
    # The read-only probe runs first: only a box that needs YES checks early.
    [[ "$(cat "$BOXMUNGE_ROOT/acks")" == probed && "$OUT" != *"no terminal for YES"* ]] \
        && pass "$case never asks for the acknowledgement" || fail "$case asked: $OUT"
    drop_root
done

# A running upgrade (the lock held, its in-flight marker present) is reported
# as one, not as an interrupted upgrade, before the prompt.
new_root a
mock_server a 'case "$*" in
    "userns offsite-needed") exit 0 ;;
esac'
echo 0.13.0 > "$BOXMUNGE_ROOT/env-a/upgrade-inflight"
mkdir -m 700 "$BOXMUNGE_ROOT/upgrade-root"
exec 7<>"$BOXMUNGE_ROOT/upgrade-root/upgrade.lock"
flock -n 7 || fail "could not take the lock for the test"
run_shim target 0.13.0
expect 1 "Another upgrade is in progress" "a held lock is reported as a running upgrade"
[[ "$OUT" != *interrupted* && "$OUT" != *"no terminal for YES"* ]] \
    && pass "a running upgrade is not called interrupted, and no YES is asked" || fail "held lock: $OUT"
exec 7>&-
drop_root

# target refuses from its one unlocked read: a probation record the locked
# path would rewrite (the clock went back) is left as it was.
new_root a
mock_server a 'case "$*" in
    "userns offsite-needed") exit 0 ;;
esac'
forge_probation 0.12.8 b "$SOON"
record_probation 0.12.8 $(( $(date +%s) + 100 * 3600 ))
before="$(cat "$BOXMUNGE_ROOT/upgrade-root/probation-expiry")"
run_shim target 0.13.0
expect 1 "0.12.8 is on probation" "target refuses a probation from one read"
[[ "$OUT" == *"slot b"* ]] && pass "the unlocked refusal names the rollback slot" || fail "wording: $OUT"
[[ "$(cat "$BOXMUNGE_ROOT/upgrade-root/probation-expiry")" == "$before" ]] \
    && pass "target's unlocked read rewrites no probation record" || fail "record rewritten"
drop_root

# Supply the terminal reader's one answer; actual /dev/tty IO is isolated
# because managed sandboxes can deny opening even a controlling PTY.
ack_answer() {
    userns_read_answer() { printf '%s' "$ANSWER"; }
    userns_prepare_ack 0.13.0
}
for answer in yes Y 'YES please' '' ' YES' 'YES ' YES; do
    new_root a
    mock_server a 'case "$*" in
        "userns offsite-needed") exit 0 ;;
        "userns offsite-ack "*) echo "$*" >> "$BOXMUNGE_ROOT/acks" ;;
    esac'
    RC=0
    OUT="$(ANSWER="$answer" with_shim_functions ack_answer 2>&1)" || RC=$?
    if [[ "$answer" == YES ]]; then
        [[ "$RC" -eq 0 && "$(cat "$BOXMUNGE_ROOT/acks" 2>/dev/null)" == 'userns offsite-ack --how typed --target 0.13.0' ]] \
            && pass "exact YES records typed acknowledgement" || fail "YES did not record: $OUT"
    else
        [[ "$RC" -eq 1 && ! -e "$BOXMUNGE_ROOT/acks" && "$OUT" == *'Migration cancelled'* ]] \
            && pass "'$answer' aborts without acknowledgement" || fail "'$answer' accepted or wrong refusal: $OUT"
    fi
    drop_root
done
finish
