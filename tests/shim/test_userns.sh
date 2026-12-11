#!/usr/bin/env bash
# tests/shim/test_userns.sh — the root-only userns subcommands, the
# force-target guard on a remapped box, and no upgrade mid-migration.
# pass() always returns 0, so "cond && pass || fail" is a safe if/else here.
# shellcheck disable=SC2015,SC2016  # SC2016: mock bodies are literal bash
set -euo pipefail
# shellcheck source=tests/shim/lib.sh
source "$(dirname "$0")/lib.sh"

# recording_server: env-a's boxmunge-server records its arguments, and
# whether it inherited the shim's lock descriptor.
recording_server() {
    mock_server a '# userns check
printf "%s locks=%s\n" "$*" "$([[ -e /dev/fd/9 ]] && echo yes || echo no)" >> "$BOXMUNGE_ROOT/calls"; exit 0'
}
calls() { cat "$BOXMUNGE_ROOT/calls" 2>/dev/null || true; }

# journal <direction> <phase>
journal() {
    [[ -d "$BOXMUNGE_ROOT/upgrade-root" ]] || mkdir -m 700 "$BOXMUNGE_ROOT/upgrade-root"
    printf '{"version": 1, "direction": "%s", "phase": "%s", "offset": 1048576}\n' "$1" "$2" \
        > "$BOXMUNGE_ROOT/upgrade-root/userns-migration.json"
}

new_root a; recording_server
run_shim userns-migrate --check
expect 0 "" "userns-migrate --check runs"
[[ "$(calls)" == *"userns check"* ]] && pass "--check calls userns check" || fail "--check: $(calls)"
drop_root

# Completed recovery with failed projects has its own status. The supervisor
# receives it unchanged, including on a retry of the completed journal.
new_root a; journal rollback rolled-back
mock_server a 'if [[ "$*" == "userns rollback" ]]; then
    echo "Rolled back to the prior store; 1 project(s) did not come back: shop"
    echo "FAILED shop: failed: smoke tests failed. Inspect boxmunge logs shop; run prod-deploy shop --redeploy." >&2
    exit 4
fi
exit 0'
saved_journal="$(cat "$BOXMUNGE_ROOT/upgrade-root/userns-migration.json")"
for attempt in first retry; do
    run_shim userns-rollback
    expect 4 "Rolled back to the prior store; 1 project(s) did not come back: shop" "$attempt completed rollback preserves exit 4"
    [[ "$OUT" == *"FAILED shop:"*"prod-deploy shop --redeploy"* ]] \
        && pass "$attempt reports the project remedy" || fail "$attempt lost project failure: $OUT"
    [[ "$(cat "$BOXMUNGE_ROOT/upgrade-root/userns-migration.json")" == "$saved_journal" ]] \
        && pass "$attempt preserves the completed journal" || fail "$attempt rewrote journal"
done
drop_root

for status in 1 7; do
    new_root a
    mock_server a "echo 'rollback stopped before completion' >&2; exit $status"
    run_shim userns-rollback
    expect "$status" "rollback stopped before completion" "incomplete rollback preserves exit $status"
    [[ "$OUT" != *"Rolled back to the prior store"* ]] \
        && pass "exit $status has no completion claim" || fail "exit $status claimed completion"
    drop_root
done

new_root a; recording_server
run_shim userns-migrate
expect 0 "" "userns-migrate runs"
[[ "$(calls)" == "userns migrate locks=yes" ]] && pass "migrate calls userns migrate holding the lock" \
    || fail "migrate: $(calls)"
run_shim userns-rollback
run_shim userns-commit
[[ "$(calls)" == *"userns rollback locks=yes"*"userns commit locks=yes"* ]] \
    && pass "rollback and commit run under the lock" || fail "rollback/commit: $(calls)"
drop_root

new_root a; recording_server
write_probation "1.4.0" "b" "$SOON"
run_shim userns-migrate
expect 1 "1.4.0 is on probation" "migrate is refused during a probation"
[[ "$(calls)" != *"userns migrate"* ]] && pass "nothing ran during the probation" || fail "ran: $(calls)"
run_shim userns-rollback
[[ "$(calls)" == *"userns rollback"* ]] && pass "rollback is allowed during a probation" || fail "rollback: $(calls)"
drop_root

new_root a; recording_server
touch "$BOXMUNGE_ROOT/env-a/upgrade-inflight"
run_shim userns-migrate
expect 1 "an upgrade or rollback was interrupted" "migrate is refused after an interrupted upgrade"
drop_root

new_root a; recording_server
run_shim userns-migrate --now
expect 1 "Usage: boxmunge-upgrade userns-migrate [--check|--accept-no-offsite-backup]" "unknown argument refused"
run_shim userns-migrate --check extra
expect 1 "Usage: boxmunge-upgrade userns-migrate [--check|--accept-no-offsite-backup]" "extra argument after --check refused"
run_shim userns-commit extra
expect 1 "Usage: boxmunge-upgrade userns-commit" "extra argument refused"
run_shim userns-rollback --force
expect 1 "Usage: boxmunge-upgrade userns-rollback" "rollback takes no argument"
[[ -z "$(calls)" ]] && pass "no usage error reached the core" || fail "ran: $(calls)"
drop_root

for phase in applied committed; do
    new_root a; journal forward "$phase"
    run_shim force-target 0.10.2
    expect 1 "this box's Docker daemon is remapped (userns migration $phase)" \
        "force-target below the first remap-aware release is refused ($phase)"
    drop_root
done

new_root a; journal rollback rolled-back
PATH="$FAILVISUDO:$PATH" run_shim force-target 0.10.2
expect 1 "failed visudo" "force-target to an old release passes the guard once rolled back"
drop_root

new_root a; journal forward applied
PATH="$FAILVISUDO:$PATH" run_shim force-target 0.11.0
expect 1 "failed visudo" "force-target to the first remap-aware release passes the guard"
drop_root

new_root a; journal forward rebuilt
run_shim target 0.12.9
expect 1 "a userns forward rebuilt is stopped part-way. Finish it first: sudo $BOXMUNGE_ROOT/bin/boxmunge-upgrade userns-migrate (to resume) or userns-rollback" \
    "no upgrade while a migration is stopped part-way"
run_shim run 1.5.0 https://example.com/x security
expect 0 "Deferred" "the timer's run is deferred mid-migration"
journal rollback rb-restored
run_shim target 1.5.0
expect 1 "rollback rb-restored is stopped part-way. Finish it first: sudo $BOXMUNGE_ROOT/bin/boxmunge-upgrade userns-rollback." \
    "no upgrade while a rollback is stopped part-way, naming the rollback"
printf '{"version": 1, "direction": "forward", "phase": "applied", "offset": 1048576, "items": {"commit-before": "100"}}\n' \
    > "$BOXMUNGE_ROOT/upgrade-root/userns-migration.json"
run_shim target 1.5.0
expect 1 "boxmunge-upgrade userns-commit." "no upgrade while a commit is stopped part-way"
drop_root

new_root a; mkdir -m 700 "$BOXMUNGE_ROOT/upgrade-root"
echo 'not json' > "$BOXMUNGE_ROOT/upgrade-root/userns-migration.json"
run_shim target 1.5.0
expect 1 "is malformed" "a malformed journal stops an upgrade"
PATH="$BUSYLOCK:$PATH" run_shim force-target 0.10.2
expect 1 "Another upgrade is in progress" "force-target reads the journal only under the lock"
drop_root

new_root a; mkdir -m 700 "$BOXMUNGE_ROOT/upgrade-root"
ln -s /etc/passwd "$BOXMUNGE_ROOT/upgrade-root/userns-migration.json"
run_shim force-target 0.10.2
expect 1 "is a symlink" "a linked journal is refused"
drop_root

new_root a
run_shim install-sudoers
[[ "$(cat "$BOXMUNGE_SUDOERS_FILE" 2>/dev/null)" != *' userns-'* ]] && pass "deploy's sudo rule has no userns" \
    || fail "sudoers mentions userns"
drop_root

# Auto-commit tries the lock once and defers silently while the box is busy.
new_root a; recording_server
run_shim userns-commit --auto
expect 0 "" "automatic commit runs"
[[ "$(calls)" == "userns commit --auto locks=yes" ]] && pass "automatic commit inherits the upgrade lock" || fail "auto: $(calls)"
drop_root

new_root a; recording_server
PATH="$BUSYLOCK:$PATH" run_shim userns-commit --auto
expect 0 "" "automatic commit silently defers for another lock holder"
[[ -z "$(calls)" ]] && pass "busy automatic commit did not reach the core" || fail "busy auto ran: $(calls)"
drop_root

new_root a; recording_server
write_probation "1.4.0" "b" "$SOON"
run_shim userns-commit --auto
expect 0 "" "automatic commit silently defers during probation"
[[ -z "$(calls)" ]] && pass "probation automatic commit did not reach the core" || fail "probation auto ran: $(calls)"
drop_root

for marker in env-a/upgrade-inflight env-b/upgrade-inflight env-a/rollback-inflight env-b/rollback-inflight; do
    new_root a; recording_server
    mkdir -p "$BOXMUNGE_ROOT/${marker%/*}"
    touch "$BOXMUNGE_ROOT/$marker"
    run_shim userns-commit --auto
    expect 0 "" "automatic commit defers for $marker"
    [[ -z "$(calls)" ]] && pass "$marker did not reach the core" || fail "$marker auto ran: $(calls)"
    drop_root
done

new_root a; recording_server
mkdir -p "$BOXMUNGE_ROOT/state/jobs"
: >> "$BOXMUNGE_ROOT/state/jobs/gate.lock"
exec 7<"$BOXMUNGE_ROOT/state/jobs/gate.lock"
python3 -c 'import fcntl; fcntl.flock(7, fcntl.LOCK_SH | fcntl.LOCK_NB)'
run_shim userns-commit --auto 7<&-
expect 0 "" "automatic commit skips while jobs run"
[[ -z "$(calls)" ]] && pass "automatic commit did not run beside jobs" || fail "ran beside jobs: $(calls)"
exec 7<&-
run_shim userns-commit --auto
[[ "$(calls)" == "userns commit --auto locks=yes" ]] && pass "automatic commit runs once jobs finish" \
    || fail "after jobs: $(calls)"
drop_root

new_root a
mock_server a 'echo "unexpected auto failure" >&2; exit 7'
run_shim userns-commit --auto
expect 7 "unexpected auto failure" "automatic core failure propagates to systemd"
drop_root

finish
