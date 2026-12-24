# shellcheck shell=bash
# selftest.sh — an upgrade or rollback the owner starts goes before the weekly
# self-test (boxmunge-self-test.service), which holds upgrade.lock while it
# runs (boxmunge.self_test_schedule).
# Part of boxmunge-upgrade (runs as root); scripts/build-shim.py inlines it into
# the shim that releases ship.

SELF_TEST_SERVICE="boxmunge-self-test.service"
# The start of the service (systemd's invocation id) a run here stopped. The
# self-test reads it (boxmunge.self_test_stop), and records a skip, not a failure.
SELF_TEST_STOPPED_FILE="$UPGRADE_ROOT_DIR/self-test-stopped"
# How long the owner waits for a stopped run to remove its containers and let
# go of the lock, then, once the whole service is killed, for the kernel to.
SELF_TEST_STOP_SECS=90
SELF_TEST_LOCK_SECS=30
# Test knob only, as JOBS_GATE_WAIT_SECS is (locks.sh).
SELF_TEST_PROC="${SELF_TEST_PROC:-/proc}"

# self_test_invocation: print the service's invocation id if its main process
# is what holds upgrade.lock, else return 1. The kernel lists a flock with
# the descriptor it was taken on (/proc/PID/fdinfo). A service that is only
# waiting for its next attempt holds nothing.
self_test_invocation() {
    local shown pid invocation
    shown="$(systemctl show "$SELF_TEST_SERVICE" -p MainPID -p InvocationID 2>/dev/null)" || return 1
    pid="$(sed -n 's/^MainPID=//p' <<< "$shown")"
    invocation="$(sed -n 's/^InvocationID=//p' <<< "$shown")"
    [[ "$pid" =~ ^[1-9][0-9]*$ && "$invocation" =~ ^[0-9a-f]{32}$ ]] || return 1
    python3 -c 'import os, sys
lock, proc = os.lstat(sys.argv[1]), sys.argv[2]
def holds(fd):
    try:
        opened = os.stat(f"{proc}/fd/{fd}")
        with open(f"{proc}/fdinfo/{fd}") as info:
            locked = any(l.startswith("lock:") and " FLOCK " in l and "->" not in l for l in info)
    except FileNotFoundError:  # closed since it was listed
        return False
    return locked and (opened.st_dev, opened.st_ino) == (lock.st_dev, lock.st_ino)
try:
    fds = os.listdir(f"{proc}/fd")
except FileNotFoundError:  # the process has ended
    sys.exit(1)
sys.exit(0 if any(holds(fd) for fd in fds) else 1)' "$LOCK_FILE" "$SELF_TEST_PROC/$pid" || return 1
    printf '%s\n' "$invocation"
}

# stop_self_test_for_upgrade: upgrade.lock (fd 9) is held. If the weekly
# self-test holds it, stop that and take the lock; otherwise return 1. A run
# that does not let go in time is killed, every process of the service with
# it, but only while it is still the holder. The next health tick or
# self-test removes what a killed run leaves (boxmunge.self_test_schedule).
stop_self_test_for_upgrade() {
    local invocation
    invocation="$(self_test_invocation)" || return 1
    log "Stopping the weekly self-test, which is running, to go ahead; this can take a minute or two, and it runs again next week"
    bm_log info upgrade "Stopping the weekly self-test to go ahead"
    write_root_file "$SELF_TEST_STOPPED_FILE" "$invocation"
    timeout "$SELF_TEST_LOCK_SECS" systemctl stop --no-block "$SELF_TEST_SERVICE" \
        || log "WARN: systemctl stop $SELF_TEST_SERVICE failed"
    if flock -w "$SELF_TEST_STOP_SECS" 9; then clear_self_test_stop "$invocation"; return 0; fi
    [[ "$(self_test_invocation)" == "$invocation" ]] || die_lock_taken "$invocation"
    log "The self-test did not stop within $SELF_TEST_STOP_SECS seconds; killing it"
    bm_log warn upgrade "The weekly self-test did not stop within $SELF_TEST_STOP_SECS seconds; killing it"
    # Without a --kill-whom, the signal goes to every process of the unit.
    timeout "$SELF_TEST_LOCK_SECS" systemctl kill --signal=SIGKILL "$SELF_TEST_SERVICE" \
        || log "WARN: systemctl kill $SELF_TEST_SERVICE failed"
    if flock -w "$SELF_TEST_LOCK_SECS" 9; then clear_self_test_stop "$invocation"; return 0; fi
    [[ "$(self_test_invocation)" == "$invocation" ]] || die_lock_taken "$invocation"
    die_logged "The weekly self-test still holds upgrade.lock after it was killed, so nothing was changed. See it as supervisor: systemctl status $SELF_TEST_SERVICE"
}

# clear_self_test_stop <invocation>: a stop from here leaves the service
# "failed" in systemctl until its next run; clear that, for this start of it
# only. Never fatal: what is left is a stale line in `systemctl --failed`.
clear_self_test_stop() {
    local shown
    # The lock is let go before the process ends: wait for the stop to finish.
    if ! timeout "$SELF_TEST_LOCK_SECS" systemctl stop "$SELF_TEST_SERVICE" \
            || ! shown="$(systemctl show "$SELF_TEST_SERVICE" -p ActiveState -p InvocationID)"; then
        log "WARN: cannot tell whether $SELF_TEST_SERVICE has stopped; systemctl may list it as failed until its next run"
        return 0
    fi
    grep -qx "ActiveState=failed" <<< "$shown" && grep -qx "InvocationID=$1" <<< "$shown" || return 0
    systemctl reset-failed "$SELF_TEST_SERVICE" \
        || log "WARN: systemctl reset-failed $SELF_TEST_SERVICE failed; systemctl lists it as failed until its next run"
}

# die_lock_taken <invocation>: the self-test let go, and something else took the lock.
die_lock_taken() {
    clear_self_test_stop "$1"
    die_logged "The weekly self-test was stopped, but another process holds upgrade.lock now (an upgrade that was waiting for it, perhaps), so nothing was changed. Try again when that has finished. Find the holder as supervisor: sudo lslocks | grep upgrade.lock"
}
