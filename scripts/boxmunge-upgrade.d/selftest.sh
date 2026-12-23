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
# The service removes its containers when stopped, within its TimeoutStopSec
# (5 minutes); systemd kills what is left of it then.
SELF_TEST_STOP_SECS=330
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
# self-test holds it, stop that and take the lock; otherwise return 1.
stop_self_test_for_upgrade() {
    local invocation
    invocation="$(self_test_invocation)" || return 1
    log "Stopping the weekly self-test, which is running, to go ahead; it runs again next week"
    bm_log info upgrade "Stopping the weekly self-test to go ahead"
    write_root_file "$SELF_TEST_STOPPED_FILE" "$invocation"
    timeout "$SELF_TEST_STOP_SECS" systemctl stop "$SELF_TEST_SERVICE" \
        || log "WARN: systemctl stop $SELF_TEST_SERVICE failed or took over $SELF_TEST_STOP_SECS s"
    flock -w "$SELF_TEST_LOCK_SECS" 9 \
        || die_logged "upgrade.lock is still held after the weekly self-test was stopped, so nothing was changed. Find the holder as supervisor: sudo lslocks | grep upgrade.lock"
}
